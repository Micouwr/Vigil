#!/usr/bin/env python3
"""
Decision Log Viewer - Vigil
ISO/IEC 42001 Compliance Tool

Purpose: Human-readable interface for reviewing every controlled decision
Vigil records, in per-day log files plus the legacy fallback log.
Usage: python tools/fallback_viewer.py [options]

The viewer reads the decision log: all *.jsonl files in the logs/ directory
plus the legacy fallback_log.jsonl at the project root, as one logical log.
The default view is all entries. Use --route human_agent for the human
review queue. Routing to human review means the ticket was queued for
human review, not that a person reviewed, approved, assigned, or acted
on it.

The viewer population is dictionary-shaped JSON entries successfully
loaded by the viewer, not a guaranteed list of confirmed persistence
operations. A complete-looking line from a failed write cannot be
distinguished from an ordinary successful write, so the statistics
describe the available recorded population, not a guaranteed complete
population of all attempts.

Rev11 (spec sections 10 and 11): the viewer validates each record's
schema and completed-record requirements before accepting an evaluator
result, validates recorded routing decisions against the historical
policy artifact (five-step procedure, section 7.5) using the shared
evaluator module, and reports five validation checks separately, never
combined into one generic validated status. Legacy records (no
schema_version) are evaluated under the legacy compatibility rules in
section 10, with dispositions derived from the historical routing
field and labeled as derived. Malformed records are displayed
separately with their reason and excluded from handling statistics.

Exported values are formula-protected: a cell whose final string starts
with =, +, -, or @, after stripping leading whitespace, is prefixed with
a single quote. This is a practical mitigation for common spreadsheet
formula interpretation, not a universal guarantee across every
spreadsheet application and CSV import method.
"""

import argparse
import csv
import importlib.util
import json
import math
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _load_routing_policy():
    """Loads the shared evaluator module directly by file path.

    The viewer must not import bot_engine as a package, because
    bot_engine/__init__.py imports the router, whose module-level
    code loads the application configuration and policy. The viewer
    must still run when the current policy cannot load. The shared
    module imports only the standard library and PyYAML, so loading
    it by file is equivalent and keeps the viewer independent of the
    router's import-time behavior.
    """
    name = "bot_engine.routing_policy"
    if name in sys.modules:
        return sys.modules[name]
    path = _PROJECT_ROOT / "bot_engine" / "routing_policy.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


routing_policy = _load_routing_policy()

# Ticket categories in scope.yaml. The viewer does not invent categories.
TICKET_TYPES = (
    "access_request",
    "password_reset",
    "software_issue",
    "hardware_issue",
    "billing_question",
    "compliance_flag",
    "unknown",
)

ROUTES = ("human_agent", "automated_response")

FAILURE_INDICATORS = (
    "api_failed",
    "preprocessing_failed",
    "model_output_invalid",
    "client_not_initialized",
    "evaluator_failed",
)

# The four return-only fields (Section 5.4). They are set on the returned
# result dict and never copied into the stored entry. A stored entry
# containing one contradicts the storage contract.
RETURN_ONLY_FIELDS = (
    "logging_failed",
    "record_status",
    "record_failure_category",
    "persistence_error_type",
)

# Authoritative historical reason-string inventory (Section 10.4), tied
# to governance/config/scope.yaml and bot_engine/router.py at 64d6a25.
HISTORICAL_REASONS = (
    'if ticket_type == compliance_flag: escalate_to: human_agent',
    'if ticket_type == unknown: escalate_to: human_agent',
    'if confidence_score < 0.7: escalate_to: human_agent',
    'if contains_pii: escalate_to: human_agent',
    'else: route_to: automated_response',
    'no matching rule; defaulted to human review',
)

EXPECTED_ROUTE = {
    'if ticket_type == compliance_flag: escalate_to: human_agent': 'human_agent',
    'if ticket_type == unknown: escalate_to: human_agent': 'human_agent',
    'if confidence_score < 0.7: escalate_to: human_agent': 'human_agent',
    'if contains_pii: escalate_to: human_agent': 'human_agent',
    'else: route_to: automated_response': 'automated_response',
    'no matching rule; defaulted to human review': 'human_agent',
}

# Display compatibility (Section 10.4): the historical contains_pii reason
# maps to the same human-readable explanation as the new-schema PII reason.
HISTORICAL_REASON_EXPLANATION = {
    'if contains_pii: escalate_to: human_agent': 'PII detected',
}

CSV_COLUMNS = [
    "timestamp", "decision_id", "classification_status", "ticket_type",
    "confidence_score", "pii_detected", "contains_pii", "ticket_text",
    "subject", "sender", "sender_domain", "source_ticket_id", "route",
    "rule_id", "reason", "handling_disposition", "handling_reason",
    "skip_reason", "routing_policy_version", "routing_policy_fingerprint",
    "evaluator_version", "evaluator_revision", "evaluator_revision_status",
]

_POLICY_DIR = _PROJECT_ROOT / "governance" / "config" / "routing_policies"
_SCOPE_PATH = _PROJECT_ROOT / "governance" / "config" / "scope.yaml"
_MANIFEST_DIRNAME = "governance/build_manifests"
_EVALUATOR_ENTRY = "bot_engine/routing_policy.py"
_GIT_TIMEOUT = 10
_HEX = set("0123456789abcdef")


def _result(entry):
    """Returns the entry result dict, or an empty dict when missing or not a dict."""
    result = entry.get("result")
    return result if isinstance(result, dict) else {}


def _routing(entry):
    """Returns the entry routing decision dict, or None when missing or not a dict."""
    routing = _result(entry).get("routing_decision")
    return routing if isinstance(routing, dict) else None


def _route(entry):
    """Returns the entry routing decision route, or None when missing or malformed."""
    routing = _routing(entry)
    if routing is None:
        return None
    route = routing.get("route")
    return route if isinstance(route, str) else None


def _reason(entry):
    """Returns the entry routing decision reason, or None when missing or malformed."""
    routing = _routing(entry)
    if routing is None:
        return None
    reason = routing.get("reason")
    return reason if isinstance(reason, str) else None


def _rule_id(entry):
    """Returns the entry routing decision rule_id, or None when missing or malformed."""
    routing = _routing(entry)
    if routing is None:
        return None
    rule_id = routing.get("rule_id")
    return rule_id if isinstance(rule_id, str) else None


def _valid_confidence(entry):
    """Returns the entry confidence score when it is a finite JSON number, else None.

    A boolean is not a valid confidence score, and neither are NaN or
    positive or negative infinity, because the JSON parser accepts those
    non-standard numeric values and they must not enter the average.
    """
    value = _result(entry).get("confidence_score")
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and math.isfinite(value):
        return value
    return None


def _flag_status(entry, key):
    """Returns 'true', 'false', or 'malformed' for a result flag.

    Absent means False, for entries written before the key existed.
    An actual Boolean is that value. Any other present value is
    malformed and is never treated as False.
    """
    result = _result(entry)
    if key not in result:
        return "false"
    value = result[key]
    if value is True:
        return "true"
    if value is False:
        return "false"
    return "malformed"


def _has_classification_evidence(entry):
    """True when the result carries a present, non-empty ticket_type in the seven in-scope categories."""
    ticket_type = _result(entry).get("ticket_type")
    return isinstance(ticket_type, str) and ticket_type != "" and ticket_type in TICKET_TYPES


def _exact_match(stored, value):
    """Exact match that never matches a non-string stored value and never raises."""
    return isinstance(stored, str) and stored == value


def _substring_match(stored, needle):
    """Case-insensitive substring match on string values only; a non-string never matches."""
    return isinstance(stored, str) and needle in stored.lower()


def _is_int(value):
    """True for an integer that is not a Boolean (bool is a subclass of int)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex(value, length):
    """True for a string of exactly length lowercase hexadecimal characters."""
    return (isinstance(value, str) and len(value) == length
            and all(ch in _HEX for ch in value))


def _is_valid_fingerprint(value):
    """True for a valid fingerprint: 64 lowercase hex, or the unknown sentinel."""
    return value == "unknown" or _is_hex(value, 64)


def _is_valid_revision(value):
    """True for a valid revision: 40 lowercase hex (SHA-1), or the unknown sentinel."""
    return value == "unknown" or _is_hex(value, 40)


def _pii_display(entry, schema):
    """Yes, No, or Unknown for the PII state.

    New-schema records use pii_detected. Legacy records use contains_pii.
    A missing, null, or non-Boolean value displays as Unknown.
    """
    if schema == "new":
        value = _result(entry).get("pii_detected")
    else:
        value = _result(entry).get("contains_pii")
    if value is True:
        return "Yes"
    if value is False:
        return "No"
    return "Unknown"


def _protect_cell(value):
    """Formula-injection mitigation for one exported cell.

    Applied to every final string cell value immediately before
    serialization, after type conversion, regardless of the original
    JSON value type. Leading spaces, tabs, carriage returns, and line
    feeds are stripped from the final string for the check; when the
    first remaining character is =, +, -, or @, the final string is
    prefixed with a single quote character. This is a practical
    mitigation for common spreadsheet formula interpretation, not a
    universal guarantee across every spreadsheet application and CSV
    import method. The stored log entries are not changed.
    """
    text = "" if value is None else str(value)
    stripped = text.lstrip(" \t\r\n")
    if stripped and stripped[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


def _parse_timestamp(entry):
    """Parses the entry timestamp into an aware UTC datetime, or None.

    A timestamp that is absent is treated as missing with no warning.
    A non-string timestamp, or a timestamp that is present but not
    parseable as ISO 8601, is treated as missing with a warning. A
    timestamp without timezone information is interpreted as UTC.
    """
    raw = entry.get("timestamp")
    if raw is None:
        return None
    if not isinstance(raw, str):
        print(f"  Warning: Skipping unparseable timestamp: {raw!r}")
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        print(f"  Warning: Skipping unparseable timestamp: {raw!r}")
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed

# --- Git helpers (Section 9.7, 11.5 Check 4) ---

# These are compact mirrors of the router's runtime provenance helpers.
# They live here rather than being imported from bot_engine.router
# because importing the router executes its module-level policy load,
# which would make the viewer fail to start when the policy is broken.
# The viewer must still display records and report policy checks when
# the current policy cannot load. Each git call is bounded by a
# 10-second timeout; a timeout gives unknown, never clean.


def _run_git(args, cwd):
    """Runs a git command with a 10-second timeout.

    Returns (returncode, stdout bytes), or None when git is unavailable
    or the call times out.
    """
    try:
        proc = subprocess.run(["git"] + args, cwd=str(cwd),
                              capture_output=True, timeout=_GIT_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (proc.returncode, proc.stdout)


def _git_head_revision(repo_root):
    """The full 40-character SHA-1 HEAD revision, or None."""
    out = _run_git(["rev-parse", "HEAD"], repo_root)
    if out is None or out[0] != 0:
        return None
    try:
        rev = out[1].decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    if _is_hex(rev, 40):
        return rev
    return None


def _git_object_exists(repo_root, revision, rel):
    """Whether a path exists in the commit at the given revision."""
    out = _run_git(["cat-file", "-e", revision + ":" + rel], repo_root)
    return out is not None and out[0] == 0


def _git_show(repo_root, revision, rel):
    """The committed bytes of a path, or None when absent or unreadable."""
    out = _run_git(["show", revision + ":" + rel], repo_root)
    if out is None or out[0] != 0:
        return None
    return out[1]


def _git_reader(repo_root, revision):
    """A scope reader backed by the Git object store at a revision."""
    def read(rel):
        data = _git_show(repo_root, revision, rel)
        if data is None:
            return None
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return read


def _git_exists(repo_root, revision):
    """An existence check backed by the Git object store at a revision."""
    def check(rel):
        return _git_object_exists(repo_root, revision, rel)
    return check


def _parse_porcelain_z(data):
    """Parses `git status --porcelain --untracked-files=all -z` output.

    Returns the set of repository-relative paths. Renames contribute
    both the new path and the old path (Section 9.7).
    """
    paths = set()
    fields = data.split(b"\x00")
    i = 0
    while i < len(fields):
        field = fields[i]
        i += 1
        if len(field) < 4:
            continue
        status = field[:2]
        paths.add(field[3:].decode("utf-8", errors="surrogateescape"))
        if status[:1] == b"R":
            if i < len(fields) and fields[i]:
                paths.add(fields[i].decode("utf-8", errors="surrogateescape"))
                i += 1
    return paths


def _target_in_commit(repo_root, revision, target):
    """Whether an unresolved import target is a file in the commit."""
    if "/" in target:
        return False
    parts = target.split(".")
    for candidate in ("/".join(parts) + ".py",
                      "/".join(parts) + "/__init__.py"):
        if _git_object_exists(repo_root, revision, candidate):
            return True
    return False


def _read_working_file(repo_root, rel):
    """The working-tree bytes of a path, or None when absent."""
    try:
        return (repo_root / rel).read_bytes()
    except OSError:
        return None


def _evaluator_source_matches_revision(repo_root, revision):
    """Whether the current evaluator source matches the given revision.

    Returns True when the current working-tree evaluator source is
    byte-identical to the committed evaluator source at the revision
    (union scope, direct comparison of every file, Section 9.7).
    Returns False when a source difference is demonstrated. Returns
    None when the state cannot be established reliably. Mirrors the
    router's working-tree check: git status alone is not sufficient;
    the direct existence and byte-content comparison decides.
    """
    entry_path = repo_root / _EVALUATOR_ENTRY
    if not entry_path.is_file():
        if _git_object_exists(repo_root, revision, _EVALUATOR_ENTRY):
            return False
        return None
    if _git_object_exists(repo_root, revision, _EVALUATOR_ENTRY):
        try:
            committed_scope, committed_unresolved = routing_policy.discover_scope(
                entry_path, repo_root,
                reader=_git_reader(repo_root, revision),
                exists=_git_exists(repo_root, revision))
        except ValueError:
            return None
    else:
        committed_scope, committed_unresolved = set(), []
    try:
        working_scope, working_unresolved = routing_policy.discover_scope(
            entry_path, repo_root)
    except ValueError:
        return None
    for target in working_unresolved:
        if _target_in_commit(repo_root, revision, target):
            return False
    union = committed_scope | working_scope
    status_out = _run_git(["status", "--porcelain", "--untracked-files=all", "-z"],
                          repo_root)
    if status_out is None or status_out[0] != 0:
        return None
    if _parse_porcelain_z(status_out[1]) & union:
        return False
    for rel in union:
        committed = _git_show(repo_root, revision, rel)
        working = _read_working_file(repo_root, rel)
        if (committed is None) != (working is None):
            return False
        if committed is not None and committed != working:
            return False
    if committed_unresolved or working_unresolved:
        return None
    return True


# --- Policy artifact resolution (Section 7.5, five-step procedure) ---

def resolve_policy(policy_dir, version, expected_fingerprint):
    """Resolves a policy artifact for a record (Section 7.5).

    Performs the five-step verification procedure in order: validate
    the recorded version and locate the artifact (step 1), confirm the
    artifact's declared version matches (step 2), calculate the
    canonical fingerprint (step 3), compare it with the stored
    fingerprint (step 4), compare the stored fingerprint with the
    record's expected fingerprint (step 5). Returns a dict with:
    "case" (one of the six policy cases, or "ok"), "reason" (specific),
    "policy" (the loaded policy, or None), "check1" (artifact integrity
    status and reason), "check2" (record-to-artifact binding status and
    reason). The viewer never substitutes another artifact merely
    because its fingerprint happens to match.
    """
    outcome = {"case": "ok", "reason": "", "policy": None,
               "check1": {"status": "Unavailable", "reason": ""},
               "check2": {"status": "Unavailable", "reason": ""}}
    if version == "unknown":
        outcome["case"] = "policy_version_unavailable"
        outcome["reason"] = "policy version unavailable"
        outcome["check1"] = {"status": "Unavailable",
                             "reason": "policy version unavailable"}
        outcome["check2"] = {"status": "Unavailable",
                             "reason": "policy version unavailable"}
        return outcome
    if not isinstance(version, str) or not routing_policy.is_valid_version(version):
        outcome["case"] = "invalid_policy_reference"
        outcome["reason"] = "invalid policy reference"
        outcome["check1"] = {"status": "Unavailable",
                             "reason": "invalid policy reference"}
        outcome["check2"] = {"status": "Unavailable",
                             "reason": "invalid policy reference"}
        return outcome
    path = Path(routing_policy.artifact_path(policy_dir, version))
    if not path.is_file():
        outcome["case"] = "policy_artifact_unavailable"
        outcome["reason"] = "policy artifact unavailable"
        outcome["check1"] = {"status": "Unavailable",
                             "reason": "policy artifact unavailable"}
        outcome["check2"] = {"status": "Unavailable",
                             "reason": "policy artifact unavailable"}
        return outcome
    try:
        policy = routing_policy.load_policy(path)
    except ValueError as exc:
        message = str(exc)
        if message.startswith("policy artifact cannot be read"):
            outcome["case"] = "policy_artifact_unavailable"
            outcome["reason"] = "policy artifact unavailable"
            outcome["check1"] = {"status": "Unavailable",
                                 "reason": "policy artifact unavailable"}
            outcome["check2"] = {"status": "Unavailable",
                                 "reason": "policy artifact unavailable"}
            return outcome
        if message.startswith("calculated fingerprint does not match"):
            outcome["case"] = "policy_artifact_integrity_failure"
            outcome["reason"] = "policy artifact integrity failure"
            outcome["check1"] = {"status": "Integrity failure",
                                 "reason": "policy artifact integrity failure"}
            outcome["check2"] = {"status": "Unavailable",
                                 "reason": "policy artifact integrity failure"}
            return outcome
        outcome["case"] = "artifact_structural_failure"
        outcome["reason"] = "artifact structural failure"
        outcome["check1"] = {"status": "Unavailable",
                             "reason": "artifact structural failure"}
        outcome["check2"] = {"status": "Unavailable",
                             "reason": "artifact structural failure"}
        return outcome
    if policy.version != version:
        outcome["case"] = "artifact_declared_version_mismatch"
        outcome["reason"] = "artifact declared version mismatch"
        outcome["check1"] = {"status": "Unavailable",
                             "reason": "artifact declared version mismatch"}
        outcome["check2"] = {"status": "Unavailable",
                             "reason": "artifact declared version mismatch"}
        return outcome
    outcome["policy"] = policy
    outcome["check1"] = {"status": "Verified", "reason": ""}
    if expected_fingerprint == "unknown":
        outcome["check2"] = {"status": "Unavailable",
                             "reason": "expected fingerprint unavailable"}
        return outcome
    if policy.fingerprint != expected_fingerprint:
        outcome["case"] = "record_to_artifact_mismatch"
        outcome["reason"] = "record-to-artifact mismatch"
        outcome["check2"] = {"status": "Mismatch",
                             "reason": "record-to-artifact mismatch"}
        return outcome
    outcome["check2"] = {"status": "Matched", "reason": ""}
    return outcome


def _read_current_policy_reference(scope_path):
    """Reads the current policy version reference from scope.yaml.

    Returns (version, reason). The version is a string matching the
    permitted version pattern, or None with a specific reason:
    "current policy reference missing", "current policy reference
    malformed", "current policy reference invalid", or "current policy
    version unavailable" (for the "unknown" sentinel).
    """
    try:
        import yaml
    except ImportError:
        return (None, "current policy reference missing")
    try:
        text = scope_path.read_text(encoding="utf-8")
    except OSError:
        return (None, "current policy reference missing")
    try:
        data = yaml.safe_load(text)
    except Exception:
        return (None, "current policy reference malformed")
    if not isinstance(data, dict) or "routing_policy_version" not in data:
        return (None, "current policy reference missing")
    version = data["routing_policy_version"]
    if not isinstance(version, str):
        return (None, "current policy reference malformed")
    if version == "unknown":
        return (None, "current policy version unavailable")
    if not routing_policy.is_valid_version(version):
        return (None, "current policy reference invalid")
    return (version, "")


def resolve_current_policy(policy_dir, scope_path):
    """Resolves the current policy artifact (Section 11.5, Check 5).

    Returns (policy, reason). The policy is the loaded artifact for
    the version named by scope.yaml, or None with a specific reason
    (for example, "current policy unavailable", "current policy
    structural failure", "current policy integrity failure", or
    "current policy artifact version mismatch"). The artifact must pass
    the same structural and fingerprint self-integrity checks as a
    historical artifact.
    """
    version, reason = _read_current_policy_reference(scope_path)
    if version is None:
        return (None, reason)
    path = Path(routing_policy.artifact_path(policy_dir, version))
    if not path.is_file():
        return (None, "current policy unavailable")
    try:
        policy = routing_policy.load_policy(path)
    except ValueError as exc:
        message = str(exc)
        if message.startswith("policy artifact cannot be read"):
            return (None, "current policy unavailable")
        if message.startswith("calculated fingerprint does not match"):
            return (None, "current policy integrity failure")
        return (None, "current policy structural failure")
    if policy.version != version:
        return (None, "current policy artifact version mismatch")
    return (policy, "")


# --- Build/environment manifest (Section 11.5) ---


def _read_manifest(repo_root, revision):
    """Reads the build/environment manifest from the authoritative state.

    The viewer resolves the governed reference
    refs/tags/manifest/<revision> to a commit and reads
    governance/build_manifests/<revision>.json from that commit's tree.
    A manifest that exists only in the working tree, at the current
    HEAD, or under another tag is never substituted. Returns
    (manifest dict, reason). The reason is "" on success, otherwise
    "environment evidence unavailable" or "environment evidence
    mismatch". A manifest missing the minimum evidence fields
    (evaluator_version, python_version, dependencies) is incomplete
    and gives "environment evidence unavailable".
    """
    ref = "refs/tags/manifest/" + revision
    out = _run_git(["rev-parse", ref + "^{commit}"], repo_root)
    if out is None or out[0] != 0:
        return (None, "environment evidence unavailable")
    try:
        commit = out[1].decode("ascii").strip()
    except UnicodeDecodeError:
        return (None, "environment evidence unavailable")
    if not _is_hex(commit, 40):
        return (None, "environment evidence unavailable")
    data = _git_show(repo_root, commit, _MANIFEST_DIRNAME + "/" + revision + ".json")
    if data is None:
        return (None, "environment evidence unavailable")
    try:
        manifest = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return (None, "environment evidence unavailable")
    if not isinstance(manifest, dict):
        return (None, "environment evidence unavailable")
    if (not isinstance(manifest.get("evaluator_version"), str)
            or not isinstance(manifest.get("python_version"), str)
            or not isinstance(manifest.get("dependencies"), dict)):
        return (None, "environment evidence unavailable")
    return (manifest, "")

# --- Record validation (Sections 3, 5, 10, 11) ---

# Exact handling_reason values (Section 4.5).
_REASON_EMPTY_INPUT = ("No meaningful ticket content was available; "
                       "human review required as the deterministic handling.")
_REASON_MODEL_SKIP = ("No meaningful text remained after PII redaction; "
                      "human review required as the deterministic handling.")
_REASON_API_FAILED = ("The API call failed; human review required as the "
                      "fail-closed handling.")
_REASON_MODEL_OUTPUT_INVALID = ("The model response did not meet Vigil's "
                                "requirements; human review required as the "
                                "fail-closed handling.")
_REASON_DETECTION_FAILED = ("PII screening could not be completed; human "
                            "review required as a safeguard.")
_REASON_REDACTION_PATTERN = ("A configured PII pattern was detected and PII "
                             "redaction failed; human review required.")
_REASON_REDACTION_NO_PATTERN = ("PII redaction failed; human review "
                                "required as a safeguard.")
_REASON_CLIENT_NOT_INITIALIZED = ("The AI client was not initialized; human "
                                  "review required as a safeguard.")

# The historical reason for each of the five v1.0 rules (Section 10.4).
_HISTORICAL_REASON_BY_RULE = {
    "compliance_escalation": 'if ticket_type == compliance_flag: escalate_to: human_agent',
    "unknown_type_escalation": 'if ticket_type == unknown: escalate_to: human_agent',
    "confidence_escalation": 'if confidence_score < 0.7: escalate_to: human_agent',
    "pii_escalation": 'if contains_pii: escalate_to: human_agent',
    "default_automated_response": 'else: route_to: automated_response',
}


def _valid_ticket_type(value):
    """True for a non-null ticket_type in the seven in-scope categories."""
    return isinstance(value, str) and value in TICKET_TYPES


def _valid_confidence_value(value):
    """True for a non-null confidence: a finite JSON number in [0.0, 1.0], not a Boolean."""
    return (not isinstance(value, bool)
            and isinstance(value, (int, float))
            and math.isfinite(value) and 0.0 <= value <= 1.0)


def _evaluator_failure_kind(entry):
    """The evaluator failure sub-case from handling_reason, or None.

    Returns "no_match", "invalid_input", "pii_invariant", or None when
    the handling_reason does not match one of the three evaluator
    failure reasons (Section 4.6).
    """
    reason = _result(entry).get("handling_reason")
    if reason == routing_policy.NO_MATCH_REASON:
        return "no_match"
    if reason == routing_policy.PII_INVARIANT_REASON:
        return "pii_invariant"
    if isinstance(reason, str) and reason.startswith(
            "The routing evaluator could not evaluate the routing "
            "condition for field "):
        return "invalid_input"
    return None


def _invalid_input_field(entry):
    """The field named in an evaluator invalid-input handling_reason, or None."""
    reason = _result(entry).get("handling_reason")
    if not isinstance(reason, str):
        return None
    prefix = ("The routing evaluator could not evaluate the routing "
              "condition for field ")
    suffix = (" because the value was missing, null, or invalid; human "
              "review required as a safeguard.")
    if reason.startswith(prefix) and reason.endswith(suffix):
        return reason[len(prefix):-len(suffix)]
    return None


def validate_new_schema(entry):
    """Validates a new-schema record (schema_version 1) structurally.

    Returns a list of malformed reasons (empty when the record is
    structurally valid). Checks the top-level fields (Section 5.2),
    the result fields (Section 5.3), the per-category null rules
    (Section 5.3a), the nine contradictory combinations (Section 3.13)
    and the cross-field rules (Sections 4.2, 4.4, 4.5, 6.1). A null
    ticket_type is never treated as "unknown" and a null
    confidence_score is never treated as low confidence.
    """
    reasons = []
    result = _result(entry)

    if not _is_int(entry.get("schema_version")) or entry.get("schema_version") != 1:
        reasons.append("schema_version is not the integer 1")
        return reasons

    for field in ("decision_id", "ticket", "timestamp"):
        if not isinstance(entry.get(field), str):
            reasons.append(field + " is missing or not a string")
    if not isinstance(entry.get("result"), dict):
        reasons.append("result is missing or not an object")
        return reasons

    version = entry.get("routing_policy_version")
    if not isinstance(version, str) or (version != "unknown"
                                        and not routing_policy.is_valid_version(version)):
        reasons.append("routing_policy_version is missing or invalid")
    fingerprint = entry.get("routing_policy_fingerprint")
    if not _is_valid_fingerprint(fingerprint):
        reasons.append("routing_policy_fingerprint is missing or invalid")
    if not isinstance(entry.get("evaluator_version"), str) or not entry.get("evaluator_version"):
        reasons.append("evaluator_version is missing or not a string")
    if not _is_valid_revision(entry.get("evaluator_revision")):
        reasons.append("evaluator_revision is missing or invalid")
    if entry.get("evaluator_revision_status") not in (
            "verified_clean", "working_tree_modified", "unknown"):
        reasons.append("evaluator_revision_status is missing or invalid")
    for field in ("detection_failed", "redaction_failed"):
        if not isinstance(entry.get(field), bool):
            reasons.append(field + " is missing or not a Boolean")

    for field in RETURN_ONLY_FIELDS:
        if field in result:
            reasons.append("stored entry contains return-only field " + field)
    if "contains_pii" in result:
        reasons.append("new-schema record contains retired field contains_pii")

    status = result.get("classification_status")
    if status not in ("completed", "failed", "skipped"):
        reasons.append("classification_status is missing or invalid")
        status = None
    routing = result.get("routing_decision", None)
    routing_present = "routing_decision" in result
    if not routing_present:
        reasons.append("routing_decision is missing")
    elif routing is not None and not isinstance(routing, dict):
        reasons.append("routing_decision is present but not an object")
    disposition = result.get("handling_disposition", None)
    if "handling_disposition" not in result:
        reasons.append("handling_disposition is missing")
    elif disposition is None:
        reasons.append("handling_disposition is None")
    elif disposition not in ("automated_handling", "human_review"):
        reasons.append("handling_disposition is invalid")

    for indicator in FAILURE_INDICATORS:
        if indicator not in result:
            reasons.append(indicator + " is missing")
        elif not isinstance(result[indicator], bool):
            reasons.append(indicator + " is not a Boolean")

    if not isinstance(result.get("pii_detection_completed"), bool):
        reasons.append("pii_detection_completed is missing or not a Boolean")
    pii_detected = result.get("pii_detected", None)
    if "pii_detected" not in result:
        reasons.append("pii_detected is missing")
    elif pii_detected is not None and not isinstance(pii_detected, bool):
        reasons.append("pii_detected is not a Boolean or null")
    failure_kind = result.get("failure_kind", None)
    if "failure_kind" not in result:
        reasons.append("failure_kind is missing")
    elif failure_kind not in ("detection", "redaction", None):
        reasons.append("failure_kind is invalid")
    if "ticket_type" not in result:
        reasons.append("ticket_type is missing")
    elif result["ticket_type"] is not None and not _valid_ticket_type(result["ticket_type"]):
        reasons.append("ticket_type is not one of the seven in-scope categories")
    if "confidence_score" not in result:
        reasons.append("confidence_score is missing")
    elif (result["confidence_score"] is not None
          and not _valid_confidence_value(result["confidence_score"])):
        reasons.append("confidence_score is not a finite number in [0.0, 1.0]")
    if not isinstance(result.get("model"), str):
        reasons.append("model is missing or not a string")
    if not isinstance(result.get("decision_id"), str):
        reasons.append("result decision_id is missing or not a string")
    elif isinstance(entry.get("decision_id"), str) and result["decision_id"] != entry["decision_id"]:
        reasons.append("decision_id mismatch between top-level and result fields")

    true_indicators = [name for name in FAILURE_INDICATORS
                       if result.get(name) is True]
    if status == "failed" and len(true_indicators) == 0:
        reasons.append("classification_status 'failed' with no failure indicator True")
    if status == "failed" and len(true_indicators) > 1:
        reasons.append("classification_status 'failed' with more than one failure indicator True")
    if status in ("completed", "skipped") and true_indicators:
        reasons.append("classification_status '" + status
                       + "' with a failure indicator True")

    if status == "completed":
        if routing is None:
            reasons.append("classification_status 'completed' with no routing decision")
        elif isinstance(routing, dict):
            route = routing.get("route")
            if route not in ROUTES:
                reasons.append("completed status with an unknown route")
            if not isinstance(routing.get("rule_id"), str):
                reasons.append("routing_decision rule_id is missing or not a string")
            elif routing.get("rule_id") == "no_match_fallback":
                reasons.append("routing_decision rule_id 'no_match_fallback' is malformed for a new-schema record")
            if not isinstance(routing.get("reason"), str):
                reasons.append("routing_decision reason is missing or not a string")
            if route == "automated_response" and disposition != "automated_handling":
                reasons.append("completed automated_response with disposition not automated_handling")
            if route == "human_agent" and disposition != "human_review":
                reasons.append("completed human_agent with disposition not human_review")
        if result.get("ticket_type") is None:
            reasons.append("completed record with null ticket_type")
        if result.get("confidence_score") is None:
            reasons.append("completed record with null confidence_score")
        if "handling_reason" in result:
            reasons.append("completed record carries handling_reason")
        if "skip_reason" in result:
            reasons.append("completed record carries skip_reason")
        if result.get("model_skip") is True:
            reasons.append("completed record with model_skip True")

    if status == "failed":
        if routing is not None:
            reasons.append("classification_status 'failed' with a routing decision")
        if disposition == "automated_handling":
            reasons.append("failed status with automated handling")
        if "skip_reason" in result:
            reasons.append("failed record carries skip_reason")
        if result.get("model_skip") is True:
            reasons.append("failed record with model_skip True")
        if "handling_reason" not in result or not isinstance(result.get("handling_reason"), str):
            reasons.append("failed record without handling_reason")

    if status == "skipped":
        skip_reason = result.get("skip_reason")
        if skip_reason not in ("empty_input", "no_meaningful_text"):
            reasons.append("skipped status without a valid skip reason")
        if routing is not None:
            reasons.append("skipped status with a routing decision")
        if disposition == "automated_handling":
            reasons.append("skipped status with automated handling")
        if "handling_reason" not in result or not isinstance(result.get("handling_reason"), str):
            reasons.append("skipped record without handling_reason")
        if skip_reason == "empty_input" and result.get("model_skip") is not False:
            reasons.append("empty-input record with model_skip not False")
        if skip_reason == "no_meaningful_text" and result.get("model_skip") is not True:
            reasons.append("no-meaningful-text record with model_skip not True")

    if status == "failed" and len(true_indicators) == 1:
        indicator = true_indicators[0]
        ticket_type = result.get("ticket_type")
        confidence = result.get("confidence_score")
        if indicator == "api_failed":
            if ticket_type is not None or confidence is not None:
                reasons.append("api_failed record with non-null ticket_type or confidence_score")
            if result.get("handling_reason") != _REASON_API_FAILED:
                reasons.append("api_failed record with a handling_reason that does not agree")
        elif indicator == "model_output_invalid":
            if ticket_type is not None or confidence is not None:
                reasons.append("model_output_invalid record with non-null ticket_type or confidence_score")
            if result.get("handling_reason") != _REASON_MODEL_OUTPUT_INVALID:
                reasons.append("model_output_invalid record with a handling_reason that does not agree")
        elif indicator == "client_not_initialized":
            if ticket_type is not None or confidence is not None:
                reasons.append("client_not_initialized record with non-null ticket_type or confidence_score")
            if result.get("handling_reason") != _REASON_CLIENT_NOT_INITIALIZED:
                reasons.append("client_not_initialized record with a handling_reason that does not agree")
        elif indicator == "preprocessing_failed":
            if ticket_type is not None or confidence is not None:
                reasons.append("preprocessing_failed record with non-null ticket_type or confidence_score")
            if failure_kind == "detection":
                if result.get("handling_reason") != _REASON_DETECTION_FAILED:
                    reasons.append("detection failure with a handling_reason that does not agree")
                if entry.get("ticket") != "[Ticket withheld: PII detection failed]":
                    reasons.append("detection failure without the withheld ticket marker")
            elif failure_kind == "redaction":
                expected = (_REASON_REDACTION_PATTERN if pii_detected is True
                            else _REASON_REDACTION_NO_PATTERN)
                if result.get("handling_reason") != expected:
                    reasons.append("redaction failure with a handling_reason that does not agree")
                if entry.get("ticket") != "[Ticket withheld: PII redaction failed]":
                    reasons.append("redaction failure without the withheld ticket marker")
            else:
                reasons.append("preprocessing_failed record without a detection or redaction failure_kind")
        elif indicator == "evaluator_failed":
            kind = _evaluator_failure_kind(entry)
            if kind is None:
                reasons.append("evaluator_failed record with a handling_reason that does not agree")
            elif kind == "no_match":
                if not _valid_ticket_type(ticket_type) or not _valid_confidence_value(confidence):
                    reasons.append("evaluator no-match failure without valid model-produced fields")
            elif kind == "pii_invariant":
                if not _valid_ticket_type(ticket_type) or not _valid_confidence_value(confidence):
                    reasons.append("evaluator PII invariant failure without valid model-produced fields")
                if entry.get("ticket") != "[Ticket withheld: PII state unavailable]":
                    reasons.append("PII invariant failure without the withheld ticket marker")
            elif kind == "invalid_input":
                field = _invalid_input_field(entry)
                if field not in ("ticket_type", "confidence_score", "pii_detected"):
                    reasons.append("evaluator invalid-input failure naming an unknown field")
                elif field == "ticket_type":
                    if ticket_type is not None:
                        reasons.append("evaluator invalid-input failure retaining the named field ticket_type")
                    if not _valid_confidence_value(confidence):
                        reasons.append("evaluator invalid-input failure without a valid retained confidence_score")
                elif field == "confidence_score":
                    if confidence is not None:
                        reasons.append("evaluator invalid-input failure retaining the named field confidence_score")
                    if not _valid_ticket_type(ticket_type):
                        reasons.append("evaluator invalid-input failure without a valid retained ticket_type")
                elif field == "pii_detected":
                    if not _valid_ticket_type(ticket_type) or not _valid_confidence_value(confidence):
                        reasons.append("evaluator invalid-input failure without valid model-produced fields")

    if status == "skipped":
        if result.get("ticket_type") is not None or result.get("confidence_score") is not None:
            reasons.append("skipped record with non-null ticket_type or confidence_score")
        skip_reason = result.get("skip_reason")
        if skip_reason == "empty_input":
            if result.get("handling_reason") != _REASON_EMPTY_INPUT:
                reasons.append("empty-input record with a handling_reason that does not agree")
            if entry.get("ticket") != "":
                reasons.append("empty-input record with a non-empty ticket")
        elif skip_reason == "no_meaningful_text":
            if result.get("handling_reason") != _REASON_MODEL_SKIP:
                reasons.append("no-meaningful-text record with a handling_reason that does not agree")

    if isinstance(entry.get("detection_failed"), bool) and isinstance(entry.get("redaction_failed"), bool):
        if entry["detection_failed"] != (failure_kind == "detection"):
            reasons.append("detection_failed does not agree with failure_kind")
        if entry["redaction_failed"] != (failure_kind == "redaction"):
            reasons.append("redaction_failed does not agree with failure_kind")
    if result.get("preprocessing_failed") is True and failure_kind not in ("detection", "redaction"):
        reasons.append("preprocessing_failed record without a detection or redaction failure_kind")
    if result.get("preprocessing_failed") is False and failure_kind is not None:
        reasons.append("failure_kind present on a record without a preprocessing failure")

    detection_completed = result.get("pii_detection_completed")
    if status == "completed":
        if detection_completed is not True or not isinstance(pii_detected, bool):
            reasons.append("completed record without completed PII detection and a Boolean pii_detected")
        if failure_kind is not None:
            reasons.append("completed record with a failure_kind")
    elif status == "failed" and result.get("preprocessing_failed") is True and failure_kind == "detection":
        if detection_completed is not False or pii_detected is not None:
            reasons.append("detection failure without pii_detection_completed False and pii_detected None")
    elif status == "failed" and result.get("preprocessing_failed") is True and failure_kind == "redaction":
        if detection_completed is not True or not isinstance(pii_detected, bool):
            reasons.append("redaction failure without pii_detection_completed True and a Boolean pii_detected")
    elif status == "failed":
        if (result.get("evaluator_failed") is True
                and result.get("handling_reason") == routing_policy.PII_INVARIANT_REASON):
            # PII invariant violation (Section 3.8, Test 48): the PII
            # state is unknown by definition, so pii_detected is None.
            # The spec does not pin pii_detection_completed for this
            # sub-case (the router writes False; a record may carry
            # True), so either value is accepted here.
            if pii_detected is not None:
                reasons.append("PII invariant failure without pii_detected None")
        elif detection_completed is not True or not isinstance(pii_detected, bool):
            reasons.append("failed record without completed PII detection and a Boolean pii_detected")
        if failure_kind is not None:
            reasons.append("failed record with a failure_kind but no preprocessing failure")
    elif status == "skipped" and result.get("skip_reason") == "empty_input":
        if detection_completed is not False or pii_detected is not None:
            reasons.append("empty-input record without pii_detection_completed False and pii_detected None")
        if failure_kind is not None:
            reasons.append("empty-input record with a failure_kind")
    elif status == "skipped":
        if detection_completed is not True or not isinstance(pii_detected, bool):
            reasons.append("no-meaningful-text record without completed PII detection and a Boolean pii_detected")
        if failure_kind is not None:
            reasons.append("no-meaningful-text record with a failure_kind")

    pii_types = entry.get("pii_types", None)
    if pii_detected is True:
        if not isinstance(pii_types, list) or not pii_types or not all(isinstance(item, str) for item in pii_types):
            reasons.append("pii_detected True without a non-empty pii_types list")
    elif pii_detected is False or pii_detected is None:
        if pii_types is not None and pii_types != []:
            reasons.append("pii_detected not True with a non-empty pii_types list")
        elif isinstance(pii_types, list) and any(not isinstance(item, str) for item in pii_types):
            reasons.append("pii_types is not a list of strings")

    return reasons


def classify_legacy(entry):
    """Classifies a legacy record (no schema_version) under Section 10.

    Returns a dict with: "category" (one of legacy_uninterpretable,
    legacy_insufficient_information, legacy_unrecognized,
    derived_automated_handling, derived_human_review), "reason"
    (specific), "derived_disposition" ("automated_handling",
    "human_review", or None), "field_errors" (a list of field-specific
    errors for present but invalid optional fields), "pii" (Yes, No, or
    Unknown), and "rule_order" (the limited rule-order check outcome:
    "consistent", "inconsistent", "not_checked", with a reason).
    New-schema validation rules are never applied to legacy records.
    """
    outcome = {"category": None, "reason": "", "derived_disposition": None,
               "field_errors": [], "pii": "Unknown",
               "rule_order": {"status": "not_checked", "reason": ""}}
    result = _result(entry)

    for field in ("decision_id", "ticket", "timestamp"):
        if not isinstance(entry.get(field), str):
            outcome["category"] = "legacy_uninterpretable"
            outcome["reason"] = field + " is missing or not a string"
            return outcome
    if not isinstance(entry.get("result"), dict):
        outcome["category"] = "legacy_uninterpretable"
        outcome["reason"] = "result is missing or not an object"
        return outcome

    routing = result.get("routing_decision", None)
    routing_present = "routing_decision" in result
    if routing_present:
        if (not isinstance(routing, dict)
                or not isinstance(routing.get("route"), str)
                or not isinstance(routing.get("reason"), str)):
            outcome["category"] = "legacy_insufficient_information"
            outcome["reason"] = "routing_decision present but malformed"
            outcome["field_errors"].append("legacy routing field error")
            return outcome

    ticket_type = result.get("ticket_type", None)
    if "ticket_type" in result and ticket_type is not None:
        if not _valid_ticket_type(ticket_type):
            outcome["field_errors"].append("unrecognized legacy ticket type")
    confidence = result.get("confidence_score", None)
    if "confidence_score" in result and confidence is not None:
        if not _valid_confidence_value(confidence):
            outcome["field_errors"].append("invalid legacy confidence value")
    contains_pii = result.get("contains_pii", None)
    if "contains_pii" in result and contains_pii is not None:
        if not isinstance(contains_pii, bool):
            outcome["field_errors"].append("legacy PII field error")
    if contains_pii is True:
        outcome["pii"] = "Yes"
    elif contains_pii is False:
        outcome["pii"] = "No"

    if not routing_present:
        outcome["category"] = "legacy_insufficient_information"
        outcome["reason"] = "routing information missing"
        return outcome

    route = routing["route"]
    reason = routing["reason"]
    if reason not in HISTORICAL_REASONS or route not in ROUTES or EXPECTED_ROUTE.get(reason) != route:
        outcome["category"] = "legacy_unrecognized"
        outcome["reason"] = "unrecognized route or reason"
        return outcome

    outcome["derived_disposition"] = ("human_review" if route == "human_agent"
                                      else "automated_handling")
    outcome["category"] = ("derived_human_review" if route == "human_agent"
                           else "derived_automated_handling")
    outcome["reason"] = ""
    return outcome

def _legacy_rule_order(entry, policy):
    """The limited legacy rule-order consistency check (Section 10.4).

    Evaluates the historical rules in order against the record's field
    values (ticket_type, confidence_score, contains_pii mapped to
    pii_detected) and checks that the recorded reason's rule is the
    first matching rule. Returns {"status", "reason"} with status one
    of "consistent", "inconsistent", "not_checked". The check is not
    performed for the fail-safe reason (it maps to no rule), when the
    historical policy cannot be loaded, or when a field the evaluator
    reaches is missing or invalid.
    """
    result = _result(entry)
    reason = result.get("routing_decision", {}).get("reason")
    if reason == 'no matching rule; defaulted to human review':
        return {"status": "not_checked",
                "reason": "fail-safe reason has no rule to compare"}
    rule_id = None
    for candidate_id, candidate_reason in _HISTORICAL_REASON_BY_RULE.items():
        if candidate_reason == reason:
            rule_id = candidate_id
            break
    if rule_id is None:
        return {"status": "not_checked",
                "reason": "recorded reason is not a historical rule reason"}
    if policy is None:
        return {"status": "not_checked",
                "reason": "historical policy artifact unavailable for rule-order check"}
    fields = {
        "ticket_type": result.get("ticket_type"),
        "confidence_score": result.get("confidence_score"),
        "pii_detected": result.get("contains_pii"),
    }
    try:
        decision, failure = routing_policy.evaluate(policy, fields)
    except Exception:
        return {"status": "not_checked",
                "reason": "rule-order check could not be evaluated"}
    if failure is not None:
        field = failure.get("field")
        if failure.get("handling_reason") == routing_policy.PII_INVARIANT_REASON:
            return {"status": "not_checked",
                    "reason": "rule-order check cannot be performed: pii state missing or invalid"}
        return {"status": "not_checked",
                "reason": "rule-order check cannot be performed: "
                          + str(field) + " missing or invalid"}
    if decision is None:
        return {"status": "not_checked",
                "reason": "rule-order check produced no decision"}
    if decision["rule_id"] == rule_id:
        return {"status": "consistent", "reason": ""}
    return {"status": "inconsistent",
            "reason": "recorded reason is not the first matching rule"}


def _check(status, reason=""):
    """A single validation check result."""
    return {"status": status, "reason": reason}


def validate_record(entry, policy_dir, repo_root, scope_path):
    """Validates one record and returns the structured result (G5).

    The structured result carries the schema, the malformed reasons,
    the reporting category, the disposition and its display label, the
    five validation checks (Section 11.5), the findings (Section 11.4),
    the legacy classification where applicable, and the unavailable
    provenance dimensions (Section 12.1). Tests assert on this object,
    not on rendered text. The CLI renders it.
    """
    validation = {
        "schema": None,
        "malformed": [],
        "category": None,
        "disposition": None,
        "disposition_label": "Not established",
        "checks": {
            "policy_artifact_integrity": _check("Not applicable"),
            "record_to_artifact_binding": _check("Not applicable"),
            "historical_policy_consistency": _check("Not applicable"),
            "historical_evaluator_validation": _check("Not applicable"),
            "current_evaluator_compatibility": _check("Not applicable"),
        },
        "findings": [],
        "legacy": None,
        "unavailable_provenance": [],
    }

    if "schema_version" not in entry:
        validation["schema"] = "legacy"
        legacy = classify_legacy(entry)
        validation["legacy"] = legacy
        validation["category"] = legacy["category"]
        if legacy["derived_disposition"] == "human_review":
            validation["disposition"] = "human_review"
            validation["disposition_label"] = "Human review (derived from historical routing)"
        elif legacy["derived_disposition"] == "automated_handling":
            validation["disposition"] = "automated_handling"
            validation["disposition_label"] = "Automated handling (derived from historical routing)"
        if legacy["category"] in ("derived_human_review", "derived_automated_handling"):
            try:
                historical = routing_policy.load_policy(policy_dir / "v1.0.yaml")
            except (ValueError, OSError):
                historical = None
            legacy["rule_order"] = _legacy_rule_order(entry, historical)
            if legacy["rule_order"]["status"] == "inconsistent":
                validation["findings"].append("legacy_policy_inconsistency")
        return validation

    if not _is_int(entry.get("schema_version")):
        validation["schema"] = "malformed_schema_version"
        validation["malformed"] = ["schema_version is not an integer"]
        validation["category"] = "malformed"
        validation["findings"] = ["malformed"]
        return validation

    if entry["schema_version"] != 1:
        validation["schema"] = "unrecognized"
        validation["category"] = "unrecognized_schema"
        validation["findings"] = ["unrecognized schema version"]
        return validation

    validation["schema"] = "new"
    result = _result(entry)
    malformed = validate_new_schema(entry)
    validation["malformed"] = malformed
    if malformed:
        validation["findings"] = ["malformed"]

    if entry.get("evaluator_revision") == "unknown":
        validation["unavailable_provenance"].append("evaluator revision provenance unavailable")
    if entry.get("evaluator_revision_status") == "unknown":
        validation["unavailable_provenance"].append("evaluator revision status provenance unavailable")
    if (entry.get("routing_policy_fingerprint") == "unknown"
            or entry.get("routing_policy_version") == "unknown"):
        validation["unavailable_provenance"].append("policy provenance unavailable")

    resolution = resolve_policy(policy_dir, entry.get("routing_policy_version"),
                                entry.get("routing_policy_fingerprint"))
    validation["checks"]["policy_artifact_integrity"] = resolution["check1"]
    status = result.get("classification_status")
    if status == "completed":
        validation["checks"]["record_to_artifact_binding"] = resolution["check2"]

    if malformed:
        validation["category"] = "malformed"
        if isinstance(result.get("handling_disposition"), str):
            validation["disposition"] = result["handling_disposition"]
            validation["disposition_label"] = (
                "Automated handling" if result["handling_disposition"] == "automated_handling"
                else "Human review required")
        return validation

    if status == "completed":
        route = _route(entry)
        if route == "automated_response":
            validation["category"] = "automated_handling"
            validation["disposition"] = "automated_handling"
            validation["disposition_label"] = "Automated handling"
        else:
            validation["category"] = "classification_human_review"
            validation["disposition"] = "human_review"
            validation["disposition_label"] = "Human review required"
    elif status == "failed":
        validation["category"] = "fail_closed_human_review"
        validation["disposition"] = "human_review"
        validation["disposition_label"] = "Human review required"
    elif status == "skipped":
        validation["category"] = "skipped"
        validation["disposition"] = "human_review"
        validation["disposition_label"] = "Human review required"

    if status != "completed":
        return validation

    fields = {
        "ticket_type": result.get("ticket_type"),
        "confidence_score": result.get("confidence_score"),
        "pii_detected": result.get("pii_detected"),
    }
    recorded = _routing(entry)

    if (resolution["check1"]["status"] != "Verified"
            or resolution["check2"]["status"] != "Matched"):
        if resolution["check1"]["status"] != "Verified":
            reason = resolution["check1"]["reason"]
        else:
            reason = resolution["check2"]["reason"]
        validation["checks"]["historical_policy_consistency"] = _check("Unavailable", reason)
        validation["checks"]["historical_evaluator_validation"] = _check("Unavailable", reason)
        if "unvalidatable" not in validation["findings"]:
            validation["findings"].append("unvalidatable")
    else:
        historical = resolution["policy"]
        try:
            decision, failure = routing_policy.evaluate(historical, fields)
        except Exception:
            decision, failure = None, {"handling_reason": "current evaluator could not evaluate the record"}
        if failure is not None:
            validation["checks"]["historical_policy_consistency"] = _check(
                "Unavailable", "current evaluator could not evaluate the record")
            if "unvalidatable" not in validation["findings"]:
                validation["findings"].append("unvalidatable")
        else:
            computed_tuple = (decision["rule_id"], decision["route"], decision["reason"])
            recorded_tuple = (recorded.get("rule_id"), recorded.get("route"), recorded.get("reason"))
            if computed_tuple == recorded_tuple:
                validation["checks"]["historical_policy_consistency"] = _check("Consistent")
            else:
                policy_tuples = {(rule.rule_id, rule.route, rule.reason)
                                 for rule in historical.rules}
                policy_reasons = {rule.reason for rule in historical.rules}
                if recorded_tuple not in policy_tuples and recorded.get("reason") not in policy_reasons:
                    reason = "unrecognized reason"
                elif recorded_tuple in policy_tuples:
                    reason = "recorded decision is not the first matching rule"
                else:
                    reason = "tuple does not match one exact rule in the historical policy"
                validation["checks"]["historical_policy_consistency"] = _check("Inconsistent", reason)
                validation["findings"].append("policy_inconsistency")

        revision_status = entry.get("evaluator_revision_status")
        revision = entry.get("evaluator_revision")
        if revision_status == "working_tree_modified":
            validation["checks"]["historical_evaluator_validation"] = _check(
                "Unavailable", "exact evaluator implementation cannot be established")
            if "unvalidatable" not in validation["findings"]:
                validation["findings"].append("unvalidatable")
        elif revision_status == "unknown" or revision == "unknown":
            validation["checks"]["historical_evaluator_validation"] = _check(
                "Unavailable", "environment evidence unavailable")
            if "unvalidatable" not in validation["findings"]:
                validation["findings"].append("unvalidatable")
        else:
            manifest, manifest_reason = _read_manifest(repo_root, revision)
            if manifest is None:
                validation["checks"]["historical_evaluator_validation"] = _check(
                    "Unavailable", manifest_reason)
                if "unvalidatable" not in validation["findings"]:
                    validation["findings"].append("unvalidatable")
            elif manifest.get("evaluator_version") != entry.get("evaluator_version"):
                validation["checks"]["historical_evaluator_validation"] = _check(
                    "Unavailable", "environment evidence mismatch")
                if "unvalidatable" not in validation["findings"]:
                    validation["findings"].append("unvalidatable")
            elif entry.get("evaluator_version") != routing_policy.EVALUATOR_VERSION:
                validation["checks"]["historical_evaluator_validation"] = _check(
                    "Unavailable", "historical evaluator cannot be reproduced")
                if "unvalidatable" not in validation["findings"]:
                    validation["findings"].append("unvalidatable")
            else:
                head = _git_head_revision(repo_root)
                matches = _evaluator_source_matches_revision(repo_root, revision)
                if head != revision or matches is not True:
                    validation["checks"]["historical_evaluator_validation"] = _check(
                        "Unavailable", "historical evaluator cannot be reproduced")
                    if "unvalidatable" not in validation["findings"]:
                        validation["findings"].append("unvalidatable")
                else:
                    try:
                        decision, failure = routing_policy.evaluate(historical, fields)
                    except Exception:
                        decision, failure = None, {"handling_reason": "historical evaluator could not evaluate the record"}
                    if failure is not None:
                        validation["checks"]["historical_evaluator_validation"] = _check(
                            "Unavailable", "historical evaluator could not evaluate the record")
                        if "unvalidatable" not in validation["findings"]:
                            validation["findings"].append("unvalidatable")
                    else:
                        computed_tuple = (decision["rule_id"], decision["route"], decision["reason"])
                        recorded_tuple = (recorded.get("rule_id"), recorded.get("route"), recorded.get("reason"))
                        if computed_tuple == recorded_tuple:
                            validation["checks"]["historical_evaluator_validation"] = _check("Validated")
                        else:
                            validation["checks"]["historical_evaluator_validation"] = _check("Mismatch")
                            validation["findings"].append("evaluator_mismatch")

    current_policy, current_reason = resolve_current_policy(policy_dir, scope_path)
    if current_policy is None:
        validation["checks"]["current_evaluator_compatibility"] = _check("Unavailable", current_reason)
        if "unvalidatable" not in validation["findings"]:
            validation["findings"].append("unvalidatable")
    else:
        try:
            decision, failure = routing_policy.evaluate(current_policy, fields)
        except Exception:
            decision, failure = None, {"handling_reason": "current evaluator could not evaluate the record"}
        if failure is not None:
            validation["checks"]["current_evaluator_compatibility"] = _check(
                "Unavailable", "current evaluator could not evaluate the record")
            if "unvalidatable" not in validation["findings"]:
                validation["findings"].append("unvalidatable")
        elif decision["route"] == _route(entry):
            validation["checks"]["current_evaluator_compatibility"] = _check("Compatible")
        else:
            validation["checks"]["current_evaluator_compatibility"] = _check("Incompatible")

    return validation

class FallbackLogViewer:
    """Interactive viewer for decision log entries."""

    def __init__(self, log_path: Path = None, policy_dir: Path = None,
                 scope_path: Path = None, repo_root: Path = None):
        """Initialize the viewer with a log file, a log directory, or the default log root.

        A path pointing at a file loads only that file. A path pointing
        at a directory loads that directory's log files: the legacy
        fallback_log.jsonl first when present, then the logs/ day files
        in lexicographic order, then any other *.jsonl files directly in
        the directory. No path loads the project root the same way.
        policy_dir, scope_path, and repo_root default to the project
        layout; they are parameters so tests can point the viewer at
        fixture policies, configuration, and repositories.
        """
        self.log_path = log_path if log_path is not None else _PROJECT_ROOT
        self.policy_dir = policy_dir if policy_dir is not None else _POLICY_DIR
        self.scope_path = scope_path if scope_path is not None else _SCOPE_PATH
        self.repo_root = repo_root if repo_root is not None else _PROJECT_ROOT
        self.entries = []
        self.load_entries()

    def _collect_log_files(self):
        """Returns the log files to load, in load order, for the configured path."""
        path = self.log_path
        if path.is_file():
            return [path]
        if not path.is_dir():
            return []
        files = []
        legacy = path / "fallback_log.jsonl"
        if legacy.is_file():
            files.append(legacy)
        logs_dir = path / "logs"
        if logs_dir.is_dir():
            files.extend(sorted(logs_dir.glob("*.jsonl")))
        for other in sorted(path.glob("*.jsonl")):
            if other != legacy:
                files.append(other)
        return files

    def load_entries(self):
        """Load all entries from the configured log files as one logical log."""
        files = self._collect_log_files()
        if not files:
            if not self.log_path.exists():
                print(f"  Warning: Log file not found: {self.log_path}")
                print("    No decision log entries to display.")
            return

        for log_file in files:
            with log_file.open("r") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        print("  Warning: Skipping malformed log entry")
                        continue
                    if not isinstance(entry, dict):
                        print("  Warning: Skipping malformed log entry")
                        continue
                    parsed = _parse_timestamp(entry)
                    if parsed is not None:
                        entry["timestamp_parsed"] = parsed
                    self.entries.append(entry)

        # Stable sort by timestamp ascending, oldest first. Entries with
        # a missing timestamp sort after timestamped entries, preserving
        # global load order across the legacy file and day files.
        def sort_key(entry):
            parsed = entry.get("timestamp_parsed")
            if parsed is None:
                return (1, datetime.min.replace(tzinfo=timezone.utc))
            return (0, parsed)

        self.entries.sort(key=sort_key)
        print(f"Loaded {len(self.entries)} decision log entries")

    def validation_for(self, entry):
        """Returns the structured validation result for one entry (G5).

        The result is computed once per entry and cached on the entry
        dict, so filters keep each entry with its validation and the
        statistics and display agree. The cached key is removed only
        when entries are reloaded.
        """
        validation = entry.get("_validation")
        if validation is None:
            validation = validate_record(entry, self.policy_dir,
                                         self.repo_root, self.scope_path)
            entry["_validation"] = validation
        return validation

    def validate_entries(self):
        """Validates every loaded entry and returns the list of results."""
        return [self.validation_for(entry) for entry in self.entries]

    def filter_by_date_range(self, days: int):
        """Filter entries within the last N days."""
        cutoff_date = datetime.now(timezone.utc) - timedelta(days=days)
        self.entries = [
            e for e in self.entries
            if "timestamp_parsed" in e and e["timestamp_parsed"] >= cutoff_date
        ]
        print(f"Filtered to last {days} days: {len(self.entries)} entries")

    def filter_by_confidence(self, min_confidence: float, max_confidence: float = 1.0):
        """Filter entries by confidence score range."""
        self.entries = [
            e for e in self.entries
            if _valid_confidence(e) is not None
            and min_confidence <= _valid_confidence(e) <= max_confidence
        ]
        print(f"Filtered by confidence [{min_confidence}-{max_confidence}]: {len(self.entries)} entries")

    def filter_by_category(self, category: str):
        """Filter entries by ticket classification category."""
        self.entries = [
            e for e in self.entries
            if _result(e).get("ticket_type") == category
        ]
        print(f"Filtered by category '{category}': {len(self.entries)} entries")

    def filter_by_status(self, status: str):
        """Filter entries by classification_status (completed, failed, skipped)."""
        self.entries = [
            e for e in self.entries
            if _result(e).get("classification_status") == status
        ]
        print(f"Filtered by status '{status}': {len(self.entries)} entries")

    def filter_by_pii(self, contains_pii: bool = True):
        """Filter entries that contain (or don't contain) PII, by strict Boolean identity.

        New-schema records use pii_detected; legacy records use
        contains_pii. A missing, null, or non-Boolean value never
        matches either way.
        """
        def matches(entry):
            validation = self.validation_for(entry)
            if validation["schema"] == "new":
                value = _result(entry).get("pii_detected")
            elif validation["schema"] == "legacy":
                value = _result(entry).get("contains_pii")
            else:
                return False
            return value is contains_pii

        self.entries = [e for e in self.entries if matches(e)]
        pii_status = "with" if contains_pii else "without"
        print(f"Filtered {pii_status} PII: {len(self.entries)} entries")

    def filter_by_routing(self, route: str):
        """Filter entries by routing decision route. Missing routing_decision excludes the entry."""
        self.entries = [e for e in self.entries if _route(e) == route]
        print(f"Filtered by route '{route}': {len(self.entries)} entries")

    def filter_by_decision_id(self, value: str):
        """Filter entries by exact decision ID. A non-string stored value never matches."""
        self.entries = [e for e in self.entries if _exact_match(e.get("decision_id"), value)]
        print(f"Filtered by decision ID '{value}': {len(self.entries)} entries")

    def filter_by_source_ticket_id(self, value: str):
        """Filter entries by exact source ticket ID. A non-string stored value never matches."""
        self.entries = [e for e in self.entries if _exact_match(e.get("source_ticket_id"), value)]
        print(f"Filtered by source ticket ID '{value}': {len(self.entries)} entries")

    def filter_by_subject(self, value: str):
        """Filter entries by case-insensitive substring on the subject. A non-string never matches."""
        needle = value.lower()
        self.entries = [e for e in self.entries if _substring_match(e.get("subject"), needle)]
        print(f"Filtered by subject '{value}': {len(self.entries)} entries")

    def filter_by_sender(self, value: str):
        """Filter entries by case-insensitive substring on the sender. A non-string never matches."""
        needle = value.lower()
        self.entries = [e for e in self.entries if _substring_match(e.get("sender"), needle)]
        print(f"Filtered by sender '{value}': {len(self.entries)} entries")

    def filter_by_sender_domain(self, value: str):
        """Filter entries by exact sender domain, lowercased on both sides. A non-string never matches."""
        needle = value.lower() if isinstance(value, str) else None
        self.entries = [
            e for e in self.entries
            if isinstance(e.get("sender_domain"), str)
            and needle is not None
            and e["sender_domain"].lower() == needle
        ]
        print(f"Filtered by sender domain '{value}': {len(self.entries)} entries")

    def filter_by_text(self, value: str):
        """Filter entries by case-insensitive substring across subject plus ticket text."""
        needle = value.lower()

        def matches(entry):
            for field in (entry.get("subject"), entry.get("ticket")):
                if isinstance(field, str) and needle in field.lower():
                    return True
            return False

        self.entries = [e for e in self.entries if matches(e)]
        print(f"Filtered by text '{value}': {len(self.entries)} entries")

    def generate_summary_stats(self):
        """Generate and display summary statistics, and return them as a dict.

        The statistics describe the parseable records available in the
        log files, not a guaranteed complete population of all attempts.
        Handling statistics count dispositions and derive from
        classification_status and handling_disposition together
        (Section 11.2). Malformed records and records whose disposition
        cannot be established are excluded from handling statistics.
        Derived legacy dispositions are counted separately from
        persisted dispositions. Validation statistics count validation
        outcomes per applicable check only (Section 11.2).
        """
        validations = self.validate_entries()
        total_parseable = len(self.entries)
        counts = Counter()
        failure_counts = Counter()
        skip_counts = Counter()
        malformed_reasons = Counter()
        check_counts = {name: Counter() for name in (
            "policy_artifact_integrity", "record_to_artifact_binding",
            "historical_policy_consistency", "historical_evaluator_validation",
            "current_evaluator_compatibility")}
        finding_counts = Counter()
        confidence_values = []
        confidence_by_route = {"human_agent": [], "automated_response": []}
        pii_count = 0
        completed_decisions = 0

        for entry, validation in zip(self.entries, validations):
            result = _result(entry)
            counts[validation["category"]] += 1
            for finding in validation["findings"]:
                finding_counts[finding] += 1
            for reason in validation["malformed"]:
                malformed_reasons[reason] += 1
            for name, check in validation["checks"].items():
                check_counts[name][check["status"]] += 1

            if validation["schema"] == "new" and not validation["malformed"]:
                if result.get("pii_detected") is True:
                    pii_count += 1
                for indicator in FAILURE_INDICATORS:
                    if result.get(indicator) is True:
                        failure_counts[indicator] += 1
                        if indicator == "preprocessing_failed":
                            failure_counts["preprocessing_" + str(result.get("failure_kind"))] += 1
                if validation["category"] == "skipped":
                    skip_counts[result.get("skip_reason")] += 1
                if validation["category"] in ("automated_handling", "classification_human_review"):
                    completed_decisions += 1
                    confidence = _valid_confidence(entry)
                    if confidence is not None:
                        confidence_values.append(confidence)
                        confidence_by_route[_route(entry)].append(confidence)
            elif validation["schema"] == "legacy":
                if result.get("contains_pii") is True:
                    pii_count += 1

        human = counts["classification_human_review"]
        automated = counts["automated_handling"]
        human_routing_rate = None
        if completed_decisions > 0:
            human_routing_rate = human / completed_decisions
        average_confidence = None
        if confidence_values:
            average_confidence = sum(confidence_values) / len(confidence_values)
        average_confidence_by_route = {}
        for route_name in ("human_agent", "automated_response"):
            values = confidence_by_route[route_name]
            average_confidence_by_route[route_name] = (
                sum(values) / len(values) if values else None
            )

        stats = {
            "total_parseable": total_parseable,
            "malformed": counts["malformed"],
            "unrecognized_schema": counts["unrecognized_schema"],
            "automated_handling": automated,
            "classification_human_review": human,
            "fail_closed_human_review": counts["fail_closed_human_review"],
            "skipped": counts["skipped"],
            "skipped_empty_input": skip_counts["empty_input"],
            "skipped_no_meaningful_text": skip_counts["no_meaningful_text"],
            "derived_automated_handling": counts["derived_automated_handling"],
            "derived_human_review": counts["derived_human_review"],
            "legacy_uninterpretable": counts["legacy_uninterpretable"],
            "legacy_insufficient_information": counts["legacy_insufficient_information"],
            "legacy_unrecognized": counts["legacy_unrecognized"],
            "completed_decisions": completed_decisions,
            "human": human,
            "automated": automated,
            "human_routing_rate": human_routing_rate,
            "average_confidence": average_confidence,
            "average_confidence_by_route": average_confidence_by_route,
            "pii_count": pii_count,
            "api_failed": failure_counts["api_failed"],
            "preprocessing_failed": failure_counts["preprocessing_failed"],
            "preprocessing_failed_detection": failure_counts["preprocessing_detection"],
            "preprocessing_failed_redaction": failure_counts["preprocessing_redaction"],
            "model_output_invalid": failure_counts["model_output_invalid"],
            "client_not_initialized": failure_counts["client_not_initialized"],
            "evaluator_failed": failure_counts["evaluator_failed"],
            "incomplete_routing": sum(
                1 for entry, validation in zip(self.entries, validations)
                if validation["schema"] == "new"
                and _result(entry).get("classification_status") == "completed"
                and _result(entry).get("routing_decision") is None),
            "validation": {name: dict(counter) for name, counter in check_counts.items()},
            "findings": dict(finding_counts),
            "malformed_reasons": dict(malformed_reasons),
        }

        print("\n" + "=" * 70)
        print("DECISION LOG SUMMARY STATISTICS")
        print("=" * 70)

        print(f"\nTotal Parseable Entries: {total_parseable}")

        categories = Counter(
            _result(e).get("ticket_type")
            if isinstance(_result(e).get("ticket_type"), str)
            else "unknown"
            for e in self.entries
        )
        print("\nClassification Distribution:")
        for category, count in categories.most_common():
            percentage = (count / total_parseable) * 100 if total_parseable else 0
            print(f"   {category:20s}: {count:4d} ({percentage:5.1f}%)")

        print("\nHandling (persisted dispositions):")
        print(f"   Automated handling:              {automated}")
        print(f"   Classification human review:     {human}")
        print(f"   Fail-closed human review:        {counts['fail_closed_human_review']}")
        print(f"   Skipped:                         {counts['skipped']} "
              f"(empty_input {skip_counts['empty_input']}, "
              f"no_meaningful_text {skip_counts['no_meaningful_text']})")
        print(f"   Completed decisions:             {completed_decisions}")
        if human_routing_rate is None:
            print("   Human Routing Rate: Unavailable")
        else:
            print(f"   Human Routing Rate: {human_routing_rate:.1%} ({human}/{completed_decisions})")

        print("\nHandling (derived from legacy records):")
        print(f"   Automated handling (derived):    {counts['derived_automated_handling']}")
        print(f"   Human review (derived):          {counts['derived_human_review']}")

        print("\nConfidence Scores (completed new-schema records):")
        if average_confidence is None:
            print("   Average: Unavailable")
        else:
            print(f"   Average: {average_confidence:.2f}")
        for route_name in ("human_agent", "automated_response"):
            route_average = average_confidence_by_route[route_name]
            if route_average is None:
                print(f"   Average ({route_name}): Unavailable")
            else:
                print(f"   Average ({route_name}): {route_average:.2f}")

        pii_percentage = (pii_count / total_parseable) * 100 if total_parseable else 0
        print("\nPII Detection:")
        print(f"   Tickets with PII: {pii_count} ({pii_percentage:.1f}%)")

        print("\nFailures (fail-closed human review, by category):")
        print(f"   API failures: {failure_counts['api_failed']}")
        print(f"   Preprocessing failures: {failure_counts['preprocessing_failed']} "
              f"(detection {failure_counts['preprocessing_detection']}, "
              f"redaction {failure_counts['preprocessing_redaction']})")
        print(f"   Model-output validation failures: {failure_counts['model_output_invalid']}")
        print(f"   Client-initialization failures: {failure_counts['client_not_initialized']}")
        print(f"   Evaluator failures: {failure_counts['evaluator_failed']}")

        print("\nMalformed and uninterpretable records (excluded from handling statistics):")
        print(f"   Malformed new-schema records: {counts['malformed']}")
        print(f"   incomplete_routing (a subset of malformed records): {stats['incomplete_routing']}")
        print(f"   Unrecognized schema version: {counts['unrecognized_schema']}")
        print(f"   Legacy structurally uninterpretable: {counts['legacy_uninterpretable']}")
        print(f"   Legacy insufficient information: {counts['legacy_insufficient_information']}")
        print(f"   Legacy unrecognized route or reason: {counts['legacy_unrecognized']}")

        print("\nValidation checks (per applicable check only):")
        for name, counter in check_counts.items():
            outcomes = ", ".join(f"{outcome}: {count}" for outcome, count in sorted(counter.items()))
            print(f"   {name}: {outcomes if outcomes else 'no applicable records'}")

        print("\nFindings:")
        for finding, count in sorted(finding_counts.items()):
            print(f"   {finding}: {count}")

        if any("timestamp_parsed" in e for e in self.entries):
            timestamps = [e["timestamp_parsed"] for e in self.entries if "timestamp_parsed" in e]
            oldest = min(timestamps)
            newest = max(timestamps)
            print("\nDate Range:")
            print(f"   Oldest: {oldest.strftime('%Y-%m-%d %H:%M:%S')}")
            print(f"   Newest: {newest.strftime('%Y-%m-%d %H:%M:%S')}")

        print("\nNote: statistics describe the parseable records available")
        print("in the log files, not a guaranteed complete population of")
        print("all attempts. A lower Human Routing Rate is not automatically")
        print("an improvement: it could mean less oversight.")
        print("=" * 70 + "\n")
        return stats

    def display_entries(self, limit: int = None):
        """Display entries in a human-readable format."""
        if not self.entries:
            print("No entries to display")
            return

        entries_to_show = self.entries[:limit] if limit else self.entries

        print("\n" + "=" * 70)
        print("DECISION LOG ENTRIES")
        print("=" * 70 + "\n")

        for i, entry in enumerate(entries_to_show, 1):
            result = _result(entry)
            validation = self.validation_for(entry)
            ticket_text = entry.get("ticket")
            timestamp = entry.get("timestamp", "N/A")
            subject = entry.get("subject")
            route = _route(entry)
            reason = _reason(entry)
            if reason is None:
                handling = result.get("handling_reason")
                reason = handling if isinstance(handling, str) else None
            if validation["schema"] == "legacy" and reason in HISTORICAL_REASON_EXPLANATION:
                reason = HISTORICAL_REASON_EXPLANATION[reason]

            print(f"Entry #{i}")
            print(f"{'─' * 70}")
            print(f"Timestamp:   {timestamp}")
            print(f"Decision ID: {entry.get('decision_id', 'N/A')}")
            print(f"Schema:      {validation['schema']}")
            print(f"Status:      {result.get('classification_status', 'N/A')}")
            print(f"Category:    {result.get('ticket_type', 'N/A')}")
            print(f"Confidence:  {result.get('confidence_score', 'N/A')}")
            print(f"PII:         {_pii_display(entry, validation['schema'])}")
            print(f"Route:       {route if route is not None else 'N/A'}")
            print(f"Reason:      {reason if reason is not None else 'Unavailable'}")
            print(f"Handled by:  {validation['disposition_label']}")
            if validation["malformed"]:
                print("Malformed:")
                for malformed_reason in validation["malformed"]:
                    print(f"   - {malformed_reason}")
            if validation["schema"] == "legacy" and validation["legacy"] is not None:
                legacy = validation["legacy"]
                if legacy["field_errors"]:
                    print("Legacy field errors:")
                    for field_error in legacy["field_errors"]:
                        print(f"   - {field_error}")
                if legacy["category"] in ("legacy_uninterpretable",
                                          "legacy_insufficient_information",
                                          "legacy_unrecognized"):
                    print(f"Legacy:      {legacy['category']}: {legacy['reason']}")
                if legacy["rule_order"]["status"] == "inconsistent":
                    print(f"Legacy:      rule-order inconsistency: {legacy['rule_order']['reason']}")
            checks = validation["checks"]
            print("Validation:")
            for name in ("policy_artifact_integrity", "record_to_artifact_binding",
                         "historical_policy_consistency", "historical_evaluator_validation",
                         "current_evaluator_compatibility"):
                check = checks[name]
                line = f"   {name}: {check['status']}"
                if check["reason"]:
                    line += f" ({check['reason']})"
                print(line)
            if validation["unavailable_provenance"]:
                print("Unavailable provenance:")
                for dimension in validation["unavailable_provenance"]:
                    print(f"   - {dimension}")
            if isinstance(subject, str) and subject:
                print(f"Subject:     {subject}")
            else:
                preview = ticket_text if isinstance(ticket_text, str) else ""
                print(f"Subject:     {preview[:200]}{'...' if len(preview) > 200 else ''}")
            print("Ticket Text:")
            text = ticket_text if isinstance(ticket_text, str) else "N/A"
            print(f"   {text[:200]}{'...' if len(text) > 200 else ''}")
            print()

        if limit and len(self.entries) > limit:
            print(f"... and {len(self.entries) - limit} more entries")

        print("=" * 70 + "\n")

    def export_to_csv(self, output_path: Path):
        """Export filtered entries to a CSV file.

        Exported values are formula-protected: a cell whose final string
        starts with =, +, -, or @, after stripping leading whitespace,
        is prefixed with a single quote. This is a practical mitigation
        for common spreadsheet formula interpretation, not a universal
        guarantee across every spreadsheet application and CSV import
        method. The stored log entries are not changed.
        """
        if not self.entries:
            print("  No entries to export")
            return

        with output_path.open("w", newline="", encoding="utf-8") as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=CSV_COLUMNS)

            writer.writeheader()
            for entry in self.entries:
                result = _result(entry)
                route = _route(entry)
                reason = _reason(entry)
                writer.writerow({
                    "timestamp": _protect_cell(entry.get("timestamp", "")),
                    "decision_id": _protect_cell(entry.get("decision_id", "")),
                    "classification_status": _protect_cell(result.get("classification_status", "")),
                    "ticket_type": _protect_cell(result.get("ticket_type", "")),
                    "confidence_score": _protect_cell(result.get("confidence_score", "")),
                    "pii_detected": _protect_cell(result.get("pii_detected", "")),
                    "contains_pii": _protect_cell(result.get("contains_pii", "")),
                    "ticket_text": _protect_cell(entry.get("ticket", "")),
                    "subject": _protect_cell(entry.get("subject", "")),
                    "sender": _protect_cell(entry.get("sender", "")),
                    "sender_domain": _protect_cell(entry.get("sender_domain", "")),
                    "source_ticket_id": _protect_cell(entry.get("source_ticket_id", "")),
                    "route": _protect_cell(route if route is not None else ""),
                    "rule_id": _protect_cell(_rule_id(entry) if _rule_id(entry) is not None else ""),
                    "reason": _protect_cell(reason if reason is not None else ""),
                    "handling_disposition": _protect_cell(result.get("handling_disposition", "")),
                    "handling_reason": _protect_cell(result.get("handling_reason", "")),
                    "skip_reason": _protect_cell(result.get("skip_reason", "")),
                    "routing_policy_version": _protect_cell(entry.get("routing_policy_version", "")),
                    "routing_policy_fingerprint": _protect_cell(entry.get("routing_policy_fingerprint", "")),
                    "evaluator_version": _protect_cell(entry.get("evaluator_version", "")),
                    "evaluator_revision": _protect_cell(entry.get("evaluator_revision", "")),
                    "evaluator_revision_status": _protect_cell(entry.get("evaluator_revision_status", "")),
                })

        print(f"Exported {len(self.entries)} entries to {output_path}")

def main():
    """Main entry point for the decision log viewer."""
    parser = argparse.ArgumentParser(
        description="Vigil Decision Log Viewer - ISO/IEC 42001 Compliance Tool. "
            "Reads the decision log, day files plus the legacy fallback log. "
            "The default view is all entries; use --route human_agent for the "
            "human review queue. Exported values are formula-protected: a cell "
            "whose final string starts with =, +, -, or @ is prefixed with a "
            "single quote, as a practical mitigation for common spreadsheet "
            "formula interpretation, not a universal guarantee.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # View all decision entries
  python tools/fallback_viewer.py

  # View the human review queue
  python tools/fallback_viewer.py --route human_agent

  # View entries from last 7 days
  python tools/fallback_viewer.py --date-range 7

  # View low-confidence entries
  python tools/fallback_viewer.py --max-confidence 0.3

  # View only PII-flagged tickets
  python tools/fallback_viewer.py --contains-pii

  # View failed classifications
  python tools/fallback_viewer.py --status failed

  # Search by decision ID, subject, or text
  python tools/fallback_viewer.py --decision-id 11111111-1111-4111-8111-111111111111
  python tools/fallback_viewer.py --subject password
  python tools/fallback_viewer.py --search "reset my password"

  # Export filtered results to CSV
  python tools/fallback_viewer.py --date-range 30 --export decision_report.csv
        """
    )

    parser.add_argument(
        "--log-path",
        type=Path,
        default=None,
        help="Path to a log file or a log directory (default: project logs/ plus legacy fallback_log.jsonl)"
    )

    parser.add_argument(
        "--policy-dir",
        type=Path,
        default=None,
        help="Path to the routing policy directory (default: governance/config/routing_policies)"
    )

    parser.add_argument(
        "--scope-path",
        type=Path,
        default=None,
        help="Path to the configuration file naming the current policy (default: governance/config/scope.yaml)"
    )

    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Path to the repository root for Git and manifest evidence (default: project root)"
    )

    parser.add_argument(
        "--date-range",
        type=int,
        metavar="DAYS",
        help="Show entries from last N days"
    )

    parser.add_argument(
        "--min-confidence",
        type=float,
        default=0.0,
        metavar="X",
        help="Filter by minimum confidence score (default: 0.0)"
    )

    parser.add_argument(
        "--max-confidence",
        type=float,
        default=1.0,
        metavar="X",
        help="Filter by maximum confidence score (default: 1.0)"
    )

    parser.add_argument(
        "--category",
        type=str,
        metavar="CAT",
        help="Filter by ticket category"
    )

    parser.add_argument(
        "--status",
        type=str,
        choices=["completed", "failed", "skipped"],
        metavar="STATUS",
        help="Filter by classification status: completed, failed, or skipped"
    )

    parser.add_argument(
        "--contains-pii",
        action="store_true",
        help="Show only PII-flagged tickets"
    )

    parser.add_argument(
        "--no-pii",
        action="store_true",
        help="Show only tickets WITHOUT PII"
    )

    parser.add_argument(
        "--route",
        type=str,
        choices=["human_agent", "automated_response"],
        metavar="ROUTE",
        help="Filter by routing decision: human_agent or automated_response"
    )

    parser.add_argument(
        "--decision-id",
        type=str,
        metavar="ID",
        help="Filter by exact decision ID"
    )

    parser.add_argument(
        "--source-ticket-id",
        type=str,
        metavar="ID",
        help="Filter by exact source ticket ID"
    )

    parser.add_argument(
        "--subject",
        type=str,
        metavar="TEXT",
        help="Filter by case-insensitive substring on the subject"
    )

    parser.add_argument(
        "--sender",
        type=str,
        metavar="TEXT",
        help="Filter by case-insensitive substring on the sender"
    )

    parser.add_argument(
        "--sender-domain",
        type=str,
        metavar="DOMAIN",
        help="Filter by exact sender domain, lowercased on both sides"
    )

    parser.add_argument(
        "--search",
        type=str,
        metavar="TEXT",
        help="Filter by case-insensitive substring across subject plus ticket text"
    )

    parser.add_argument(
        "--limit",
        type=int,
        metavar="N",
        help="Limit number of entries displayed"
    )

    parser.add_argument(
        "--export",
        type=Path,
        metavar="FILE",
        help="Export filtered results to CSV file"
    )

    parser.add_argument(
        "--stats-only",
        action="store_true",
        help="Show only summary statistics (no individual entries)"
    )

    args = parser.parse_args()

    # Initialize viewer
    viewer = FallbackLogViewer(args.log_path, policy_dir=args.policy_dir,
                               scope_path=args.scope_path,
                               repo_root=args.repo_root)

    # Apply filters
    if args.date_range:
        viewer.filter_by_date_range(args.date_range)

    if args.min_confidence > 0.0 or args.max_confidence < 1.0:
        viewer.filter_by_confidence(args.min_confidence, args.max_confidence)

    if args.category:
        viewer.filter_by_category(args.category)

    if args.status:
        viewer.filter_by_status(args.status)

    if args.contains_pii:
        viewer.filter_by_pii(contains_pii=True)

    if args.no_pii:
        viewer.filter_by_pii(contains_pii=False)

    if args.route:
        viewer.filter_by_routing(args.route)

    if args.decision_id:
        viewer.filter_by_decision_id(args.decision_id)

    if args.source_ticket_id:
        viewer.filter_by_source_ticket_id(args.source_ticket_id)

    if args.subject:
        viewer.filter_by_subject(args.subject)

    if args.sender:
        viewer.filter_by_sender(args.sender)

    if args.sender_domain:
        viewer.filter_by_sender_domain(args.sender_domain)

    if args.search:
        viewer.filter_by_text(args.search)

    # Display results
    viewer.generate_summary_stats()

    if not args.stats_only:
        viewer.display_entries(limit=args.limit)

    # Export if requested
    if args.export:
        viewer.export_to_csv(args.export)


if __name__ == "__main__":
    main()
