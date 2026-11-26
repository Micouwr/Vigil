"""Router: classification pipeline per Rev11.

classify_ticket runs the full pipeline in the G2 order: empty-input
check, metadata validation, ID assignment, PII preprocessing,
meaningful-text check, model call, model-output validation, evaluator
invocation, persistence. Every path that passes metadata validation
assigns a decision ID and persists a record. A metadata validation
failure is an unexpected exception (G1): no result, no record.

The router writes the three-field model (classification_status,
routing_decision, handling_disposition) and the five failure
indicators. It never writes contains_pii (retired, Section 6.5).
The routing policy is loaded at startup from the versioned artifact
(governance/config/routing_policies/v1.0.yaml) through the shared
module bot_engine.routing_policy; the old string-format
escalation_rules in scope.yaml are removed (G8).
"""
import importlib
import json
import math
import os
import subprocess
import uuid
import yaml
from pathlib import Path
from dotenv import load_dotenv
from google import genai
from google.auth import exceptions as auth_exceptions
from google.genai import errors as genai_errors
from google.genai import types
from risk_controls.pii_filters import redact_pii, detect_pii_types, REDACTION_TOKENS, PII_PATTERNS
from datetime import datetime, timezone

from bot_engine import routing_policy

# --- Configuration Loading ---

def get_project_root() -> Path:
    """Returns the project root directory."""
    return Path(__file__).parent.parent

def _validate_config(config: dict):
    """Validates scope.yaml: required keys present, values sane.

    Raises ValueError on a config that cannot support safe routing. Called by
    load_config, so a broken config fails loudly at import instead of silently
    degrading governance at runtime.
    """
    if not isinstance(config, dict):
        raise ValueError("scope.yaml did not load as a mapping")
    bot_config = config.get("bot_config")
    if not isinstance(bot_config, dict):
        raise ValueError("scope.yaml is missing the 'bot_config' section")
    if not bot_config.get("model_name"):
        raise ValueError("scope.yaml bot_config.model_name must be a non-empty string")
    ticket_types = config.get("ticket_types")
    if not isinstance(ticket_types, list) or not ticket_types:
        raise ValueError("scope.yaml ticket_types must be a non-empty list")
    policy_version = config.get("routing_policy_version")
    if not isinstance(policy_version, str) or not routing_policy.is_valid_version(policy_version):
        raise ValueError("scope.yaml routing_policy_version must be a version string")

def load_config(config_path: Path | None = None):
    """Loads the main configuration from the YAML file."""
    config_path = config_path or get_project_root() / "governance" / "config" / "scope.yaml"
    with config_path.open("r") as f:
        loaded = yaml.safe_load(f)
    _validate_config(loaded)
    return loaded

# Load configuration and environment variables
config = load_config()
bot_config = config.get("bot_config", {})
TICKET_TYPES = config.get("ticket_types", [])
MODEL_NAME = bot_config.get("model_name", "gemini-3.8-flash")
ROUTING_POLICY_VERSION = config.get("routing_policy_version")

# Load and validate the routing policy at startup. A malformed policy
# raises ValueError here, so the application fails loudly and no
# classification is attempted without a usable policy (Section 7.1).
POLICY = routing_policy.load_policy(
    get_project_root() / "governance" / "config" / "routing_policies"
    / routing_policy.artifact_filename(ROUTING_POLICY_VERSION))

load_dotenv(get_project_root() / ".env")

# --- Gemini API Initialization ---

try:
    client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))
except (TypeError, ValueError) as e:
    print(f"Error: Gemini API key not configured. Please set GEMINI_API_KEY in a .env file. Details: {e}")
    client = None


class ModelOutputValidationError(ValueError):
    """A controlled model-output validation failure.

    Raised only for output the model returned that fails validation:
    malformed JSON, a missing or invalid category, a missing,
    non-numeric, Boolean, non-finite, or out-of-range confidence. It is
    a ValueError subclass, so direct callers that catch ValueError still
    see it. The model block in classify_ticket catches this type
    specifically, so a plain ValueError from prompt preparation or
    response processing is a programming error and propagates as
    classify_failed instead of becoming model_output_invalid.
    """


class ClientNotInitializedError(Exception):
    """The Gemini client was not initialized, so no request was made.

    A configuration failure, not a provider request failure. classify_ticket
    catches it separately from ConnectionError and
    ModelOutputValidationError, setting client_not_initialized True
    (Section 4.3).
    """


def _provider_error_types() -> tuple[type[Exception], ...]:
    """Exception types the provider call raises for a genuine failure.

    Service failures surface as google.genai.errors.APIError (ClientError
    for 4xx, ServerError for 5xx) or as UnknownApiResponseError when the
    service returns a response the SDK cannot interpret. Transport
    failures surface as the installed HTTP library's TransportError
    (httpx or its httpx2 fork; the active transport in this environment
    is httpx2). A google-auth TransportError is included for the
    credential-refresh path; the configured authentication is an API key,
    so no refresh runs and that type is not expected to occur, but it is
    a genuine transport failure the SDK treats as transient. A
    programming error in the call itself (for example a TypeError from a
    bad argument) is not in this set, so it propagates as classify_failed
    instead of being relabelled as an API failure.
    """
    types: list[type[Exception]] = [
        genai_errors.APIError,
        genai_errors.UnknownApiResponseError,
    ]
    for library in ("httpx", "httpx2"):
        try:
            module = importlib.import_module(library)
        except ImportError:
            continue
        transport_error = getattr(module, "TransportError", None)
        if transport_error is not None:
            types.append(transport_error)
    types.append(auth_exceptions.TransportError)
    return tuple(types)


_PROVIDER_ERROR_TYPES = _provider_error_types()

# --- Handling reasons (Section 4.5, exact values) ---

REASON_EMPTY_INPUT = "No meaningful ticket content was available; human review required as the deterministic handling."
REASON_MODEL_SKIP = "No meaningful text remained after PII redaction; human review required as the deterministic handling."
REASON_API_FAILED = "The API call failed; human review required as the fail-closed handling."
REASON_MODEL_OUTPUT_INVALID = "The model response did not meet Vigil's requirements; human review required as the fail-closed handling."
REASON_PII_DETECTION_FAILED = "PII screening could not be completed; human review required as a safeguard."
REASON_PII_REDACTION_FAILED_DETECTED = "A configured PII pattern was detected and PII redaction failed; human review required."
REASON_PII_REDACTION_FAILED_CLEAN = "PII redaction failed; human review required as a safeguard."
REASON_CLIENT_NOT_INITIALIZED = "The AI client was not initialized; human review required as a safeguard."

# --- Core Functions ---

def prepare_prompt(ticket_text: str) -> str:
    """Loads the prompt template and formats it with categories and the ticket text."""
    prompt_path = get_project_root() / "prompts" / "classification_prompt.txt"
    with prompt_path.open("r") as f:
        prompt_template = f.read()

    categories_str = ", ".join(TICKET_TYPES)
    return f"{prompt_template.format(categories=categories_str)}\n\nTicket: {ticket_text}"

def _strip_json_fence(response_text: str) -> str:
    """Removes an optional Markdown fenced-code wrapper around a JSON response."""
    stripped = response_text.strip()
    if stripped.startswith("```"):
        stripped = stripped[3:]
        if stripped.startswith("json"):
            stripped = stripped[4:]
        stripped = stripped.strip()
        if stripped.endswith("```"):
            stripped = stripped[:-3]
    return stripped.strip()

def invoke_llm(prompt: str) -> dict:
    """Invokes the Gemini model and returns the parsed JSON response.

    Only the provider call itself is wrapped in the provider-failure
    handler, and only the identifiable provider failure types in
    _PROVIDER_ERROR_TYPES are converted to a ConnectionError, so a
    programming error in the call itself propagates instead of being
    relabelled as an API failure. Response handling sits outside that
    handler. Fence stripping and JSON parsing are distinct operations:
    a programming error in _strip_json_fence propagates as
    classify_failed, while malformed JSON from the model is a controlled
    model-output validation failure that raises
    ModelOutputValidationError. An uninitialized client raises
    ClientNotInitializedError, a separate category (Section 4.3).
    """
    if not client:
        raise ClientNotInitializedError("Gemini client is not initialized. Check API key.")

    try:
        response = client.models.generate_content(
            model=MODEL_NAME,
            contents=prompt,
            config=types.GenerateContentConfig(
                temperature=0.1,
                http_options=types.HttpOptions(timeout=30000)
            )
        )
    except _PROVIDER_ERROR_TYPES as e:
        raise ConnectionError(f"API call to Gemini failed: {e}") from e
    # Extract text from response
    response_text = _strip_json_fence(response.text)
    # Assuming response text is a JSON string
    try:
        return json.loads(response_text)
    except json.JSONDecodeError as e:
        raise ModelOutputValidationError(f"LLM returned malformed JSON: {response_text[:200]}") from e

def process_llm_response(result: dict) -> tuple[str, float]:
    """Extracts and validates category and confidence from the LLM response.

    The category must be a string and one of the seven in-scope
    categories; an invalid or missing category is a model-output
    validation failure and is rejected, not coerced to "unknown" with
    confidence 0.0 (Section 4.1). The confidence must be a JSON number
    (an int or a float, not a Boolean), finite, and in [0.0, 1.0]; a
    missing, Boolean, non-numeric, non-finite, or out-of-range
    confidence raises ModelOutputValidationError (Section 4.7).
    """
    if not isinstance(result, dict):
        raise ModelOutputValidationError("LLM response is not a JSON object")
    category = result.get("category")
    confidence = result.get("confidence")

    if not isinstance(category, str) or category not in TICKET_TYPES:
        raise ModelOutputValidationError(f"LLM returned an invalid category: {category!r}")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        raise ModelOutputValidationError(f"LLM returned a non-numeric confidence: {confidence!r}")
    confidence = float(confidence)
    if not math.isfinite(confidence):
        raise ModelOutputValidationError(f"LLM returned a non-finite confidence: {confidence!r}")
    if not 0.0 <= confidence <= 1.0:
        raise ModelOutputValidationError(f"LLM returned confidence outside 0.0 to 1.0: {confidence}")

    return category, confidence

# --- Evaluator provenance (Section 9.7) ---

_GIT_TIMEOUT = 10
_EVALUATOR_ENTRY = "bot_engine/routing_policy.py"

def _run_git(args, cwd):
    """Runs a git command with a 10-second timeout (G4).

    Returns (returncode, stdout bytes), or None when git is unavailable
    or the call times out. A timeout is treated as unknown, never clean.
    """
    try:
        proc = subprocess.run(["git"] + args, cwd=str(cwd),
                              capture_output=True, timeout=_GIT_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (proc.returncode, proc.stdout)

def _git_revision(repo_root):
    """The full 40-character SHA-1 HEAD revision, or "unknown"."""
    out = _run_git(["rev-parse", "HEAD"], repo_root)
    if out is None:
        return "unknown"
    code, stdout = out
    if code != 0:
        return "unknown"
    try:
        rev = stdout.decode("ascii").strip()
    except UnicodeDecodeError:
        return "unknown"
    if len(rev) == 40 and all(ch in "0123456789abcdef" for ch in rev):
        return rev
    return "unknown"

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

def _evaluator_provenance(repo_root):
    """Returns (evaluator_revision, evaluator_revision_status).

    Runtime Git detection (G6): the revision is `git rev-parse HEAD`;
    "unknown" when git is unavailable, the root is not a repository,
    or the revision is not a 40-character SHA-1. The status is
    established by the working-tree check below (Section 9.7).
    """
    revision = _git_revision(repo_root)
    if revision == "unknown":
        return ("unknown", "unknown")
    return (revision, _working_tree_status(repo_root, revision))

def _working_tree_status(repo_root, revision):
    """verified_clean, working_tree_modified, or unknown (Section 9.7).

    The evaluator source scope is the union of the transitive closure
    computed from the committed revision and the transitive closure
    computed from the working tree. A demonstrated source difference
    (a file added, modified, deleted, or renamed in the union scope)
    gives working_tree_modified. An inability to establish the state
    reliably gives unknown, never clean. verified_clean requires a
    complete scope, successful Git status collection, and no difference
    in the direct byte comparison of every file in the union scope.
    """
    entry_rel = _EVALUATOR_ENTRY
    entry_path = repo_root / entry_rel
    if not entry_path.is_file():
        if _git_object_exists(repo_root, revision, entry_rel):
            return "working_tree_modified"
        return "unknown"
    if _git_object_exists(repo_root, revision, entry_rel):
        try:
            committed_scope, committed_unresolved = routing_policy.discover_scope(
                entry_path, repo_root,
                reader=_git_reader(repo_root, revision),
                exists=_git_exists(repo_root, revision))
        except ValueError:
            return "unknown"
    else:
        committed_scope, committed_unresolved = set(), []
    try:
        working_scope, working_unresolved = routing_policy.discover_scope(
            entry_path, repo_root)
    except ValueError:
        return "unknown"
    for target in working_unresolved:
        if _target_in_commit(repo_root, revision, target):
            return "working_tree_modified"
    union = committed_scope | working_scope
    status_out = _run_git(["status", "--porcelain", "--untracked-files=all", "-z"],
                          repo_root)
    if status_out is None or status_out[0] != 0:
        return "unknown"
    if _parse_porcelain_z(status_out[1]) & union:
        return "working_tree_modified"
    for rel in union:
        committed = _git_show(repo_root, revision, rel)
        working = _read_working_file(repo_root, rel)
        if (committed is None) != (working is None):
            return "working_tree_modified"
        if committed is not None and committed != working:
            return "working_tree_modified"
    if committed_unresolved or working_unresolved:
        return "unknown"
    return "verified_clean"

# --- Result construction ---

def _make_result(*, decision_id, classification_status, routing_decision,
                 handling_disposition, ticket_type, confidence_score,
                 pii_detection_completed, pii_detected, failure_kind,
                 api_failed=False, preprocessing_failed=False,
                 model_output_invalid=False, client_not_initialized=False,
                 evaluator_failed=False, handling_reason=None,
                 skip_reason=None, model_skip=None):
    """Builds a result dict with every Rev11 result field (Section 5.3).

    handling_reason is set only for failed and skipped results.
    skip_reason is set only for skipped results. model_skip is set only
    where the spec requires a specific value (empty input False,
    no-meaningful-text True); for completed and failed records it is
    absent, which the viewer treats as equivalent to False (Section 4.4).
    """
    result = {
        "classification_status": classification_status,
        "routing_decision": routing_decision,
        "handling_disposition": handling_disposition,
        "ticket_type": ticket_type,
        "confidence_score": confidence_score,
        "model": MODEL_NAME,
        "decision_id": decision_id,
        "pii_detection_completed": pii_detection_completed,
        "pii_detected": pii_detected,
        "failure_kind": failure_kind,
        "api_failed": api_failed,
        "preprocessing_failed": preprocessing_failed,
        "model_output_invalid": model_output_invalid,
        "client_not_initialized": client_not_initialized,
        "evaluator_failed": evaluator_failed,
    }
    if handling_reason is not None:
        result["handling_reason"] = handling_reason
    if skip_reason is not None:
        result["skip_reason"] = skip_reason
    if model_skip is not None:
        result["model_skip"] = model_skip
    return result

# --- Logging: metadata validation, preparation, persistence ---

def _validate_metadata(subject, sender, source_ticket_id):
    """Validates and normalizes optional logging metadata.

    A value of None means absent. Any supplied value, meaning any value
    that is not None, is validated, including falsy non-strings such as 0
    or False, which raise TypeError and are never treated as absent. A
    supplied value that is not a string raises TypeError. A supplied string
    is stripped of leading and trailing whitespace, and a string that is
    empty or whitespace-only after stripping becomes None. A non-blank
    source ticket ID must be a string of at most 200 characters; a string
    longer than 200 characters raises ValueError. Returns the normalized
    (subject, sender, source_ticket_id) tuple. All of these are caller
    errors raised before any ID is assigned.
    """
    def _normalize(value, name):
        if value is None:
            return None
        if not isinstance(value, str):
            raise TypeError(f"{name} must be a string when supplied")
        stripped = value.strip()
        return stripped if stripped else None

    subject = _normalize(subject, "subject")
    sender = _normalize(sender, "sender")
    source_ticket_id = _normalize(source_ticket_id, "source_ticket_id")
    if source_ticket_id is not None and len(source_ticket_id) > 200:
        raise ValueError("source_ticket_id must be at most 200 characters")
    return subject, sender, source_ticket_id

def _validate_decision_id(result):
    """Validates the decision ID in a direct caller's result dict.

    Returns the canonical UUIDv4 string. A missing or non-string
    decision_id raises TypeError, and an empty or wrongly formatted
    decision_id raises ValueError, both before any write. The check parses
    with uuid.UUID(s) without a version argument, asserts version 4, and
    asserts the supplied string equals str(uuid.UUID(s)), so uppercase or
    unhyphenated forms are rejected.
    """
    decision_id = result.get("decision_id") if isinstance(result, dict) else None
    if decision_id is None:
        raise TypeError("result decision_id is missing")
    if not isinstance(decision_id, str):
        raise TypeError("result decision_id must be a string")
    if not decision_id:
        raise ValueError("result decision_id must not be empty")
    try:
        parsed = uuid.UUID(decision_id)
    except ValueError:
        raise ValueError("result decision_id is not a valid UUID")
    if parsed.version != 4:
        raise ValueError("result decision_id must be a UUIDv4")
    if decision_id != str(parsed):
        raise ValueError("result decision_id must use the canonical UUID string form")
    return decision_id

def _day_path(attempt_timestamp):
    """Returns the per-day log file path for the captured attempt timestamp."""
    return get_project_root() / "logs" / f"{attempt_timestamp.date().isoformat()}.jsonl"

def _extract_sender_domain(sender):
    """Extracts the first email domain from the original sender value.

    Uses the existing email pattern, requires a dot plus a 2-letter-or-longer
    ending, and returns the domain lowercased, or None when no email is
    present. The first email wins when more than one is present.
    """
    for label, pattern in PII_PATTERNS:
        if label != "email":
            continue
        match = pattern.search(sender)
        if match is None:
            return None
        return match.group(0).split("@", 1)[1].lower()
    return None

def _preprocess_metadata(subject, sender):
    """Redacts subject and sender once and extracts the sender domain.

    Runs in classify_ticket after metadata validation (Section 6.2).
    Returns (redacted_subject, redacted_sender, sender_domain). The
    redacted values and the domain are what persistence receives; the
    original subject and sender never reach the persistence layer.
    """
    redacted_subject = redact_pii(subject) if subject is not None else None
    redacted_sender = redact_pii(sender) if sender is not None else None
    sender_domain = _extract_sender_domain(sender) if sender is not None else None
    return redacted_subject, redacted_sender, sender_domain

def _prepare_primary_entry(stored_ticket, result, decision_id, attempt_timestamp,
                           redacted_subject=None, redacted_sender=None,
                           sender_domain=None, source_ticket_id=None,
                           pii_types=None, failure_kind=None):
    """Prepares one primary decision-record entry (persistence step 1).

    Receives only pre-processed values: the stored ticket (redacted text
    or a withheld marker), the result dict, and the pre-processed
    metadata. It performs no PII detection or redaction on any field and
    stores exactly what it is given (Section 6.2). The stored nested
    result carries decision_id but never the persistence fields
    logging_failed, record_status, record_failure_category, or
    persistence_error_type. The entry carries schema_version 1 and the
    policy and evaluator provenance (Section 5.2). pii_types is omitted
    when empty (G3). Returns a complete prepared entry, or raises: a
    preparation failure means no entry is persisted, partial or raw.
    """
    stored_result = {
        key: value for key, value in result.items()
        if key not in ("logging_failed", "record_status",
                       "record_failure_category", "persistence_error_type")
    }
    stored_result["decision_id"] = decision_id
    revision, revision_status = _evaluator_provenance(get_project_root())

    entry = {
        "schema_version": 1,
        "routing_policy_version": POLICY.version,
        "routing_policy_fingerprint": POLICY.fingerprint,
        "evaluator_version": routing_policy.EVALUATOR_VERSION,
        "evaluator_revision": revision,
        "evaluator_revision_status": revision_status,
        "decision_id": decision_id,
        "ticket": stored_ticket,
        "result": stored_result,
        "timestamp": attempt_timestamp.isoformat(),
        "detection_failed": failure_kind == "detection",
        "redaction_failed": failure_kind == "redaction",
    }
    if pii_types:
        entry["pii_types"] = pii_types
    if redacted_subject is not None:
        entry["subject"] = redacted_subject
    if redacted_sender is not None:
        entry["sender"] = redacted_sender
    if sender_domain is not None:
        entry["sender_domain"] = sender_domain
    if source_ticket_id is not None:
        entry["source_ticket_id"] = source_ticket_id
    return entry

def _persist_entry(entry, log_path):
    """Persistence steps 2 and 3: serialize, then write.

    Returns (recorded, failure_category, error_type): recorded True means
    the entry was written; otherwise the failure category is storage_failed
    and error_type is the exception type name only. Never raises for a
    persistence failure.
    """
    try:
        log_entry(log_path, entry)
    except Exception as e:
        return False, "storage_failed", type(e).__name__
    return True, None, None

def _apply_persistence_outcome(result, recorded, failure_category, error_type):
    """Sets the returned-result persistence fields from a persistence attempt."""
    if recorded:
        result["logging_failed"] = False
        result["record_status"] = "recorded"
    else:
        result["logging_failed"] = True
        result["record_status"] = "record_failed"
        result["record_failure_category"] = failure_category
        if error_type is not None:
            result["persistence_error_type"] = error_type

def _log_fallback_validated(stored_ticket, result, decision_id, attempt_timestamp,
                            redacted_subject=None, redacted_sender=None,
                            sender_domain=None, source_ticket_id=None,
                            pii_types=None, failure_kind=None):
    """Logs one primary decision record for pre-processed values.

    Performs the logging step for values that classify_ticket (or
    log_fallback) already pre-processed. Returns (recorded,
    failure_category, error_type): recorded True means the primary record
    was written; otherwise the failure category is
    privacy_preparation_failed for a step 1 preparation failure or
    storage_failed for a step 2 or step 3 failure, with
    persistence_error_type as the exception type name for storage failures
    and absent for preparation failures. Never raises for a persistence
    failure.
    """
    try:
        entry = _prepare_primary_entry(
            stored_ticket, result, decision_id, attempt_timestamp,
            redacted_subject=redacted_subject, redacted_sender=redacted_sender,
            sender_domain=sender_domain, source_ticket_id=source_ticket_id,
            pii_types=pii_types, failure_kind=failure_kind,
        )
    except Exception:
        return False, "privacy_preparation_failed", None
    return _persist_entry(entry, _day_path(attempt_timestamp))

def _persist_result(result, decision_id, attempt_timestamp, stored_ticket,
                    prepped_metadata, source_ticket_id, pii_types,
                    failure_kind, metadata_prep_failed):
    """One persistence attempt for a controlled result.

    When metadata preprocessing failed, no entry is written and the
    outcome is privacy_preparation_failed (the classification result is
    still returned). Otherwise the entry is prepared and written, and the
    outcome is applied to the result. Returns None.
    """
    if metadata_prep_failed:
        _apply_persistence_outcome(result, False, "privacy_preparation_failed", None)
        return
    redacted_subject, redacted_sender, sender_domain = prepped_metadata
    recorded, failure_category, error_type = _log_fallback_validated(
        stored_ticket, result, decision_id, attempt_timestamp,
        redacted_subject=redacted_subject, redacted_sender=redacted_sender,
        sender_domain=sender_domain, source_ticket_id=source_ticket_id,
        pii_types=pii_types, failure_kind=failure_kind,
    )
    _apply_persistence_outcome(result, recorded, failure_category, error_type)

def classify_ticket(ticket_text: str, subject=None, sender=None, source_ticket_id=None) -> dict:
    """
    Classifies a support ticket using the Gemini 3 Flash model with governance layers.

    Pipeline order (G2): empty-input check, metadata validation, ID
    assignment, PII preprocessing, meaningful-text check, model call,
    model-output validation, evaluator invocation, persistence. Every
    path that passes metadata validation assigns one UUIDv4 decision ID
    and one UTC timestamp and persists one record. A metadata validation
    failure is an unexpected exception (G1): no result, no record.

    PII preprocessing runs exactly once, before any model call, and
    produces the one authoritative result: redacted text, pii_types, and
    the PII fields. The original ticket text never reaches persistence.
    If preprocessing fails, the ticket fails closed to human review with
    no model call. The evaluator is invoked only for a completed
    classification (Section 9.4).

    The returned result carries the three-field model
    (classification_status, routing_decision, handling_disposition),
    the five failure indicators, and the persistence outcome fields.
    It never carries contains_pii (retired, Section 6.5).

    Complies with ISO/IEC 42001:2023 requirements for AI system operation and monitoring.
    """
    # Step 1: empty-input check. Whitespace-only input takes this path
    # (J7): strip first, and if nothing remains, the input is empty.
    if not ticket_text or not ticket_text.strip():
        # G2: the empty-input path validates metadata before ID assignment,
        # so an invalid subject on an empty ticket is a caller error (G1).
        subject, sender, source_ticket_id = _validate_metadata(subject, sender, source_ticket_id)
        decision_id = str(uuid.uuid4())
        attempt_timestamp = datetime.now(timezone.utc)
        try:
            prepped_metadata = _preprocess_metadata(subject, sender)
            metadata_prep_failed = False
        except Exception:
            prepped_metadata = (None, None, None)
            metadata_prep_failed = True
        empty_result = _make_result(
            decision_id=decision_id,
            classification_status="skipped",
            routing_decision=None,
            handling_disposition="human_review",
            ticket_type=None,
            confidence_score=None,
            pii_detection_completed=False,
            pii_detected=None,
            failure_kind=None,
            handling_reason=REASON_EMPTY_INPUT,
            skip_reason="empty_input",
            model_skip=False,
        )
        _persist_result(empty_result, decision_id, attempt_timestamp, "",
                        prepped_metadata, source_ticket_id, None, None,
                        metadata_prep_failed)
        return empty_result

    # Step 2: metadata validation, then step 3: ID assignment.
    subject, sender, source_ticket_id = _validate_metadata(subject, sender, source_ticket_id)
    decision_id = str(uuid.uuid4())
    attempt_timestamp = datetime.now(timezone.utc)
    try:
        prepped_metadata = _preprocess_metadata(subject, sender)
        metadata_prep_failed = False
    except Exception:
        prepped_metadata = (None, None, None)
        metadata_prep_failed = True

    # Step 4: PII preprocessing, exactly once, before any model call.
    # Detection reads the original text; redaction produces a separate
    # variable. ticket_text is never overwritten.
    pii_types = []
    failure_kind = None
    try:
        pii_types = detect_pii_types(ticket_text)
    except Exception:
        failure_kind = "detection"
    redacted_text = None
    if failure_kind is None:
        try:
            redacted_text = redact_pii(ticket_text)
        except Exception:
            failure_kind = "redaction"
    if failure_kind is not None:
        if failure_kind == "detection":
            failed_result = _make_result(
                decision_id=decision_id,
                classification_status="failed",
                routing_decision=None,
                handling_disposition="human_review",
                ticket_type=None,
                confidence_score=None,
                pii_detection_completed=False,
                pii_detected=None,
                failure_kind="detection",
                preprocessing_failed=True,
                handling_reason=REASON_PII_DETECTION_FAILED,
            )
            _persist_result(failed_result, decision_id, attempt_timestamp,
                            "[Ticket withheld: PII detection failed]",
                            prepped_metadata, source_ticket_id, None,
                            "detection", metadata_prep_failed)
        else:
            pii_detected = len(pii_types) > 0
            failed_result = _make_result(
                decision_id=decision_id,
                classification_status="failed",
                routing_decision=None,
                handling_disposition="human_review",
                ticket_type=None,
                confidence_score=None,
                pii_detection_completed=True,
                pii_detected=pii_detected,
                failure_kind="redaction",
                preprocessing_failed=True,
                handling_reason=(REASON_PII_REDACTION_FAILED_DETECTED
                                 if pii_detected
                                 else REASON_PII_REDACTION_FAILED_CLEAN),
            )
            _persist_result(failed_result, decision_id, attempt_timestamp,
                            "[Ticket withheld: PII redaction failed]",
                            prepped_metadata, source_ticket_id, pii_types,
                            "redaction", metadata_prep_failed)
        return failed_result
    pii_detected = len(pii_types) > 0

    # Step 5: meaningful-text check. Strip the redaction tokens and
    # whitespace; a ticket with nothing left skips the model call.
    remaining = redacted_text
    for token in REDACTION_TOKENS.values():
        remaining = remaining.replace(token, "")
    if not remaining.strip():
        skipped_result = _make_result(
            decision_id=decision_id,
            classification_status="skipped",
            routing_decision=None,
            handling_disposition="human_review",
            ticket_type=None,
            confidence_score=None,
            pii_detection_completed=True,
            pii_detected=pii_detected,
            failure_kind=None,
            handling_reason=REASON_MODEL_SKIP,
            skip_reason="no_meaningful_text",
            model_skip=True,
        )
        _persist_result(skipped_result, decision_id, attempt_timestamp,
                        redacted_text, prepped_metadata, source_ticket_id,
                        pii_types, None, metadata_prep_failed)
        return skipped_result

    # Steps 6 and 7: model call and model-output validation. Prompt
    # preparation sits outside the try: a programming error here (for
    # example a ValueError from a malformed prompt template) is an
    # unexpected classification exception and propagates as
    # classify_failed, not a controlled failure. Only the model call and
    # response processing are inside, and only their controlled failures
    # become failed results.
    prompt = prepare_prompt(redacted_text)
    try:
        llm_result = invoke_llm(prompt)
        category, confidence = process_llm_response(llm_result)
    except ClientNotInitializedError as e:
        failed_result = _make_result(
            decision_id=decision_id,
            classification_status="failed",
            routing_decision=None,
            handling_disposition="human_review",
            ticket_type=None,
            confidence_score=None,
            pii_detection_completed=True,
            pii_detected=pii_detected,
            failure_kind=None,
            client_not_initialized=True,
            handling_reason=REASON_CLIENT_NOT_INITIALIZED,
        )
        try:
            log_llm_error(ticket_text, str(e), decision_id=decision_id)
        except Exception:
            pass
        _persist_result(failed_result, decision_id, attempt_timestamp,
                        redacted_text, prepped_metadata, source_ticket_id,
                        pii_types, None, metadata_prep_failed)
        return failed_result
    except ConnectionError as e:
        failed_result = _make_result(
            decision_id=decision_id,
            classification_status="failed",
            routing_decision=None,
            handling_disposition="human_review",
            ticket_type=None,
            confidence_score=None,
            pii_detection_completed=True,
            pii_detected=pii_detected,
            failure_kind=None,
            api_failed=True,
            handling_reason=REASON_API_FAILED,
        )
        try:
            log_llm_error(ticket_text, str(e), decision_id=decision_id)
        except Exception:
            pass
        _persist_result(failed_result, decision_id, attempt_timestamp,
                        redacted_text, prepped_metadata, source_ticket_id,
                        pii_types, None, metadata_prep_failed)
        return failed_result
    except ModelOutputValidationError as e:
        failed_result = _make_result(
            decision_id=decision_id,
            classification_status="failed",
            routing_decision=None,
            handling_disposition="human_review",
            ticket_type=None,
            confidence_score=None,
            pii_detection_completed=True,
            pii_detected=pii_detected,
            failure_kind=None,
            model_output_invalid=True,
            handling_reason=REASON_MODEL_OUTPUT_INVALID,
        )
        try:
            log_llm_error(ticket_text, str(e), decision_id=decision_id)
        except Exception:
            pass
        _persist_result(failed_result, decision_id, attempt_timestamp,
                        redacted_text, prepped_metadata, source_ticket_id,
                        pii_types, None, metadata_prep_failed)
        return failed_result

    # Step 8: evaluator invocation, only for a completed classification.
    # The evaluator checks the PII precondition before any rule (Section 9.3).
    eval_input = {
        "ticket_type": category,
        "confidence_score": confidence,
        "pii_detected": pii_detected,
    }
    decision, failure = routing_policy.evaluate(POLICY, eval_input)
    if failure is not None:
        reason = failure["handling_reason"]
        field = failure.get("field")
        if field == "ticket_type":
            ticket_value = None
            confidence_value = confidence if _valid_confidence(confidence) else None
        elif field == "confidence_score":
            ticket_value = category if category in TICKET_TYPES else None
            confidence_value = None
        elif reason == routing_policy.PII_INVARIANT_REASON:
            ticket_value = category
            confidence_value = confidence
            failed_result = _make_result(
                decision_id=decision_id,
                classification_status="failed",
                routing_decision=None,
                handling_disposition="human_review",
                ticket_type=ticket_value,
                confidence_score=confidence_value,
                pii_detection_completed=False,
                pii_detected=None,
                failure_kind=None,
                evaluator_failed=True,
                handling_reason=reason,
            )
            _persist_result(failed_result, decision_id, attempt_timestamp,
                            "[Ticket withheld: PII state unavailable]",
                            prepped_metadata, source_ticket_id, None, None,
                            metadata_prep_failed)
            return failed_result
        else:
            ticket_value = category
            confidence_value = confidence
        failed_result = _make_result(
            decision_id=decision_id,
            classification_status="failed",
            routing_decision=None,
            handling_disposition="human_review",
            ticket_type=ticket_value,
            confidence_score=confidence_value,
            pii_detection_completed=True,
            pii_detected=pii_detected,
            failure_kind=None,
            evaluator_failed=True,
            handling_reason=reason,
        )
        _persist_result(failed_result, decision_id, attempt_timestamp,
                        redacted_text, prepped_metadata, source_ticket_id,
                        pii_types, None, metadata_prep_failed)
        return failed_result

    # Step 9: completed classification. The persisted confidence is the
    # exact model-produced value, so the viewer can reproduce the routing
    # decision from the persisted fields (Section 11.1). It is not rounded.
    handling = ("automated_handling" if decision["route"] == "automated_response"
                else "human_review")
    completed_result = _make_result(
        decision_id=decision_id,
        classification_status="completed",
        routing_decision=decision,
        handling_disposition=handling,
        ticket_type=category,
        confidence_score=confidence,
        pii_detection_completed=True,
        pii_detected=pii_detected,
        failure_kind=None,
    )
    _persist_result(completed_result, decision_id, attempt_timestamp,
                    redacted_text, prepped_metadata, source_ticket_id,
                    pii_types, None, metadata_prep_failed)
    return completed_result

def _valid_confidence(value):
    """Whether a confidence value independently satisfies the validation rules."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and 0.0 <= value <= 1.0

# --- Governance and Auditing ---

def log_entry(log_path: Path, entry: dict):
    """Appends a JSON entry to a specified log file.

    Serializes the entry before opening the file, so a serialization
    failure creates no file and no partial line. Then opens the file in
    append mode, writes the serialized line plus a newline in a single
    append operation, flushes, and closes. On POSIX systems a newly created
    log file is created with mode 0600 and a newly created parent directory
    with mode 0700, set at creation so the result does not depend on the
    process umask. On Windows, POSIX mode bits do not map to ACLs and a
    created file inherits the parent directory ACL.
    """
    serialized = json.dumps(entry)
    parent = log_path.parent
    if not parent.exists():
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(serialized + "\n")
        f.flush()

def log_llm_error(ticket_text: str, error_msg: str, decision_id=None):
    """Governance: Log when the AI model fails or returns an invalid response.

    The ticket preview is always redacted with redact_pii, and pii_types
    are derived from the original text and included when non-empty. The
    error message is always redacted. Redaction covers 4 PII types only,
    and applying the existing redaction function consistently does not
    guarantee all personal or sensitive information is removed. Redaction
    runs on the full text before truncating, so a PII value cut at the
    preview boundary cannot leak as a fragment. When decision_id is supplied
    it is included so the diagnostic entry can be correlated to the primary
    decision record; a direct call without decision_id omits the key.
    """
    entry = {
        "error": redact_pii(error_msg),
        "ticket_preview": redact_pii(ticket_text)[:100],
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
    pii_types = detect_pii_types(ticket_text)
    if pii_types:
        entry["pii_types"] = pii_types
    if decision_id is not None:
        entry["decision_id"] = decision_id
    log_path = get_project_root() / "governance" / "llm_error_log.jsonl"
    log_entry(log_path, entry)

def log_fallback(ticket_text: str, result: dict, subject=None, sender=None, source_ticket_id=None):
    """Governance: Log a controlled decision for human review and audit.

    Writes one primary decision-record attempt to the per-day file for the
    captured attempt timestamp. PII preprocessing runs once here, before
    the persistence call: the ticket is detected and redacted, subject and
    sender are redacted, and the sender domain is extracted. Only those
    pre-processed values reach the persistence layer (Section 6.2); the
    original ticket text, subject, and sender never do. A preprocessing
    failure here means no record is written, matching the persistence
    layer's never-raises contract.

    A direct caller must supply a result containing a valid decision ID, a
    non-empty string in UUIDv4 format. A missing or non-string decision_id
    raises TypeError, and an empty or wrongly formatted decision_id raises
    ValueError, both before any write. Metadata is validated the same way
    as in classify_ticket. A source ticket ID is an optional external
    reference under an unenforced caller contract: it is stored verbatim up
    to 200 characters and must not carry credentials, personal information, or
    other sensitive values. This function does not generate decision IDs and
    does not set persistence fields on the result.
    """
    subject, sender, source_ticket_id = _validate_metadata(subject, sender, source_ticket_id)
    decision_id = _validate_decision_id(result)
    attempt_timestamp = datetime.now(timezone.utc)
    failure_kind = result.get("failure_kind") if isinstance(result, dict) else None
    try:
        pii_types = detect_pii_types(ticket_text)
    except Exception:
        return
    try:
        redacted_text = redact_pii(ticket_text)
    except Exception:
        return
    try:
        redacted_subject, redacted_sender, sender_domain = _preprocess_metadata(subject, sender)
    except Exception:
        return
    if failure_kind == "detection":
        stored_ticket = "[Ticket withheld: PII detection failed]"
        pii_types = []
    elif failure_kind == "redaction":
        stored_ticket = "[Ticket withheld: PII redaction failed]"
    else:
        stored_ticket = redacted_text
        failure_kind = None
    _log_fallback_validated(stored_ticket, result, decision_id, attempt_timestamp,
                            redacted_subject=redacted_subject,
                            redacted_sender=redacted_sender,
                            sender_domain=sender_domain,
                            source_ticket_id=source_ticket_id,
                            pii_types=pii_types,
                            failure_kind=failure_kind)
