# tests/test_fallback_viewer.py
import csv
import json
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from tools.fallback_viewer import (
    CSV_COLUMNS,
    FallbackLogViewer,
    _parse_porcelain_z,
    main,
    resolve_current_policy,
    resolve_policy,
    routing_policy,
    validate_record,
)

ROOT = Path(__file__).resolve().parent.parent
REAL_POLICY_DIR = ROOT / "governance" / "config" / "routing_policies"
REAL_SCOPE = ROOT / "governance" / "config" / "scope.yaml"
V10_TEXT = (REAL_POLICY_DIR / "v1.0.yaml").read_text(encoding="utf-8")
FINGERPRINT = "498f5525795b0e2ccf4c8edf5da9600478811862d9bb7ba29340c5c8679e1ee7"
HEAD = "64d6a254a15a1cd4e6106ed83533898e86db14d4"
# Relative to now (two days ago) so fixture records stay safely inside
# any seven-day date-range window instead of aging out of it. A fixed
# 2026-11-19 timestamp failed once the window moved past it.
TS = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()

REASON_EMPTY_INPUT = ("No meaningful ticket content was available; "
                      "human review required as the deterministic handling.")
REASON_MODEL_SKIP = ("No meaningful text remained after PII redaction; "
                     "human review required as the deterministic handling.")
REASON_API_FAILED = ("The API call failed; human review required as the "
                     "fail-closed handling.")
REASON_MODEL_OUTPUT_INVALID = ("The model response did not meet Vigil's "
                               "requirements; human review required as the "
                               "fail-closed handling.")
REASON_DETECTION_FAILED = ("PII screening could not be completed; human "
                           "review required as a safeguard.")
REASON_REDACTION_PATTERN = ("A configured PII pattern was detected and PII "
                            "redaction failed; human review required.")
REASON_REDACTION_NO_PATTERN = ("PII redaction failed; human review "
                               "required as a safeguard.")
REASON_CLIENT_NOT_INITIALIZED = ("The AI client was not initialized; human "
                                 "review required as a safeguard.")
REASON_NO_MATCH = routing_policy.NO_MATCH_REASON
REASON_PII_INVARIANT = routing_policy.PII_INVARIANT_REASON

HISTORICAL_REASONS = {
    "compliance": "if ticket_type == compliance_flag: escalate_to: human_agent",
    "unknown": "if ticket_type == unknown: escalate_to: human_agent",
    "confidence": "if confidence_score < 0.7: escalate_to: human_agent",
    "pii": "if contains_pii: escalate_to: human_agent",
    "default": "else: route_to: automated_response",
    "fail_safe": "no matching rule; defaulted to human review",
}

DEFAULT_ROUTING = {
    "rule_id": "default_automated_response",
    "route": "automated_response",
    "reason": "No preceding escalation rule matched",
}
COMPLIANCE_ROUTING = {
    "rule_id": "compliance_escalation",
    "route": "human_agent",
    "reason": "Compliance-related ticket requires human review",
}
CONFIDENCE_ROUTING = {
    "rule_id": "confidence_escalation",
    "route": "human_agent",
    "reason": "Confidence below the configured threshold",
}


def _new_record(decision_id, **overrides):
    """Builds a valid new-schema completed automated record, with overrides.

    Result overrides go under the "result" key as a dict; entry-level
    overrides are the remaining keywords. The record is valid against
    the real v1.0 artifact: fingerprint, evaluator revision, and the
    default routing tuple all agree. evaluator_revision_status is
    working_tree_modified, so Check 4 is Unavailable in the working
    copy; tests needing a Validated Check 4 use a git fixture.
    """
    result = {
        "decision_id": decision_id,
        "ticket_type": "access_request",
        "confidence_score": 0.99,
        "pii_detected": False,
        "pii_detection_completed": True,
        "model": "gemini-3.8-flash",
        "classification_status": "completed",
        "api_failed": False,
        "preprocessing_failed": False,
        "model_output_invalid": False,
        "client_not_initialized": False,
        "evaluator_failed": False,
        "failure_kind": None,
        "routing_decision": dict(DEFAULT_ROUTING),
        "handling_disposition": "automated_handling",
    }
    result.update(overrides.pop("result", {}))
    entry = {
        "schema_version": 1,
        "decision_id": decision_id,
        "ticket": "Please reset my password.",
        "timestamp": TS,
        "routing_policy_version": "1.0",
        "routing_policy_fingerprint": FINGERPRINT,
        "evaluator_version": "1.0",
        "evaluator_revision": HEAD,
        "evaluator_revision_status": "working_tree_modified",
        "detection_failed": False,
        "redaction_failed": False,
        "result": result,
    }
    entry.update(overrides)
    return entry


def _human_record(decision_id, **overrides):
    """Builds a valid new-schema completed human-review record."""
    result = {
        "ticket_type": "compliance_flag",
        "confidence_score": 0.9,
        "routing_decision": dict(COMPLIANCE_ROUTING),
        "handling_disposition": "human_review",
    }
    result.update(overrides.pop("result", {}))
    return _new_record(decision_id, result=result, **overrides)


def _failed_record(decision_id, indicator, handling_reason, **overrides):
    """Builds a valid new-schema failed record for one failure indicator.

    ticket_type and confidence_score default to None, as the failure
    contract requires, except for evaluator failures where the model
    produced valid fields. pii_detected and pii_detection_completed
    default to False and True; detection failures override both.
    """
    result = {
        "ticket_type": None,
        "confidence_score": None,
        "pii_detected": False,
        "pii_detection_completed": True,
        "classification_status": "failed",
        indicator: True,
        "routing_decision": None,
        "handling_disposition": "human_review",
        "handling_reason": handling_reason,
    }
    result.update(overrides.pop("result", {}))
    entry_overrides = {
        "ticket": "Please reset my password.",
        "detection_failed": False,
        "redaction_failed": False,
    }
    entry_overrides.update(overrides)
    return _new_record(decision_id, result=result, **entry_overrides)


def _preprocessing_record(decision_id, failure_kind, **overrides):
    """Builds a valid preprocessing failure record for a failure_kind."""
    if failure_kind == "detection":
        return _failed_record(
            decision_id, "preprocessing_failed", REASON_DETECTION_FAILED,
            result={"failure_kind": "detection", "pii_detected": None,
                    "pii_detection_completed": False},
            ticket="[Ticket withheld: PII detection failed]",
            detection_failed=True, **overrides)
    if overrides.pop("pattern", True):
        return _failed_record(
            decision_id, "preprocessing_failed", REASON_REDACTION_PATTERN,
            result={"failure_kind": "redaction", "pii_detected": True},
            ticket="[Ticket withheld: PII redaction failed]",
            redaction_failed=True, pii_types=["email"], **overrides)
    return _failed_record(
        decision_id, "preprocessing_failed", REASON_REDACTION_NO_PATTERN,
        result={"failure_kind": "redaction", "pii_detected": False},
        ticket="[Ticket withheld: PII redaction failed]",
        redaction_failed=True, **overrides)


def _skipped_record(decision_id, skip_reason):
    """Builds a valid new-schema skipped record for a skip_reason."""
    if skip_reason == "empty_input":
        return _new_record(
            decision_id, ticket="",
            result={"ticket_type": None, "confidence_score": None,
                    "pii_detected": None, "pii_detection_completed": False,
                    "classification_status": "skipped", "routing_decision": None,
                    "handling_disposition": "human_review",
                    "handling_reason": REASON_EMPTY_INPUT,
                    "skip_reason": "empty_input", "model_skip": False})
    return _new_record(
        decision_id,
        result={"ticket_type": None, "confidence_score": None,
                "classification_status": "skipped", "routing_decision": None,
                "handling_disposition": "human_review",
                "handling_reason": REASON_MODEL_SKIP,
                "skip_reason": "no_meaningful_text", "model_skip": True})


def _legacy_record(decision_id, route, reason, **overrides):
    """Builds a legacy record (no schema_version) with a routing decision.

    Result overrides go under the "result" key; entry-level overrides
    are the remaining keywords. Pass route or reason as None to build a
    routing decision missing that field.
    """
    routing = {}
    if route is not None:
        routing["route"] = route
    if reason is not None:
        routing["reason"] = reason
    result = {
        "decision_id": decision_id,
        "ticket_type": "access_request",
        "confidence_score": 0.99,
        "contains_pii": False,
        "model": "gemini-3.8-flash",
        "routing_decision": routing,
    }
    result.update(overrides.pop("result", {}))
    entry = {
        "decision_id": decision_id,
        "ticket": "Please reset my password.",
        "timestamp": TS,
        "result": result,
    }
    entry.update(overrides)
    return entry


def _validate(entry, policy_dir=REAL_POLICY_DIR, repo_root=ROOT, scope_path=REAL_SCOPE):
    return validate_record(entry, policy_dir, repo_root, scope_path)


def _check(result, name):
    return result["checks"][name]


def _write_entries(path, entries):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")


def _write_fixture(tmp_path, entries, day="2026-11-19.jsonl", legacy=None):
    """Writes day entries under tmp_path/logs/ and an optional legacy file at the root."""
    _write_entries(tmp_path / "logs" / day, entries)
    if legacy is not None:
        _write_entries(tmp_path / "fallback_log.jsonl", legacy)
    return tmp_path


def _viewer(tmp_path, **kwargs):
    kwargs.setdefault("policy_dir", REAL_POLICY_DIR)
    kwargs.setdefault("scope_path", REAL_SCOPE)
    kwargs.setdefault("repo_root", ROOT)
    return FallbackLogViewer(tmp_path, **kwargs)


def _policy_dir(tmp_path, name="policies", transform=None):
    """A fixture policy dir holding a copy of the v1.0 artifact, optionally transformed."""
    directory = tmp_path / name
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "v1.0.yaml").write_text(V10_TEXT, encoding="utf-8")
    if transform is not None:
        transform(directory)
    return directory


def _scope_file(tmp_path, name, version):
    """A fixture scope.yaml naming the given routing policy version."""
    path = tmp_path / name
    path.write_text("routing_policy_version: \"" + version + "\"\n", encoding="utf-8")
    return path


def _with_fingerprint(text):
    """Returns policy text with its stored fingerprint recomputed from its rules."""
    data = yaml.safe_load(text)
    seen = set()
    rules = [routing_policy._validate_rule(raw, seen) for raw in data["rules"]]
    return text.replace(data["fingerprint"], routing_policy.compute_fingerprint(rules))


def _policy_with_version(tmp_path, name, version, condition_from, condition_to):
    """A fixture policy dir with v1.0 intact plus a second version artifact.

    The second artifact changes one rule condition and carries a
    recomputed fingerprint, so it is a distinct valid artifact.
    """
    directory = _policy_dir(tmp_path, name)
    text = V10_TEXT.replace(
        'routing_policy_version: "1.0"', 'routing_policy_version: "' + version + '"')
    text = text.replace(condition_from, condition_to)
    (directory / ("v" + version + ".yaml")).write_text(
        _with_fingerprint(text), encoding="utf-8")
    return directory


_GIT_ENV = dict(os.environ, GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@test",
                GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@test")


def _git(repo, *args, input_text=None):
    result = subprocess.run(
        ["git"] + list(args), cwd=str(repo), capture_output=True, text=True,
        env=_GIT_ENV, input=input_text)
    assert result.returncode == 0, "git " + " ".join(args) + ": " + result.stderr
    return result.stdout.strip()


def _git_repo(tmp_path, name, mode="valid", evaluator_text=None, extra_files=None,
              manifest_version="1.0"):
    """Builds a scratch git repo for Check 4 manifest and scope tests.

    The repo holds the real evaluator source, the v1.0 artifact, and a
    scope.yaml naming 1.0. Modes build independent fixtures per
    scenario: "valid" (the manifest tag resolves to a commit holding a
    matching manifest named for the HEAD revision, so Check 4 can be
    Validated), "missing_tag" (no tag), "no_manifest" (the tag points
    at a commit with no manifest), "blob_ref" (the tag points at a
    blob, not a commit), "mismatch" (a valid manifest at the
    authoritative location with a different evaluator_version),
    "non_authoritative" (a matching manifest exists at HEAD and under
    another tag, but the authoritative tag points at a commit without
    one), and "working_tree_only" (the manifest exists only as an
    untracked working-tree file). Returns (repo, head_revision).
    """
    repo = tmp_path / name
    (repo / "bot_engine").mkdir(parents=True)
    (repo / "governance" / "config" / "routing_policies").mkdir(parents=True)
    (repo / "governance" / "build_manifests").mkdir(parents=True)
    text = evaluator_text if evaluator_text is not None else (
        ROOT / "bot_engine" / "routing_policy.py").read_text(encoding="utf-8")
    (repo / "bot_engine" / "routing_policy.py").write_text(text, encoding="utf-8")
    shutil.copy(REAL_POLICY_DIR / "v1.0.yaml",
                repo / "governance" / "config" / "routing_policies" / "v1.0.yaml")
    shutil.copy(REAL_SCOPE, repo / "governance" / "config" / "scope.yaml")
    for rel, content in (extra_files or {}).items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    head = _git(repo, "rev-parse", "HEAD")
    manifest = {"evaluator_version": manifest_version, "python_version": "3.12.3",
                "dependencies": {"pyyaml": "6.0"}}
    if mode == "missing_tag":
        return repo, head
    if mode == "no_manifest":
        _git(repo, "tag", "refs/tags/manifest/" + head, head)
        return repo, head
    if mode == "blob_ref":
        blob = _git(repo, "hash-object", "-w", "--stdin", input_text="manifest bytes")
        _git(repo, "update-ref", "refs/tags/manifest/" + head, blob)
        return repo, head
    if mode == "working_tree_only":
        _git(repo, "tag", "refs/tags/manifest/" + head, head)
        (repo / "governance" / "build_manifests" / (head + ".json")).write_text(
            json.dumps(manifest), encoding="utf-8")
        return repo, head
    if mode == "non_authoritative":
        (repo / "governance" / "build_manifests" / (head + ".json")).write_text(
            json.dumps(manifest), encoding="utf-8")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "manifest for base")
        second = _git(repo, "rev-parse", "HEAD")
        _git(repo, "tag", "refs/tags/manifest/" + second, second)
        _git(repo, "update-ref", "refs/tags/manifest/" + head, second)
        return repo, second
    # "valid" and "mismatch": chain three manifest commits, then point
    # the tag for the third HEAD at the fourth commit (which holds the
    # third HEAD's manifest) and reset HEAD back to the third commit.
    # The tag therefore resolves to a commit holding the manifest named
    # for the record revision, while HEAD equals the record revision.
    first = head
    (repo / "governance" / "build_manifests" / (first + ".json")).write_text(
        json.dumps(manifest), encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "manifest one")
    second = _git(repo, "rev-parse", "HEAD")
    (repo / "governance" / "build_manifests" / (second + ".json")).write_text(
        json.dumps(manifest), encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "manifest two")
    third = _git(repo, "rev-parse", "HEAD")
    (repo / "governance" / "build_manifests" / (third + ".json")).write_text(
        json.dumps(manifest), encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "manifest three")
    fourth = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "refs/tags/manifest/" + third, fourth)
    _git(repo, "reset", "--hard", "-q", third)
    return repo, third


def _git_record(revision, **overrides):
    """A valid completed automated record pointing at a git fixture revision."""
    return _new_record("d1", evaluator_revision=revision,
                       evaluator_revision_status="verified_clean", **overrides)


def _git_validate(repo, revision, **overrides):
    return _validate(_git_record(revision, **overrides),
                     policy_dir=repo / "governance" / "config" / "routing_policies",
                     repo_root=repo,
                     scope_path=repo / "governance" / "config" / "scope.yaml")


# --- Section 13.7 acceptance tests 1 to 25 ---


def test_13_7_01_valid_completed_automated():
    """Test 1: a valid completed automated record is accepted and counted as automated handling."""
    result = _validate(_new_record("d1"))
    assert result["malformed"] == []
    assert result["schema"] == "new"
    assert result["category"] == "automated_handling"
    assert result["disposition"] == "automated_handling"
    assert result["disposition_label"] == "Automated handling"
    assert _check(result, "historical_policy_consistency") == {"status": "Consistent", "reason": ""}
    assert _check(result, "current_evaluator_compatibility") == {"status": "Compatible", "reason": ""}


def test_13_7_02_valid_completed_human_review():
    """Test 2: a valid completed human-review record is accepted and counted as classification human review."""
    result = _validate(_human_record("d1"))
    assert result["malformed"] == []
    assert result["category"] == "classification_human_review"
    assert result["disposition"] == "human_review"
    assert result["disposition_label"] == "Human review required"
    assert _check(result, "historical_policy_consistency")["status"] == "Consistent"


def test_13_7_03_all_failure_categories(tmp_path):
    """Test 3: valid failed records for every failure category are counted as fail-closed human review with the correct category."""
    cases = [
        ("api", _failed_record("f1", "api_failed", REASON_API_FAILED)),
        ("preprocessing detection", _preprocessing_record("f2", "detection")),
        ("preprocessing redaction pattern", _preprocessing_record("f3", "redaction")),
        ("preprocessing redaction no pattern",
         _preprocessing_record("f4", "redaction", pattern=False)),
        ("model output invalid",
         _failed_record("f5", "model_output_invalid", REASON_MODEL_OUTPUT_INVALID)),
        ("client not initialized",
         _failed_record("f6", "client_not_initialized", REASON_CLIENT_NOT_INITIALIZED)),
        ("evaluator no-match",
         _failed_record("f7", "evaluator_failed", REASON_NO_MATCH,
                        result={"ticket_type": "access_request", "confidence_score": 0.99})),
        ("evaluator invalid input confidence",
         _failed_record("f8", "evaluator_failed",
                        routing_policy.invalid_input_reason("confidence_score"),
                        result={"ticket_type": "access_request", "confidence_score": None})),
        ("evaluator invalid input ticket type",
         _failed_record("f9", "evaluator_failed",
                        routing_policy.invalid_input_reason("ticket_type"),
                        result={"ticket_type": None, "confidence_score": 0.99})),
    ]
    for label, entry in cases:
        result = _validate(entry)
        assert result["malformed"] == [], label
        assert result["category"] == "fail_closed_human_review", label
        assert result["disposition"] == "human_review", label
    stats_entries = [entry for _, entry in cases]
    _write_fixture(tmp_path, stats_entries)
    stats = _viewer(tmp_path).generate_summary_stats()
    assert stats["fail_closed_human_review"] == 9
    assert stats["api_failed"] == 1
    assert stats["preprocessing_failed"] == 3
    assert stats["preprocessing_failed_detection"] == 1
    assert stats["preprocessing_failed_redaction"] == 2
    assert stats["model_output_invalid"] == 1
    assert stats["client_not_initialized"] == 1
    assert stats["evaluator_failed"] == 3


def test_13_7_04_both_skip_categories(tmp_path):
    """Test 4: both valid skip categories are accepted and counted separately."""
    empty = _validate(_skipped_record("s1", "empty_input"))
    assert empty["malformed"] == []
    assert empty["category"] == "skipped"
    assert empty["disposition"] == "human_review"
    meaningful = _validate(_skipped_record("s2", "no_meaningful_text"))
    assert meaningful["malformed"] == []
    assert meaningful["category"] == "skipped"
    assert meaningful["disposition"] == "human_review"
    _write_fixture(tmp_path, [_skipped_record("s1", "empty_input"),
                              _skipped_record("s2", "no_meaningful_text")])
    stats = _viewer(tmp_path).generate_summary_stats()
    assert stats["skipped"] == 2
    assert stats["skipped_empty_input"] == 1
    assert stats["skipped_no_meaningful_text"] == 1
    assert stats["fail_closed_human_review"] == 0


def test_13_7_05_nine_malformed_combinations(tmp_path):
    """Test 5: all nine contradictory combinations in section 3.13 are detected, displayed separately, and excluded from handling statistics."""
    base = _new_record("m0")
    cases = [
        ("completed with no routing decision",
         _new_record("m1", result={"routing_decision": None}),
         "classification_status 'completed' with no routing decision"),
        ("completed with an unknown route",
         _new_record("m2", result={"routing_decision": {"rule_id": "x", "route": "pending", "reason": "Waiting."}}),
         "completed status with an unknown route"),
        ("failed without a recognized failure indicator",
         _failed_record("m3", "api_failed", REASON_API_FAILED,
                        result={"api_failed": False}),
         "classification_status 'failed' with no failure indicator True"),
        ("failed with contradictory failure indicators",
         _failed_record("m4", "api_failed", REASON_API_FAILED,
                        result={"model_output_invalid": True}),
         "classification_status 'failed' with more than one failure indicator True"),
        ("skipped without a valid skip reason",
         _new_record("m5", ticket="",
                     result={"ticket_type": None, "confidence_score": None,
                             "pii_detected": None, "pii_detection_completed": False,
                             "classification_status": "skipped", "routing_decision": None,
                             "handling_disposition": "human_review",
                             "handling_reason": REASON_EMPTY_INPUT,
                             "skip_reason": "not_a_reason", "model_skip": False}),
         "skipped status without a valid skip reason"),
        ("skipped with a routing decision",
         _new_record("m6", result={"classification_status": "skipped",
                                    "ticket_type": None, "confidence_score": None,
                                    "pii_detected": None, "pii_detection_completed": False,
                                    "handling_reason": REASON_EMPTY_INPUT,
                                    "skip_reason": "empty_input", "model_skip": False}),
         "skipped status with a routing decision"),
        ("failed with automated handling",
         _failed_record("m7", "api_failed", REASON_API_FAILED,
                        result={"handling_disposition": "automated_handling"}),
         "failed status with automated handling"),
        ("completed with a disposition inconsistent with its route",
         _new_record("m8", result={"handling_disposition": "human_review"}),
         "completed automated_response with disposition not automated_handling"),
        ("decision_id mismatch",
         _new_record("m9", result={"decision_id": "different-id"}),
         "decision_id mismatch between top-level and result fields"),
    ]
    assert base["result"]["routing_decision"] is not None
    entries = []
    for label, entry, reason in cases:
        result = _validate(entry)
        assert result["category"] == "malformed", label
        assert reason in result["malformed"], label
        assert result["findings"] == ["malformed"], label
        entries.append(entry)
    _write_fixture(tmp_path, entries + [_new_record("ok1")])
    stats = _viewer(tmp_path).generate_summary_stats()
    assert stats["malformed"] == 9
    assert stats["automated_handling"] == 1
    assert stats["classification_human_review"] == 0
    assert stats["fail_closed_human_review"] == 0
    assert stats["skipped"] == 0
    assert stats["completed_decisions"] == 1


def test_13_7_06_missing_policy_artifact(tmp_path):
    """Test 6: a missing policy artifact produces an unvalidatable outcome with the specific reason, not a malformed verdict and not a silent substitution."""
    empty_dir = tmp_path / "empty_policies"
    empty_dir.mkdir()
    result = _validate(_new_record("d1"), policy_dir=empty_dir)
    assert result["malformed"] == []
    assert result["category"] == "automated_handling"
    assert _check(result, "policy_artifact_integrity") == {
        "status": "Unavailable", "reason": "policy artifact unavailable"}
    assert _check(result, "record_to_artifact_binding") == {
        "status": "Unavailable", "reason": "policy artifact unavailable"}
    assert _check(result, "historical_policy_consistency") == {
        "status": "Unavailable", "reason": "policy artifact unavailable"}
    assert result["findings"] == ["unvalidatable"]


def test_13_7_07_five_step_procedure_cases(tmp_path):
    """Test 7: policy version and fingerprint mismatches are detected with the specific section 7.5 case for each of the six cases."""
    assert resolve_policy(REAL_POLICY_DIR, "abc!", FINGERPRINT)["case"] == "invalid_policy_reference"
    assert resolve_policy(REAL_POLICY_DIR, "9.9", FINGERPRINT)["case"] == "policy_artifact_unavailable"
    assert resolve_policy(REAL_POLICY_DIR, "unknown", FINGERPRINT)["case"] == "policy_version_unavailable"
    assert resolve_policy(REAL_POLICY_DIR, "1.0", "0" * 64)["case"] == "record_to_artifact_mismatch"
    assert resolve_policy(REAL_POLICY_DIR, "1.0", "unknown")["case"] == "ok"
    assert resolve_policy(REAL_POLICY_DIR, "1.0", "unknown")["check2"] == {
        "status": "Unavailable", "reason": "expected fingerprint unavailable"}

    def corrupt(directory):
        text = (directory / "v1.0.yaml").read_text(encoding="utf-8")
        (directory / "v1.0.yaml").write_text(
            text.replace("Confidence below the configured threshold",
                         "Confidence below threshold"), encoding="utf-8")
    corrupt_dir = _policy_dir(tmp_path, "corrupt", corrupt)
    assert resolve_policy(corrupt_dir, "1.0", FINGERPRINT)["case"] == "policy_artifact_integrity_failure"
    assert resolve_policy(corrupt_dir, "1.0", FINGERPRINT)["check1"] == {
        "status": "Integrity failure", "reason": "policy artifact integrity failure"}

    def mismatch_declared(directory):
        text = (directory / "v1.0.yaml").read_text(encoding="utf-8")
        (directory / "v1.0.yaml").write_text(
            text.replace('routing_policy_version: "1.0"', 'routing_policy_version: "1.1"'),
            encoding="utf-8")
    mismatch_dir = _policy_dir(tmp_path, "declared", mismatch_declared)
    assert resolve_policy(mismatch_dir, "1.0", FINGERPRINT)["case"] == "artifact_declared_version_mismatch"

    def structural(directory):
        (directory / "v1.0.yaml").write_text("rules: [unclosed\n", encoding="utf-8")
    structural_dir = _policy_dir(tmp_path, "structural", structural)
    outcome = resolve_policy(structural_dir, "1.0", FINGERPRINT)
    assert outcome["case"] == "artifact_structural_failure"
    assert outcome["check1"] == {"status": "Unavailable", "reason": "artifact structural failure"}

    # No substitution by fingerprint: a v1.1 artifact with identical
    # rules is never used for a record that references v1.0.
    other = _policy_with_version(tmp_path, "other", "1.1", "confidence_score < 0.7", "confidence_score < 0.8")
    assert resolve_policy(other, "1.0", FINGERPRINT)["case"] == "ok"
    assert resolve_policy(other, "1.1", FINGERPRINT)["case"] == "record_to_artifact_mismatch"


def test_13_7_08_unrecognized_reason_never_guessed():
    """Test 8: an unrecognized reason is marked unrecognized, never guessed."""
    entry = _new_record("d1", result={"routing_decision": dict(
        DEFAULT_ROUTING, reason="A totally made up reason")})
    result = _validate(entry)
    assert result["malformed"] == []
    assert _check(result, "historical_policy_consistency") == {
        "status": "Inconsistent", "reason": "unrecognized reason"}
    assert "policy_inconsistency" in result["findings"]


def test_13_7_09_first_match_precedence_violation():
    """Test 9: a record whose reason is not the first matching rule is policy-inconsistent, not malformed."""
    entry = _new_record("d1", result={
        "ticket_type": "compliance_flag", "confidence_score": 0.9})
    result = _validate(entry)
    assert result["malformed"] == []
    assert result["category"] == "automated_handling"
    assert _check(result, "historical_policy_consistency") == {
        "status": "Inconsistent", "reason": "recorded decision is not the first matching rule"}
    assert "policy_inconsistency" in result["findings"]


def test_13_7_10_historical_evaluator_unavailable_despite_verified_policy():
    """Test 10: historical evaluator validation is a distinct Unavailable outcome when the evaluator cannot be reproduced, even with policy integrity Verified."""
    result = _validate(_new_record("d1"))
    assert _check(result, "policy_artifact_integrity") == {"status": "Verified", "reason": ""}
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "exact evaluator implementation cannot be established"}
    assert "unvalidatable" in result["findings"]


def test_13_7_11_compatibility_is_not_historical_validation(tmp_path):
    """Test 11: current-evaluator compatibility results are labeled as compatibility checks, never presented as historical validation."""
    result = _validate(_new_record("d1"))
    assert _check(result, "current_evaluator_compatibility")["status"] == "Compatible"
    assert _check(result, "historical_evaluator_validation")["status"] == "Unavailable"
    policy_dir = _policy_with_version(tmp_path, "v11", "1.1",
                                      "confidence_score < 0.7", "confidence_score < 0.8")
    scope = _scope_file(tmp_path, "scope11.yaml", "1.1")
    record = _new_record("d1", result={"confidence_score": 0.75})
    outcome = _validate(record, policy_dir=policy_dir, scope_path=scope)
    assert _check(outcome, "historical_policy_consistency")["status"] == "Consistent"
    assert _check(outcome, "current_evaluator_compatibility")["status"] == "Incompatible"


def test_13_7_12_legacy_derived_label_and_separate_counts(tmp_path, capsys):
    """Test 12: legacy derived dispositions carry the derived label and are counted separately from persisted dispositions."""
    legacy = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"])
    result = _validate(legacy)
    assert result["category"] == "derived_automated_handling"
    assert result["disposition_label"] == "Automated handling (derived from historical routing)"
    human = _legacy_record("L2", "human_agent", HISTORICAL_REASONS["pii"],
                           result={"contains_pii": True})
    result = _validate(human)
    assert result["category"] == "derived_human_review"
    assert result["disposition_label"] == "Human review (derived from historical routing)"
    _write_fixture(tmp_path, [_new_record("n1"), legacy, human])
    viewer = _viewer(tmp_path)
    stats = viewer.generate_summary_stats()
    assert stats["automated_handling"] == 1
    assert stats["derived_automated_handling"] == 1
    assert stats["derived_human_review"] == 1
    assert stats["classification_human_review"] == 0
    viewer.display_entries()
    output = capsys.readouterr().out
    assert "Automated handling (derived from historical routing)" in output
    assert "Human review (derived from historical routing)" in output


def test_13_7_13_legacy_missing_malformed_unrecognized():
    """Test 13: legacy missing, malformed, or unrecognized routing produces no derived disposition, displayed as Not established, and counted by its reporting category."""
    missing = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"],
                             result={"routing_decision": None})
    del missing["result"]["routing_decision"]
    result = _validate(missing)
    assert result["category"] == "legacy_insufficient_information"
    assert result["legacy"]["reason"] == "routing information missing"
    assert result["disposition"] is None
    assert result["disposition_label"] == "Not established"
    malformed = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"],
                               result={"routing_decision": "human_agent"})
    result = _validate(malformed)
    assert result["category"] == "legacy_insufficient_information"
    assert result["legacy"]["reason"] == "routing_decision present but malformed"
    assert result["disposition"] is None
    assert result["disposition_label"] == "Not established"
    no_reason = _legacy_record("L1", "human_agent", None)
    result = _validate(no_reason)
    assert result["category"] == "legacy_insufficient_information"
    assert result["disposition"] is None
    unrecognized = _legacy_record("L1", "human_agent", "some new reason")
    result = _validate(unrecognized)
    assert result["category"] == "legacy_unrecognized"
    assert result["legacy"]["reason"] == "unrecognized route or reason"
    assert result["disposition"] is None
    assert result["disposition_label"] == "Not established"


def test_13_7_14_historical_reason_inventory():
    """Test 14: historical reason recognition works for the authoritative inventory in section 10.4, and unknown historical reasons remain unrecognized."""
    expected = {
        "compliance": ("derived_human_review", "human_agent"),
        "unknown": ("derived_human_review", "human_agent"),
        "confidence": ("derived_human_review", "human_agent"),
        "pii": ("derived_human_review", "human_agent"),
        "default": ("derived_automated_handling", "automated_response"),
        "fail_safe": ("derived_human_review", "human_agent"),
    }
    for key, reason in HISTORICAL_REASONS.items():
        route = "automated_response" if key == "default" else "human_agent"
        entry = _legacy_record("L1", route, reason)
        if key == "confidence":
            entry["result"]["confidence_score"] = 0.5
        if key == "pii":
            entry["result"]["contains_pii"] = True
        if key == "unknown":
            entry["result"]["ticket_type"] = "unknown"
        if key == "compliance":
            entry["result"]["ticket_type"] = "compliance_flag"
        result = _validate(entry)
        assert result["category"] == expected[key][0], key
        assert result["legacy"]["derived_disposition"] == (
            "human_review" if route == "human_agent" else "automated_handling"), key
    unknown = _legacy_record("L1", "human_agent", "escalate because it felt right")
    assert _validate(unknown)["category"] == "legacy_unrecognized"


def test_13_7_15_retired_contains_pii_field(tmp_path):
    """Test 15: a new-schema record containing retired contains_pii is malformed with the exact reason and excluded from handling statistics."""
    entry = _new_record("d1", result={"contains_pii": False})
    result = _validate(entry)
    assert result["malformed"] == ["new-schema record contains retired field contains_pii"]
    assert result["category"] == "malformed"
    assert result["findings"] == ["malformed"]
    _write_fixture(tmp_path, [entry, _new_record("ok1")])
    stats = _viewer(tmp_path).generate_summary_stats()
    assert stats["malformed"] == 1
    assert stats["automated_handling"] == 1


def test_13_7_16_handling_stats_exclusions(tmp_path):
    """Test 16: handling statistics exclude malformed records and records whose disposition cannot be established; a valid unvalidatable record with a clear disposition is included, and a Not applicable check does not exclude a record."""
    missing_artifact = _new_record("u1", routing_policy_version="9.9")
    malformed = _new_record("m1", result={"routing_decision": None})
    legacy_no_routing = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"],
                                       result={"routing_decision": None})
    del legacy_no_routing["result"]["routing_decision"]
    failed = _failed_record("f1", "api_failed", REASON_API_FAILED)
    _write_fixture(tmp_path, [missing_artifact, malformed, legacy_no_routing, failed,
                              _new_record("ok1")])
    stats = _viewer(tmp_path).generate_summary_stats()
    assert stats["automated_handling"] == 2
    assert stats["fail_closed_human_review"] == 1
    assert stats["malformed"] == 1
    assert stats["legacy_insufficient_information"] == 1
    assert stats["completed_decisions"] == 2
    assert stats["validation"]["policy_artifact_integrity"]["Unavailable"] == 1
    assert stats["validation"]["policy_artifact_integrity"]["Verified"] == 3
    assert stats["validation"]["record_to_artifact_binding"]["Not applicable"] == 2


def test_13_7_17_persisted_and_derived_reported_separately(tmp_path, capsys):
    """Test 17: persisted and derived statistics are reported separately, never mixed without a label."""
    _write_fixture(tmp_path, [_new_record("n1"),
                              _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"])])
    viewer = _viewer(tmp_path)
    stats = viewer.generate_summary_stats()
    assert stats["automated_handling"] == 1
    assert stats["derived_automated_handling"] == 1
    output = capsys.readouterr().out
    assert "Handling (persisted dispositions):" in output
    assert "Handling (derived from legacy records):" in output


def test_13_7_18_fingerprint_sentinel():
    """Test 18: fingerprint unknown is structurally valid with unavailable policy provenance, never Matched; a malformed fingerprint is malformed."""
    sentinel = _validate(_new_record("d1", routing_policy_fingerprint="unknown"))
    assert sentinel["malformed"] == []
    assert sentinel["category"] == "automated_handling"
    assert _check(sentinel, "policy_artifact_integrity") == {"status": "Verified", "reason": ""}
    assert _check(sentinel, "record_to_artifact_binding") == {
        "status": "Unavailable", "reason": "expected fingerprint unavailable"}
    assert sentinel["unavailable_provenance"] == ["policy provenance unavailable"]
    assert "unvalidatable" in sentinel["findings"]
    for bad in ("498F5525795B0E2CCF4C8EDF5DA9600478811862D9BB7BA29340C5C8679E1EE7",
                "sha256:" + FINGERPRINT, FINGERPRINT[:63], FINGERPRINT + "00"):
        result = _validate(_new_record("d1", routing_policy_fingerprint=bad))
        assert result["category"] == "malformed", bad
        assert "routing_policy_fingerprint is missing or invalid" in result["malformed"], bad


def test_13_7_19_tuple_validation():
    """Test 19: the (rule_id, route, reason) tuple is validated as a unit; a rule_id from one rule with a route or reason from another is policy-inconsistent, and an unknown reason reports unrecognized reason."""
    mixed = _new_record("d1", result={"routing_decision": {
        "rule_id": "confidence_escalation", "route": "automated_response",
        "reason": "Confidence below the configured threshold"}})
    result = _validate(mixed)
    assert result["malformed"] == []
    assert _check(result, "historical_policy_consistency") == {
        "status": "Inconsistent", "reason": "tuple does not match one exact rule in the historical policy"}
    assert "policy_inconsistency" in result["findings"]
    unknown = _new_record("d1", result={"routing_decision": dict(
        DEFAULT_ROUTING, reason="No such rule exists")})
    result = _validate(unknown)
    assert _check(result, "historical_policy_consistency") == {
        "status": "Inconsistent", "reason": "unrecognized reason"}


def test_13_7_20_two_policy_substatuses(tmp_path):
    """Test 20: artifact integrity and record-to-artifact binding are tested separately."""
    mismatch = _validate(_new_record("d1", routing_policy_fingerprint="0" * 64))
    assert _check(mismatch, "policy_artifact_integrity") == {"status": "Verified", "reason": ""}
    assert _check(mismatch, "record_to_artifact_binding") == {
        "status": "Mismatch", "reason": "record-to-artifact mismatch"}
    assert mismatch["category"] == "automated_handling"

    def corrupt(directory):
        text = (directory / "v1.0.yaml").read_text(encoding="utf-8")
        (directory / "v1.0.yaml").write_text(
            text.replace("Confidence below the configured threshold",
                         "Confidence below threshold"), encoding="utf-8")
    corrupt_dir = _policy_dir(tmp_path, "corrupt", corrupt)
    integrity = _validate(_new_record("d1"), policy_dir=corrupt_dir)
    assert _check(integrity, "policy_artifact_integrity") == {
        "status": "Integrity failure", "reason": "policy artifact integrity failure"}
    assert _check(integrity, "record_to_artifact_binding") == {
        "status": "Unavailable", "reason": "policy artifact integrity failure"}


def test_13_7_21_not_applicable_matrix():
    """Test 21: for a failed or skipped record, binding and operations 1 to 3 are Not applicable; for a legacy record, all five checks are Not applicable."""
    failed = _validate(_failed_record("f1", "api_failed", REASON_API_FAILED))
    assert _check(failed, "policy_artifact_integrity")["status"] == "Verified"
    for name in ("record_to_artifact_binding", "historical_policy_consistency",
                 "historical_evaluator_validation", "current_evaluator_compatibility"):
        assert _check(failed, name) == {"status": "Not applicable", "reason": ""}, name
    skipped = _validate(_skipped_record("s1", "empty_input"))
    assert _check(skipped, "policy_artifact_integrity")["status"] == "Verified"
    for name in ("record_to_artifact_binding", "historical_policy_consistency",
                 "historical_evaluator_validation", "current_evaluator_compatibility"):
        assert _check(skipped, name) == {"status": "Not applicable", "reason": ""}, name
    legacy = _validate(_legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"]))
    for name in legacy["checks"]:
        assert legacy["checks"][name] == {"status": "Not applicable", "reason": ""}, name


def test_13_7_22_four_finding_categories(tmp_path):
    """Test 22: malformed, policy inconsistency, historical evaluator mismatch, and unvalidatable are distinct findings, and a record can carry more than one."""
    malformed = _validate(_new_record("m1", result={"routing_decision": None}))
    assert malformed["findings"] == ["malformed"]
    inconsistent = _validate(_new_record("d1", result={
        "ticket_type": "compliance_flag", "confidence_score": 0.9}))
    assert "policy_inconsistency" in inconsistent["findings"]
    assert "unvalidatable" in inconsistent["findings"]
    assert inconsistent["category"] == "automated_handling"
    repo, head = _git_repo(tmp_path, "mismatch_repo")
    mismatch = _git_validate(repo, head, result={
        "ticket_type": "compliance_flag", "confidence_score": 0.9,
        "routing_decision": dict(DEFAULT_ROUTING),
        "handling_disposition": "automated_handling"})
    assert _check(mismatch, "historical_evaluator_validation") == {"status": "Mismatch", "reason": ""}
    assert "evaluator_mismatch" in mismatch["findings"]
    assert "policy_inconsistency" in mismatch["findings"]
    unvalidatable = _validate(_new_record("d1"))
    assert unvalidatable["findings"] == ["unvalidatable"]


def test_13_7_23_operations_tested_separately(tmp_path):
    """Test 23: operations 1 and 3 are tested separately. With a changed confidence threshold, operation 1 is Consistent and operation 3 Incompatible; with a wrong rule_id or reason but the right route, operation 1 is Inconsistent and operation 3 Compatible."""
    policy_dir = _policy_with_version(tmp_path, "v11", "1.1",
                                      "confidence_score < 0.7", "confidence_score < 0.8")
    scope = _scope_file(tmp_path, "scope11.yaml", "1.1")
    record = _new_record("d1", result={"confidence_score": 0.75})
    outcome = _validate(record, policy_dir=policy_dir, scope_path=scope)
    assert _check(outcome, "historical_policy_consistency") == {"status": "Consistent", "reason": ""}
    assert _check(outcome, "current_evaluator_compatibility") == {"status": "Incompatible", "reason": ""}
    wrong_tuple = _new_record("d1", result={"routing_decision": {
        "rule_id": "confidence_escalation", "route": "automated_response",
        "reason": "Confidence below the configured threshold"}})
    outcome = _validate(wrong_tuple)
    assert _check(outcome, "historical_policy_consistency")["status"] == "Inconsistent"
    assert _check(outcome, "current_evaluator_compatibility") == {"status": "Compatible", "reason": ""}


def test_13_7_24_current_policy_failure_modes(tmp_path):
    """Test 24: each current-policy failure mode produces compatibility Unavailable with the specific reason, not Incompatible."""
    record = _new_record("d1")
    expected = [
        ("missing reference", None, "current policy reference missing"),
        ("malformed reference", "routing_policy_version: [unclosed\n", "current policy reference malformed"),
        ("invalid reference", 'routing_policy_version: "abc!"\n', "current policy reference invalid"),
        ("unknown reference", 'routing_policy_version: "unknown"\n', "current policy version unavailable"),
        ("missing key", "other: 1\n", "current policy reference missing"),
        ("unavailable artifact", 'routing_policy_version: "9.9"\n', "current policy unavailable"),
    ]
    for label, scope_text, reason in expected:
        scope = tmp_path / ("scope_" + label.replace(" ", "_") + ".yaml")
        if scope_text is None:
            scope = tmp_path / "does_not_exist.yaml"
        else:
            scope.write_text(scope_text, encoding="utf-8")
        outcome = _validate(record, scope_path=scope)
        assert _check(outcome, "current_evaluator_compatibility") == {
            "status": "Unavailable", "reason": reason}, label
        assert _check(outcome, "historical_policy_consistency")["status"] == "Consistent", label

    def structural(directory):
        (directory / "v1.0.yaml").write_text("rules: [unclosed\n", encoding="utf-8")
    assert resolve_current_policy(_policy_dir(tmp_path, "s_struct", structural), REAL_SCOPE) == (
        None, "current policy structural failure")
    missing_dir = tmp_path / "s_missing"
    missing_dir.mkdir()
    assert resolve_current_policy(missing_dir, REAL_SCOPE) == (
        None, "current policy unavailable")

    def corrupt(directory):
        text = (directory / "v1.0.yaml").read_text(encoding="utf-8")
        (directory / "v1.0.yaml").write_text(
            text.replace("Confidence below the configured threshold",
                         "Confidence below threshold"), encoding="utf-8")
    assert resolve_current_policy(_policy_dir(tmp_path, "s_corrupt", corrupt), REAL_SCOPE) == (
        None, "current policy integrity failure")

    def mismatch_declared(directory):
        text = (directory / "v1.0.yaml").read_text(encoding="utf-8")
        (directory / "v1.0.yaml").write_text(
            text.replace('routing_policy_version: "1.0"', 'routing_policy_version: "1.1"'),
            encoding="utf-8")
    assert resolve_current_policy(_policy_dir(tmp_path, "s_decl", mismatch_declared), REAL_SCOPE) == (
        None, "current policy artifact version mismatch")
    # A structurally invalid, integrity-failing, or version-mismatched
    # current artifact also reports compatibility Unavailable on a record.
    outcome = _validate(record, policy_dir=_policy_dir(tmp_path, "s_struct2", structural))
    assert _check(outcome, "current_evaluator_compatibility") == {
        "status": "Unavailable", "reason": "current policy structural failure"}
    # Note: the "current evaluator cannot evaluate the record" branch
    # cannot be reached through validate_record for a structurally
    # valid completed record, because the inputs that would make the
    # evaluator fail (a null or invalid ticket_type, confidence_score,
    # or pii_detected) make the record malformed first, and a malformed
    # completed record reports Check 5 as Not applicable (see test 49).
    # The evaluator failure itself is covered at the evaluator level:
    bad, failure = routing_policy.evaluate(
        routing_policy.load_policy(REAL_POLICY_DIR / "v1.0.yaml"),
        {"ticket_type": "access_request", "confidence_score": 0.99,
         "pii_detected": None})
    assert bad is None
    assert failure["handling_reason"] == REASON_PII_INVARIANT


def test_13_7_25_direct_configuration_no_fingerprint(tmp_path):
    """Test 25: when the current policy configuration contains no stored fingerprint, operation 3 returns Unavailable, not Compatible or Incompatible."""
    policy_dir = _policy_with_version(tmp_path, "v11nf", "1.1",
                                      "confidence_score < 0.7", "confidence_score < 0.7")
    text = (policy_dir / "v1.1.yaml").read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if not line.startswith("fingerprint:")]
    (policy_dir / "v1.1.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    scope = _scope_file(tmp_path, "scope11.yaml", "1.1")
    assert resolve_current_policy(policy_dir, scope) == (None, "current policy structural failure")
    outcome = _validate(_new_record("d1"), policy_dir=policy_dir, scope_path=scope)
    assert _check(outcome, "current_evaluator_compatibility") == {
        "status": "Unavailable", "reason": "current policy structural failure"}
    assert _check(outcome, "historical_policy_consistency")["status"] == "Consistent"


# --- Section 13.7 acceptance tests 26 to 51 ---


def test_13_7_26_union_scope(tmp_path):
    """Test 26: a deleted dependency, an added untracked dependency, and a renamed dependency are each detected as a working-tree modification, and rename handling checks both paths."""
    assert _parse_porcelain_z(b"R  new.py\x00old.py\x00?? untracked.py\x00") == {
        "new.py", "old.py", "untracked.py"}
    assert _parse_porcelain_z(b"M  bot_engine/routing_policy.py\x00") == {
        "bot_engine/routing_policy.py"}
    evaluator = (ROOT / "bot_engine" / "routing_policy.py").read_text(encoding="utf-8")
    helper_text = "VALUE = 1\n"
    repo, head = _git_repo(tmp_path, "union_base",
                           evaluator_text=evaluator + "\nimport helper_old\n",
                           extra_files={"helper_old.py": helper_text})
    assert _check(_git_validate(repo, head), "historical_evaluator_validation") == {
        "status": "Validated", "reason": ""}
    (repo / "helper_old.py").unlink()
    assert _check(_git_validate(repo, head), "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    _git(repo, "checkout", "--", "helper_old.py")
    _git(repo, "mv", "helper_old.py", "helper_new.py")
    path = repo / "bot_engine" / "routing_policy.py"
    path.write_text(path.read_text(encoding="utf-8").replace(
        "import helper_old", "import helper_new"), encoding="utf-8")
    assert _check(_git_validate(repo, head), "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    repo2, head2 = _git_repo(tmp_path, "union_added",
                             evaluator_text=evaluator + "\nimport helper_xyz\n")
    (repo2 / "helper_xyz.py").write_text(helper_text, encoding="utf-8")
    assert _check(_git_validate(repo2, head2), "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    repo3, head3 = _git_repo(tmp_path, "union_deleted")
    (repo3 / "bot_engine" / "routing_policy.py").unlink()
    assert _check(_git_validate(repo3, head3), "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}


def test_13_7_27_legacy_reason_route_table():
    """Test 27: a legacy record whose reason and route do not match the section 10.4 table is unrecognized; a missing route or reason is reported with that limitation, never inferred."""
    mismatch = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["confidence"],
                              result={"confidence_score": 0.5})
    assert _validate(mismatch)["category"] == "legacy_unrecognized"
    mismatch = _legacy_record("L1", "human_agent", HISTORICAL_REASONS["default"])
    assert _validate(mismatch)["category"] == "legacy_unrecognized"
    no_route = _legacy_record("L1", None, HISTORICAL_REASONS["pii"])
    result = _validate(no_route)
    assert result["category"] == "legacy_insufficient_information"
    assert result["legacy"]["reason"] == "routing_decision present but malformed"
    assert result["disposition"] is None
    no_reason = _legacy_record("L1", "human_agent", None)
    result = _validate(no_reason)
    assert result["category"] == "legacy_insufficient_information"
    assert result["disposition"] is None


def test_13_7_28_legacy_minimum_validation():
    """Test 28: a legacy record failing the minimum legacy requirements is structurally uninterpretable, and new-schema validation rules are not applied to legacy records."""
    missing_id = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"])
    del missing_id["decision_id"]
    result = _validate(missing_id)
    assert result["category"] == "legacy_uninterpretable"
    assert result["legacy"]["reason"] == "decision_id is missing or not a string"
    missing_ticket = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"])
    del missing_ticket["ticket"]
    assert _validate(missing_ticket)["category"] == "legacy_uninterpretable"
    no_result = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"])
    no_result["result"] = "not a dict"
    assert _validate(no_result)["category"] == "legacy_uninterpretable"
    bad_type = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"],
                              result={"ticket_type": "teleportation"})
    result = _validate(bad_type)
    assert result["category"] == "derived_automated_handling"
    assert result["legacy"]["field_errors"] == ["unrecognized legacy ticket type"]
    assert result["disposition"] == "automated_handling"


def test_13_7_29_legacy_contains_pii(tmp_path, capsys):
    """Test 29: legacy contains_pii missing or null displays PII Unknown without inferring a routing reason; a non-Boolean value is a legacy PII field error, displays Unknown, and is not used."""
    missing = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"])
    del missing["result"]["contains_pii"]
    result = _validate(missing)
    assert result["category"] == "derived_automated_handling"
    assert result["legacy"]["pii"] == "Unknown"
    null = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"],
                          result={"contains_pii": None})
    assert _validate(null)["legacy"]["pii"] == "Unknown"
    bad = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"],
                         result={"contains_pii": "yes"})
    result = _validate(bad)
    assert result["category"] == "derived_automated_handling"
    assert result["legacy"]["field_errors"] == ["legacy PII field error"]
    assert result["legacy"]["pii"] == "Unknown"
    assert result["disposition"] == "automated_handling"
    _write_fixture(tmp_path, [missing, bad])
    viewer = _viewer(tmp_path)
    viewer.display_entries()
    output = capsys.readouterr().out
    assert output.count("PII:         Unknown") == 2


def test_13_7_30_incomplete_routing_subcount(tmp_path, capsys):
    """Test 30: incomplete_routing is labeled as a subset of malformed records and counts only new-schema completed records with routing_decision None."""
    incomplete = _new_record("m1", result={"routing_decision": None})
    failed = _failed_record("f1", "api_failed", REASON_API_FAILED)
    skipped = _skipped_record("s1", "empty_input")
    legacy = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"],
                            result={"routing_decision": None})
    del legacy["result"]["routing_decision"]
    _write_fixture(tmp_path, [incomplete, failed, skipped, legacy, _new_record("ok1")])
    viewer = _viewer(tmp_path)
    stats = viewer.generate_summary_stats()
    assert stats["incomplete_routing"] == 1
    assert stats["malformed"] == 1
    assert stats["fail_closed_human_review"] == 1
    assert stats["skipped"] == 1
    assert stats["legacy_insufficient_information"] == 1
    output = capsys.readouterr().out
    assert "incomplete_routing (a subset of malformed records): 1" in output


def test_13_7_31_missing_historical_artifact_current_independent(tmp_path):
    """Test 31 (Test A): a completed record with a missing historical artifact reports each check separately, and current compatibility is determined independently by the current policy evidence alone."""
    policy_dir = _policy_with_version(tmp_path, "v11only", "1.1",
                                      "confidence_score < 0.7", "confidence_score < 0.7")
    (policy_dir / "v1.0.yaml").unlink()
    scope = _scope_file(tmp_path, "scope11.yaml", "1.1")
    result = _validate(_new_record("d1"), policy_dir=policy_dir, scope_path=scope)
    assert result["malformed"] == []
    assert result["category"] == "automated_handling"
    assert _check(result, "policy_artifact_integrity") == {
        "status": "Unavailable", "reason": "policy artifact unavailable"}
    assert _check(result, "record_to_artifact_binding") == {
        "status": "Unavailable", "reason": "policy artifact unavailable"}
    assert _check(result, "historical_policy_consistency") == {
        "status": "Unavailable", "reason": "policy artifact unavailable"}
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "policy artifact unavailable"}
    assert _check(result, "current_evaluator_compatibility") == {"status": "Compatible", "reason": ""}
    assert result["findings"] == ["unvalidatable"]


def test_13_7_32_legacy_no_new_schema_provenance(tmp_path):
    """Test 32 (Test B): a legacy record with a valid historical route but no new-schema provenance fields is validated by the section 10.4 mechanism only; operations 1 to 3 are not attempted."""
    legacy = _legacy_record("L1", "human_agent", HISTORICAL_REASONS["pii"],
                            result={"contains_pii": True})
    result = _validate(legacy)
    assert result["schema"] == "legacy"
    assert result["category"] == "derived_human_review"
    assert result["disposition"] == "human_review"
    for name in result["checks"]:
        assert result["checks"][name] == {"status": "Not applicable", "reason": ""}, name
    assert result["unavailable_provenance"] == []
    _write_fixture(tmp_path, [legacy, _new_record("n1")])
    stats = _viewer(tmp_path).generate_summary_stats()
    assert stats["derived_human_review"] == 1
    assert stats["automated_handling"] == 1
    assert stats["classification_human_review"] == 0


def test_13_7_33_policy_version_sentinel(tmp_path):
    """Test 33 (Test C): routing_policy_version unknown is structurally valid, no artifact lookup is attempted, and policy provenance is reported unavailable."""
    entry = _new_record("d1", routing_policy_version="unknown")
    result = _validate(entry)
    assert result["malformed"] == []
    assert result["category"] == "automated_handling"
    assert _check(result, "policy_artifact_integrity") == {
        "status": "Unavailable", "reason": "policy version unavailable"}
    assert result["unavailable_provenance"] == ["policy provenance unavailable"]
    empty_dir = tmp_path / "empty_policies"
    empty_dir.mkdir()
    same = _validate(entry, policy_dir=empty_dir)
    for name in ("policy_artifact_integrity", "record_to_artifact_binding",
                 "historical_policy_consistency", "historical_evaluator_validation"):
        assert same["checks"][name] == result["checks"][name], name
    assert same["category"] == result["category"]
    assert _check(same, "current_evaluator_compatibility") == {
        "status": "Unavailable", "reason": "current policy unavailable"}


def test_13_7_34_unresolved_import_scope_uncertain(tmp_path):
    """Test 34 (Test D): an unresolved import in the evaluator source scope makes historical evaluator validation unavailable, never Validated."""
    evaluator = (ROOT / "bot_engine" / "routing_policy.py").read_text(encoding="utf-8")
    repo, head = _git_repo(tmp_path, "unresolved",
                           evaluator_text=evaluator + "\nimport nonexistent_module_xyz\n")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    assert "unvalidatable" in result["findings"]


def test_13_7_35_skipped_record_statistics(tmp_path):
    """Test 35 (Test E): a valid skip contributes to the skipped count, not to fail-closed human-review totals, and keeps handling disposition human_review."""
    _write_fixture(tmp_path, [_skipped_record("s1", "empty_input"),
                              _skipped_record("s2", "no_meaningful_text"),
                              _failed_record("f1", "api_failed", REASON_API_FAILED)])
    stats = _viewer(tmp_path).generate_summary_stats()
    assert stats["skipped"] == 2
    assert stats["fail_closed_human_review"] == 1
    assert stats["skipped_empty_input"] == 1
    assert stats["skipped_no_meaningful_text"] == 1
    for entry in (_skipped_record("s1", "empty_input"),
                  _skipped_record("s2", "no_meaningful_text")):
        assert _validate(entry)["disposition"] == "human_review"


def test_13_7_36_legacy_missing_routing(tmp_path, capsys):
    """Test 36 (Test F): a legacy record with missing routing is insufficient information with no derived disposition, is excluded from handling statistics, and is not counted in incomplete_routing."""
    legacy = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"],
                            result={"routing_decision": None})
    del legacy["result"]["routing_decision"]
    result = _validate(legacy)
    assert result["category"] == "legacy_insufficient_information"
    assert result["disposition"] is None
    assert result["disposition_label"] == "Not established"
    _write_fixture(tmp_path, [legacy, _new_record("ok1")])
    viewer = _viewer(tmp_path)
    stats = viewer.generate_summary_stats()
    assert stats["legacy_insufficient_information"] == 1
    assert stats["incomplete_routing"] == 0
    assert stats["automated_handling"] == 1
    assert stats["derived_automated_handling"] == 0
    viewer.display_entries()
    assert "Not established" in capsys.readouterr().out


def test_13_7_37_empty_input_model_skip_presence():
    """Test 37 (Issue A): an empty-input record with model_skip absent is malformed; no-meaningful-text requires model_skip True; completed and failed records accept model_skip False or absent."""
    empty_absent = _skipped_record("s1", "empty_input")
    del empty_absent["result"]["model_skip"]
    result = _validate(empty_absent)
    assert result["category"] == "malformed"
    assert "empty-input record with model_skip not False" in result["malformed"]
    empty_true = _skipped_record("s1", "empty_input")
    empty_true["result"]["model_skip"] = True
    assert "empty-input record with model_skip not False" in _validate(empty_true)["malformed"]
    meaningful_absent = _skipped_record("s2", "no_meaningful_text")
    del meaningful_absent["result"]["model_skip"]
    result = _validate(meaningful_absent)
    assert result["category"] == "malformed"
    assert "no-meaningful-text record with model_skip not True" in result["malformed"]
    meaningful_false = _skipped_record("s2", "no_meaningful_text")
    meaningful_false["result"]["model_skip"] = False
    assert "no-meaningful-text record with model_skip not True" in _validate(meaningful_false)["malformed"]
    completed_true = _new_record("c1", result={"model_skip": True})
    assert "completed record with model_skip True" in _validate(completed_true)["malformed"]
    assert _validate(_new_record("c1"))["malformed"] == []
    assert _validate(_new_record("c1", result={"model_skip": False}))["malformed"] == []
    failed_true = _failed_record("f1", "api_failed", REASON_API_FAILED,
                                 result={"model_skip": True})
    assert "failed record with model_skip True" in _validate(failed_true)["malformed"]
    assert _validate(_failed_record("f1", "api_failed", REASON_API_FAILED))["malformed"] == []


def test_13_7_38_unrecognized_reason():
    """Test 38: a record with a reason string matching no known reason in the historical policy is Inconsistent with reason unrecognized reason, and the viewer infers no intended rule."""
    entry = _new_record("d1", result={"routing_decision": dict(
        DEFAULT_ROUTING, reason="The model felt generous today")})
    result = _validate(entry)
    assert result["malformed"] == []
    assert _check(result, "historical_policy_consistency") == {
        "status": "Inconsistent", "reason": "unrecognized reason"}
    assert "policy_inconsistency" in result["findings"]
    assert result["category"] == "automated_handling"


def test_13_7_39_three_legacy_categories(tmp_path):
    """Test 39: structurally uninterpretable, insufficient-information, and unrecognized legacy records are reported distinctly and counted separately."""
    uninterpretable = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"])
    del uninterpretable["decision_id"]
    insufficient = _legacy_record("L2", "automated_response", HISTORICAL_REASONS["default"],
                                  result={"routing_decision": None})
    del insufficient["result"]["routing_decision"]
    malformed_routing = _legacy_record("L3", "automated_response", HISTORICAL_REASONS["default"],
                                       result={"routing_decision": "human_agent"})
    unrecognized = _legacy_record("L4", "human_agent", "not a historical reason")
    _write_fixture(tmp_path, [uninterpretable, insufficient, malformed_routing, unrecognized])
    stats = _viewer(tmp_path).generate_summary_stats()
    assert stats["legacy_uninterpretable"] == 1
    assert stats["legacy_insufficient_information"] == 2
    assert stats["legacy_unrecognized"] == 1
    assert stats["derived_automated_handling"] == 0
    assert stats["derived_human_review"] == 0
    assert _validate(uninterpretable)["category"] == "legacy_uninterpretable"
    assert _validate(insufficient)["category"] == "legacy_insufficient_information"
    assert _validate(unrecognized)["category"] == "legacy_unrecognized"


def test_13_7_40_malformed_legacy_routing_decision(tmp_path, capsys):
    """Test 40: a legacy record with routing_decision present but malformed is insufficient information with reason routing_decision present but malformed, carries a legacy routing field error, displays Not established, and is counted separately from the missing-routing sub-case and from unrecognized."""
    string_routing = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"],
                                    result={"routing_decision": "human_agent"})
    result = _validate(string_routing)
    assert result["category"] == "legacy_insufficient_information"
    assert result["legacy"]["reason"] == "routing_decision present but malformed"
    assert result["legacy"]["field_errors"] == ["legacy routing field error"]
    assert result["disposition"] is None
    assert result["disposition_label"] == "Not established"
    no_route = _legacy_record("L2", None, HISTORICAL_REASONS["pii"])
    result = _validate(no_route)
    assert result["legacy"]["reason"] == "routing_decision present but malformed"
    missing = _legacy_record("L3", "automated_response", HISTORICAL_REASONS["default"],
                             result={"routing_decision": None})
    del missing["result"]["routing_decision"]
    assert _validate(missing)["legacy"]["reason"] == "routing information missing"
    _write_fixture(tmp_path, [string_routing, missing])
    viewer = _viewer(tmp_path)
    stats = viewer.generate_summary_stats()
    assert stats["legacy_insufficient_information"] == 2
    viewer.display_entries()
    output = capsys.readouterr().out
    assert "Not established" in output
    assert "legacy routing field error" in output


def test_13_7_41_check3_with_binding_unavailable():
    """Test 41: fingerprint unknown with a located intact artifact reports Check 1 Verified, Check 2 Unavailable with reason expected fingerprint unavailable, Check 3 Unavailable, Check 4 Unavailable, and Check 5 evaluated independently."""
    result = _validate(_new_record("d1", routing_policy_fingerprint="unknown"))
    assert _check(result, "policy_artifact_integrity") == {"status": "Verified", "reason": ""}
    assert _check(result, "record_to_artifact_binding") == {
        "status": "Unavailable", "reason": "expected fingerprint unavailable"}
    assert _check(result, "historical_policy_consistency")["status"] == "Unavailable"
    assert _check(result, "historical_evaluator_validation")["status"] == "Unavailable"
    assert _check(result, "current_evaluator_compatibility") == {"status": "Compatible", "reason": ""}


def test_13_7_42_check3_with_binding_mismatch():
    """Test 42: an internally intact artifact whose stored fingerprint differs from the record's expected fingerprint reports Check 1 Verified, Check 2 Mismatch, Check 3 Unavailable, Check 4 Unavailable, and Check 5 evaluated independently."""
    result = _validate(_new_record("d1", routing_policy_fingerprint="0" * 64))
    assert _check(result, "policy_artifact_integrity") == {"status": "Verified", "reason": ""}
    assert _check(result, "record_to_artifact_binding") == {
        "status": "Mismatch", "reason": "record-to-artifact mismatch"}
    assert _check(result, "historical_policy_consistency")["status"] == "Unavailable"
    assert _check(result, "historical_evaluator_validation")["status"] == "Unavailable"
    assert _check(result, "current_evaluator_compatibility") == {"status": "Compatible", "reason": ""}


def test_13_7_43_legacy_invalid_optional_field():
    """Test 43: a legacy record with valid routing but an invalid optional field reports the field-specific error, does not use the invalid value, establishes the derived disposition, and contributes to derived handling statistics."""
    bad_confidence = _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"],
                                    result={"confidence_score": True})
    result = _validate(bad_confidence)
    assert result["category"] == "derived_automated_handling"
    assert result["legacy"]["field_errors"] == ["invalid legacy confidence value"]
    assert result["disposition"] == "automated_handling"
    bad_pii = _legacy_record("L2", "automated_response", HISTORICAL_REASONS["default"],
                            result={"contains_pii": "yes"})
    result = _validate(bad_pii)
    assert result["category"] == "derived_automated_handling"
    assert result["legacy"]["field_errors"] == ["legacy PII field error"]
    assert result["legacy"]["pii"] == "Unknown"
    assert result["disposition"] == "automated_handling"
    bad_type = _legacy_record("L3", "automated_response", HISTORICAL_REASONS["default"],
                              result={"ticket_type": "teleportation"})
    result = _validate(bad_type)
    assert result["legacy"]["field_errors"] == ["unrecognized legacy ticket type"]
    assert result["disposition"] == "automated_handling"


def test_13_7_44_exact_five_checks_unknown_policy_version():
    """Test 44: routing_policy_version unknown reports Check 1 Unavailable with reason policy version unavailable, Checks 2 to 4 Unavailable, and Check 5 evaluated independently; the record is structurally valid."""
    result = _validate(_new_record("d1", routing_policy_version="unknown"))
    assert result["malformed"] == []
    assert _check(result, "policy_artifact_integrity") == {
        "status": "Unavailable", "reason": "policy version unavailable"}
    assert _check(result, "record_to_artifact_binding") == {
        "status": "Unavailable", "reason": "policy version unavailable"}
    assert _check(result, "historical_policy_consistency") == {
        "status": "Unavailable", "reason": "policy version unavailable"}
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "policy version unavailable"}
    assert _check(result, "current_evaluator_compatibility") == {"status": "Compatible", "reason": ""}


def test_13_7_45_duplicate_rule_ids_rejected(tmp_path):
    """Test 45: a policy artifact containing two rules with the same rule_id is rejected by the loader with ValueError at load time."""
    text = V10_TEXT
    block = ('  - rule_id: pii_escalation\n    condition: pii_detected\n'
             '    route: human_agent\n    reason: PII detected\n')
    assert text.count(block) == 1
    text = text.replace(block, block + block)
    path = tmp_path / "dup.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate rule_id"):
        routing_policy.load_policy(path)


def test_13_7_46_duplicate_yaml_keys_rejected(tmp_path):
    """Test 46: a policy artifact file containing duplicate YAML keys in a mapping is rejected by the loader with ValueError at load time."""
    text = V10_TEXT + 'fingerprint: "' + "0" * 64 + '"\n'
    path = tmp_path / "dupkey.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate key"):
        routing_policy.load_policy(path)


def test_13_7_47_aliased_dynamic_import_cannot_be_clean(tmp_path):
    """Test 47: a module in the evaluator source scope that imports through an aliased dynamic import makes the source scope uncertain; the result is unknown (unavailable provenance), never clean."""
    evaluator = (ROOT / "bot_engine" / "routing_policy.py").read_text(encoding="utf-8")
    repo, head = _git_repo(tmp_path, "aliased",
                           evaluator_text=evaluator + "\nimport importlib as _il\n_LOADED = _il.import_module(\"os\")\n")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    assert "unvalidatable" in result["findings"]


def test_13_7_47_direct_import_module_cannot_be_clean(tmp_path):
    """Test 47 (direct form): a module that imports import_module directly and calls it by name makes the source scope uncertain; the result is unknown, never clean."""
    evaluator = (ROOT / "bot_engine" / "routing_policy.py").read_text(encoding="utf-8")
    repo, head = _git_repo(tmp_path, "direct",
                           evaluator_text=evaluator + "\nfrom importlib import import_module\n_LOADED = import_module(\"os\")\n")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    assert "unvalidatable" in result["findings"]


def test_13_7_47_aliased_import_module_function_cannot_be_clean(tmp_path):
    """Test 47 (aliased function form): import_module imported under an alias and called through it makes the source scope uncertain; the result is unknown, never clean."""
    evaluator = (ROOT / "bot_engine" / "routing_policy.py").read_text(encoding="utf-8")
    repo, head = _git_repo(tmp_path, "aliased_fn",
                           evaluator_text=evaluator + "\nfrom importlib import import_module as im\n_LOADED = im(\"os\")\n")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    assert "unvalidatable" in result["findings"]


def test_13_7_47_star_import_from_importlib_cannot_be_clean(tmp_path):
    """Test 47 (star-import form): a star import from importlib makes the source scope uncertain, because import_module could then be called by its bare name; the result is unknown, never clean."""
    evaluator = (ROOT / "bot_engine" / "routing_policy.py").read_text(encoding="utf-8")
    repo, head = _git_repo(tmp_path, "star",
                           evaluator_text=evaluator + "\nfrom importlib import *\n_LOADED = import_module(\"os\")\n")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    assert "unvalidatable" in result["findings"]


def test_13_7_47_builtins_eval_alias_cannot_be_clean(tmp_path):
    """Test 47 (builtins eval-alias form): eval imported from builtins under an alias and called through it makes the source scope uncertain; the result is unknown, never clean."""
    evaluator = (ROOT / "bot_engine" / "routing_policy.py").read_text(encoding="utf-8")
    repo, head = _git_repo(tmp_path, "builtins_eval",
                           evaluator_text=evaluator + "\nfrom builtins import eval as e\n_LOADED = e(\"1 + 1\")\n")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    assert "unvalidatable" in result["findings"]


def test_13_7_47_builtins_import_alias_cannot_be_clean(tmp_path):
    """Test 47 (builtins __import__-alias form): __import__ imported from builtins under an alias and called through it makes the source scope uncertain; the result is unknown, never clean."""
    evaluator = (ROOT / "bot_engine" / "routing_policy.py").read_text(encoding="utf-8")
    repo, head = _git_repo(tmp_path, "builtins_import",
                           evaluator_text=evaluator + "\nfrom builtins import __import__ as imp\n_LOADED = imp(\"os\")\n")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    assert "unvalidatable" in result["findings"]


def test_13_7_47_builtins_exec_alias_cannot_be_clean(tmp_path):
    """Test 47 (builtins exec-alias form): exec imported from builtins under an alias and called through it makes the source scope uncertain; the result is unknown, never clean."""
    evaluator = (ROOT / "bot_engine" / "routing_policy.py").read_text(encoding="utf-8")
    repo, head = _git_repo(tmp_path, "builtins_exec",
                           evaluator_text=evaluator + "\nfrom builtins import exec as ex\n_LOADED = ex(\"y = 1\")\n")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    assert "unvalidatable" in result["findings"]


def test_13_7_47_builtins_module_attribute_cannot_be_clean(tmp_path):
    """Test 47 (builtins module-attribute form): eval called as an attribute of the builtins module makes the source scope uncertain; the result is unknown, never clean."""
    evaluator = (ROOT / "bot_engine" / "routing_policy.py").read_text(encoding="utf-8")
    repo, head = _git_repo(tmp_path, "builtins_attr",
                           evaluator_text=evaluator + "\nimport builtins\n_LOADED = builtins.eval(\"1 + 1\")\n")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    assert "unvalidatable" in result["findings"]


def test_13_7_48_pii_invariant_violation_marker():
    """Test 48: an evaluator_failed record for a PII invariant violation carries the ticket marker [Ticket withheld: PII state unavailable], keeps the model-produced ticket_type and confidence_score, and is fail-closed human review."""
    entry = _failed_record("d1", "evaluator_failed", REASON_PII_INVARIANT,
                           result={"ticket_type": "access_request", "confidence_score": 0.99,
                                   "pii_detected": None},
                           ticket="[Ticket withheld: PII state unavailable]")
    assert entry["ticket"] == "[Ticket withheld: PII state unavailable]"
    assert entry["detection_failed"] is False
    assert entry["redaction_failed"] is False
    assert entry["result"]["preprocessing_failed"] is False
    assert entry["result"]["failure_kind"] is None
    result = _validate(entry)
    assert result["malformed"] == []
    assert result["category"] == "fail_closed_human_review"
    assert result["disposition"] == "human_review"


def test_13_7_49_malformed_record_check_applicability():
    """Test 49: a malformed completed record with a recorded routing decision reports Checks 3, 4, and 5 as Not applicable, while Check 1 stays applicable and Check 2 keeps its normal result."""
    retired = _validate(_new_record("d1", result={"contains_pii": False}))
    assert _check(retired, "policy_artifact_integrity") == {"status": "Verified", "reason": ""}
    assert _check(retired, "record_to_artifact_binding") == {"status": "Matched", "reason": ""}
    for name in ("historical_policy_consistency", "historical_evaluator_validation",
                 "current_evaluator_compatibility"):
        assert _check(retired, name) == {"status": "Not applicable", "reason": ""}, name
    no_routing = _validate(_new_record("d1", result={"routing_decision": None}))
    assert _check(no_routing, "policy_artifact_integrity") == {"status": "Verified", "reason": ""}
    assert _check(no_routing, "record_to_artifact_binding") == {"status": "Matched", "reason": ""}
    for name in ("historical_policy_consistency", "historical_evaluator_validation",
                 "current_evaluator_compatibility"):
        assert _check(no_routing, name) == {"status": "Not applicable", "reason": ""}, name
    mismatch = _validate(_new_record("d1", routing_policy_fingerprint="0" * 64,
                                     result={"contains_pii": False}))
    assert _check(mismatch, "record_to_artifact_binding") == {
        "status": "Mismatch", "reason": "record-to-artifact mismatch"}


def test_13_7_50_verified_clean_requires_direct_comparison(tmp_path):
    """Test 50: verified_clean requires the direct existence and byte-content comparison of every file in the union scope; a git status that reports clean does not establish it on its own."""
    repo, head = _git_repo(tmp_path, "clean_repo")
    assert _check(_git_validate(repo, head), "historical_evaluator_validation") == {
        "status": "Validated", "reason": ""}
    path = repo / "bot_engine" / "routing_policy.py"
    path.write_text(path.read_text(encoding="utf-8") + "\n# local tweak\n", encoding="utf-8")
    assert _check(_git_validate(repo, head), "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    _git(repo, "checkout", "--", "bot_engine/routing_policy.py")
    _git(repo, "update-index", "--assume-unchanged", "bot_engine/routing_policy.py")
    path.write_text(path.read_text(encoding="utf-8") + "\n# hidden tweak\n", encoding="utf-8")
    assert _git(repo, "status", "--porcelain") == ""
    assert _check(_git_validate(repo, head), "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "historical evaluator cannot be reproduced"}
    _git(repo, "update-index", "--no-assume-unchanged", "bot_engine/routing_policy.py")
    _git(repo, "checkout", "--", "bot_engine/routing_policy.py")
    assert _check(_git_validate(repo, head), "historical_evaluator_validation") == {
        "status": "Validated", "reason": ""}


def test_13_7_51_manifest_missing_tag(tmp_path):
    """Test 51, missing tag: the governed tag is missing, so historical evaluator validation is unavailable with reason environment evidence unavailable."""
    repo, head = _git_repo(tmp_path, "no_tag", mode="missing_tag")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_policy_consistency")["status"] == "Consistent"
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "environment evidence unavailable"}
    assert "unvalidatable" in result["findings"]


def test_13_7_51_manifest_unresolvable_reference(tmp_path):
    """Test 51, unresolvable reference: the governed tag points at a blob, not a commit, so historical evaluator validation is unavailable with reason environment evidence unavailable."""
    repo, head = _git_repo(tmp_path, "blob_ref", mode="blob_ref")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "environment evidence unavailable"}


def test_13_7_51_manifest_missing_in_commit(tmp_path):
    """Test 51, missing manifest: the governed tag resolves to a valid commit that does not contain the expected manifest, so historical evaluator validation is unavailable with reason environment evidence unavailable."""
    repo, head = _git_repo(tmp_path, "no_manifest", mode="no_manifest")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "environment evidence unavailable"}


def test_13_7_51_manifest_evaluator_version_mismatch(tmp_path):
    """Test 51, evaluator version mismatch: an otherwise valid manifest at the authoritative location records a different evaluator_version, so historical evaluator validation is unavailable with reason environment evidence mismatch."""
    repo, head = _git_repo(tmp_path, "mismatch_repo", mode="mismatch", manifest_version="2.0")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "environment evidence mismatch"}


def test_13_7_51_manifest_non_authoritative_location(tmp_path):
    """Test 51, non-authoritative manifest: a matching manifest exists at HEAD and under another tag, but no acceptable manifest is at the authoritative location, so it is never substituted and historical evaluator validation is unavailable with reason environment evidence unavailable."""
    repo, head = _git_repo(tmp_path, "elsewhere", mode="non_authoritative")
    assert (repo / "governance" / "build_manifests" / (head + ".json")).exists() is False
    assert (repo / "governance" / "build_manifests").exists()
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "environment evidence unavailable"}


def test_13_7_51_manifest_working_tree_only(tmp_path):
    """Test 51, working-tree-only manifest: a manifest exists only in the working tree and is treated as missing, so historical evaluator validation is unavailable with reason environment evidence unavailable."""
    repo, head = _git_repo(tmp_path, "working_only", mode="working_tree_only")
    assert (repo / "governance" / "build_manifests" / (head + ".json")).is_file()
    assert _git(repo, "status", "--porcelain") != ""
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_evaluator_validation") == {
        "status": "Unavailable", "reason": "environment evidence unavailable"}


def test_13_7_51_manifest_validated_path(tmp_path):
    """Test 51, positive case: a matching manifest at the authoritative location, with a clean evaluator source matching the record revision, validates historical evaluator validation."""
    repo, head = _git_repo(tmp_path, "validated_repo")
    result = _git_validate(repo, head)
    assert result["malformed"] == []
    assert _check(result, "historical_policy_consistency") == {"status": "Consistent", "reason": ""}
    assert _check(result, "historical_evaluator_validation") == {"status": "Validated", "reason": ""}
    assert _check(result, "current_evaluator_compatibility") == {"status": "Compatible", "reason": ""}
    assert result["findings"] == []
    assert result["category"] == "automated_handling"


def test_13_7_nullable_values_have_no_business_meaning():
    """Nullable values must not be assigned unintended business meaning: null ticket_type is not unknown, null confidence_score is not low confidence, and a null on a completed record is malformed."""
    null_type = _new_record("d1", result={"ticket_type": None})
    result = _validate(null_type)
    assert result["category"] == "malformed"
    assert "completed record with null ticket_type" in result["malformed"]
    null_confidence = _new_record("d1", result={"confidence_score": None})
    result = _validate(null_confidence)
    assert result["category"] == "malformed"
    assert "completed record with null confidence_score" in result["malformed"]
    null_type_failed = _failed_record("d1", "evaluator_failed",
                                      routing_policy.invalid_input_reason("ticket_type"),
                                      result={"ticket_type": None, "confidence_score": 0.99})
    assert _validate(null_type_failed)["malformed"] == []
    assert _validate(null_type_failed)["category"] == "fail_closed_human_review"


def test_13_7_defensive_evaluator_failure_path():
    """Defensive evaluator-failure path: when the evaluator encounters an invalid required input, the persisted record carries null for the field named in handling_reason, the offending value is not retained, and the other model-produced field is retained only if independently valid."""
    bad_confidence = _new_record("d1", result={"confidence_score": "high"})
    assert _validate(bad_confidence)["category"] == "malformed"
    record = _failed_record("d1", "evaluator_failed",
                            routing_policy.invalid_input_reason("confidence_score"),
                            result={"ticket_type": "access_request", "confidence_score": None})
    result = _validate(record)
    assert result["malformed"] == []
    assert result["category"] == "fail_closed_human_review"
    assert record["result"]["ticket_type"] == "access_request"
    assert record["result"]["confidence_score"] is None
    assert record["result"]["handling_reason"] == (
        "The routing evaluator could not evaluate the routing condition for field "
        "confidence_score because the value was missing, null, or invalid; human "
        "review required as a safeguard.")
    bad_other = _failed_record("d1", "evaluator_failed",
                               routing_policy.invalid_input_reason("confidence_score"),
                               result={"ticket_type": "teleportation", "confidence_score": None})
    assert _validate(bad_other)["category"] == "malformed"


# --- Preserved-behavior regression coverage ---


def _stats_entries():
    """A known Rev11 fixture: three completed decisions, two failures, two skips, one malformed record, two legacy records, one unrecognized schema."""
    pii_routing = {"rule_id": "pii_escalation", "route": "human_agent",
                   "reason": "PII detected"}
    return [
        _new_record("n1"),
        _human_record("n2"),
        _new_record("n3", pii_types=["email"],
                    result={"ticket_type": "billing_question",
                            "confidence_score": 0.80, "pii_detected": True,
                            "routing_decision": dict(pii_routing),
                            "handling_disposition": "human_review"}),
        _failed_record("f1", "api_failed", REASON_API_FAILED),
        _preprocessing_record("f2", "detection"),
        _skipped_record("s1", "empty_input"),
        _skipped_record("s2", "no_meaningful_text"),
        _new_record("m1", result={"routing_decision": None}),
        _legacy_record("L1", "automated_response", HISTORICAL_REASONS["default"]),
        _legacy_record("L2", "human_agent", HISTORICAL_REASONS["pii"],
                       result={"contains_pii": True}),
        {"schema_version": 2, "decision_id": "u1", "ticket": "x",
         "timestamp": TS, "result": {}},
    ]


def test_multi_file_load_order(tmp_path):
    """A logs directory with two day files plus a legacy file loads as one sorted population with the correct total."""
    day1 = [_new_record("d1-a", timestamp="2026-11-19T09:00:00+00:00"),
            _new_record("d1-b", timestamp="2026-11-19T11:00:00+00:00")]
    day2 = [_new_record("d2-a", timestamp="2026-11-20T09:00:00+00:00")]
    legacy = [_legacy_record("legacy-a", "automated_response", HISTORICAL_REASONS["default"],
                             timestamp="2026-11-18T09:00:00+00:00")]
    _write_entries(tmp_path / "logs" / "2026-11-19.jsonl", day1)
    _write_entries(tmp_path / "logs" / "2026-11-20.jsonl", day2)
    _write_entries(tmp_path / "fallback_log.jsonl", legacy)
    viewer = _viewer(tmp_path)
    assert len(viewer.entries) == 4
    assert [e["decision_id"] for e in viewer.entries] == ["legacy-a", "d1-a", "d1-b", "d2-a"]


def test_single_file_load(tmp_path):
    """An explicit log path pointing at a file loads only that file."""
    day_file = tmp_path / "logs" / "2026-11-19.jsonl"
    _write_entries(day_file, [_new_record("only-1"), _new_record("only-2")])
    _write_entries(tmp_path / "fallback_log.jsonl",
                   [_legacy_record("legacy-1", "automated_response", HISTORICAL_REASONS["default"])])
    viewer = _viewer(day_file)
    assert [e["decision_id"] for e in viewer.entries] == ["only-1", "only-2"]


def test_load_order_same_timestamp(tmp_path):
    """Same-timestamp entries across the legacy file and two day files load in deterministic order: legacy first, then day files lexicographically."""
    legacy = [_legacy_record("legacy-1", "automated_response", HISTORICAL_REASONS["default"])]
    day1 = [_new_record("day1-1")]
    day2 = [_new_record("day2-1")]
    _write_entries(tmp_path / "fallback_log.jsonl", legacy)
    _write_entries(tmp_path / "logs" / "2026-11-19.jsonl", day1)
    _write_entries(tmp_path / "logs" / "2026-11-20.jsonl", day2)
    viewer = _viewer(tmp_path)
    assert [e["decision_id"] for e in viewer.entries] == ["legacy-1", "day1-1", "day2-1"]


def test_timestamp_parsing_and_sorting(tmp_path, capsys):
    """A naive timestamp sorts as UTC, a non-string and an unparseable timestamp load with a warning and sort last, and the load order is deterministic."""
    t3 = _new_record("t3", timestamp=12345)
    t1 = _new_record("t1", timestamp="2026-11-19T10:00:00")
    t5 = _new_record("t5")
    del t5["timestamp"]
    t2 = _new_record("t2", timestamp="2026-11-19T12:00:00+02:00")
    t6 = _new_record("t6", timestamp="2026-11-19T09:00:00+00:00")
    t4 = _new_record("t4", timestamp="not-a-date")
    _write_fixture(tmp_path, [t3, t1, t5, t2, t6, t4])
    viewer = _viewer(tmp_path)
    assert [e["decision_id"] for e in viewer.entries] == ["t6", "t1", "t2", "t3", "t5", "t4"]
    output = capsys.readouterr().out
    assert output.count("Warning: Skipping unparseable timestamp") == 2


def test_filter_by_routing(tmp_path):
    """filter_by_routing returns only human_agent entries, then only automated_response entries."""
    _write_fixture(tmp_path, _stats_entries())
    viewer = _viewer(tmp_path)
    viewer.filter_by_routing("human_agent")
    assert [e["decision_id"] for e in viewer.entries] == ["n2", "n3", "L2"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_routing("automated_response")
    assert [e["decision_id"] for e in viewer.entries] == ["n1", "L1"]


def test_filter_by_date_confidence_category_status(tmp_path):
    """Date-range, confidence, category, and status filters each return the expected subset."""
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    recent = _new_record("r1", timestamp=(now - timedelta(days=1)).isoformat())
    old = _new_record("r2", timestamp=(now - timedelta(days=10)).isoformat())
    _write_fixture(tmp_path, [recent, old, _human_record("r3"),
                              _failed_record("r4", "api_failed", REASON_API_FAILED),
                              _skipped_record("r5", "empty_input")])
    viewer = _viewer(tmp_path)
    viewer.filter_by_date_range(7)
    assert [e["decision_id"] for e in viewer.entries] == ["r3", "r4", "r5", "r1"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_confidence(0.85, 1.0)
    assert [e["decision_id"] for e in viewer.entries] == ["r2", "r3", "r1"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_category("compliance_flag")
    assert [e["decision_id"] for e in viewer.entries] == ["r3"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_status("failed")
    assert [e["decision_id"] for e in viewer.entries] == ["r4"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_status("skipped")
    assert [e["decision_id"] for e in viewer.entries] == ["r5"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_status("completed")
    assert [e["decision_id"] for e in viewer.entries] == ["r2", "r3", "r1"]


def test_search_filters(tmp_path):
    """Each search filter returns exact matches, including case-insensitive substrings and missing-field exclusion."""
    entries = [
        _new_record("id-aaa", subject="Password reset help", sender="Jane Smith <jane@example.com>",
                    sender_domain="example.com", source_ticket_id="INC-100"),
        _new_record("id-bbb", subject="Billing question", sender="Bob Jones <bob@corp.com>",
                    sender_domain="corp.com", source_ticket_id="INC-200"),
        _new_record("id-ccc", ticket="The printer is jammed."),
    ]
    _write_fixture(tmp_path, entries)
    viewer = _viewer(tmp_path)
    viewer.filter_by_decision_id("id-aaa")
    assert [e["decision_id"] for e in viewer.entries] == ["id-aaa"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_source_ticket_id("INC-200")
    assert [e["decision_id"] for e in viewer.entries] == ["id-bbb"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_subject("PASSWORD")
    assert [e["decision_id"] for e in viewer.entries] == ["id-aaa"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_sender("bob jones")
    assert [e["decision_id"] for e in viewer.entries] == ["id-bbb"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_sender_domain("EXAMPLE.COM")
    assert [e["decision_id"] for e in viewer.entries] == ["id-aaa"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_text("PRINTER")
    assert [e["decision_id"] for e in viewer.entries] == ["id-ccc"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_text("password reset")
    assert [e["decision_id"] for e in viewer.entries] == ["id-aaa"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_subject("nonexistent")
    assert viewer.entries == []


def test_malformed_exact_match_filters(tmp_path):
    """Non-string stored values never match an exact filter and never raise, including the sender_domain lowercasing path."""
    entries = [
        _new_record("good-id", subject="A subject", sender="Jane", sender_domain="example.com",
                    source_ticket_id="INC-1"),
        _new_record(123, subject="Bad id", sender="Bob", sender_domain=456, source_ticket_id=["INC-9"]),
    ]
    _write_fixture(tmp_path, entries)
    viewer = _viewer(tmp_path)
    viewer.filter_by_decision_id("good-id")
    assert [e["decision_id"] for e in viewer.entries] == ["good-id"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_decision_id("123")
    assert viewer.entries == []
    viewer = _viewer(tmp_path)
    viewer.filter_by_source_ticket_id("INC-1")
    assert [e["decision_id"] for e in viewer.entries] == ["good-id"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_source_ticket_id("INC-9")
    assert viewer.entries == []
    viewer = _viewer(tmp_path)
    viewer.filter_by_sender_domain("example.com")
    assert [e["decision_id"] for e in viewer.entries] == ["good-id"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_sender_domain("456")
    assert viewer.entries == []


def test_filter_by_pii_strict_identity(tmp_path):
    """filter_by_pii uses pii_detected for new-schema records and contains_pii for legacy records, with strict Boolean identity: a missing, null, or non-Boolean value never matches either way."""
    yes_new = _new_record("p-yes-new", result={"pii_detected": True}, pii_types=["email"])
    no_new = _new_record("p-no-new", result={"pii_detected": False})
    missing_new = _new_record("p-missing-new")
    del missing_new["result"]["pii_detected"]
    bad_new = _new_record("p-bad-new", result={"pii_detected": "yes"})
    yes_leg = _legacy_record("p-yes-leg", "human_agent", HISTORICAL_REASONS["pii"],
                             result={"contains_pii": True})
    no_leg = _legacy_record("p-no-leg", "automated_response", HISTORICAL_REASONS["default"],
                            result={"contains_pii": False})
    entries = [yes_new, no_new, missing_new, bad_new, yes_leg, no_leg,
               _failed_record("p-failed", "api_failed", REASON_API_FAILED)]
    _write_fixture(tmp_path, entries)
    viewer = _viewer(tmp_path)
    viewer.filter_by_pii(True)
    assert [e["decision_id"] for e in viewer.entries] == ["p-yes-new", "p-yes-leg"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_pii(False)
    assert [e["decision_id"] for e in viewer.entries] == ["p-no-new", "p-no-leg", "p-failed"]


def test_malformed_field_filters(tmp_path):
    """A numeric subject and a list ticket do not crash filtering, stats, display, or export, and never match a substring filter."""
    f1 = _new_record("f1", subject=12345)
    f2 = _new_record("f2", subject="A subject", ticket=["a", "list"])
    _write_fixture(tmp_path, [f1, f2])
    viewer = _viewer(tmp_path)
    viewer.filter_by_subject("subject")
    assert [e["decision_id"] for e in viewer.entries] == ["f2"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_text("reset")
    assert [e["decision_id"] for e in viewer.entries] == ["f1"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_text("subject")
    assert [e["decision_id"] for e in viewer.entries] == ["f2"]
    viewer = _viewer(tmp_path)
    stats = viewer.generate_summary_stats()
    assert stats["total_parseable"] == 2
    viewer.display_entries()
    out = tmp_path / "out.csv"
    viewer.export_to_csv(out)
    rows = list(csv.DictReader(out.open()))
    assert len(rows) == 2
    assert rows[1]["ticket_text"] == "['a', 'list']"


def test_stats_known_fixture(tmp_path, capsys):
    """Stats on a known Rev11 fixture return the hand-computed Human Routing Rate and averages."""
    _write_fixture(tmp_path, _stats_entries())
    viewer = _viewer(tmp_path)
    stats = viewer.generate_summary_stats()
    assert stats["total_parseable"] == 11
    assert stats["automated_handling"] == 1
    assert stats["classification_human_review"] == 2
    assert stats["fail_closed_human_review"] == 2
    assert stats["skipped"] == 2
    assert stats["skipped_empty_input"] == 1
    assert stats["skipped_no_meaningful_text"] == 1
    assert stats["derived_automated_handling"] == 1
    assert stats["derived_human_review"] == 1
    assert stats["malformed"] == 1
    assert stats["unrecognized_schema"] == 1
    assert stats["completed_decisions"] == 3
    assert stats["human"] == 2
    assert stats["automated"] == 1
    assert stats["human_routing_rate"] == pytest.approx(2 / 3)
    assert stats["average_confidence"] == pytest.approx(2.69 / 3)
    assert stats["average_confidence_by_route"]["human_agent"] == pytest.approx(1.70 / 2)
    assert stats["average_confidence_by_route"]["automated_response"] == pytest.approx(0.99)
    assert stats["pii_count"] == 2
    assert stats["api_failed"] == 1
    assert stats["preprocessing_failed"] == 1
    assert stats["preprocessing_failed_detection"] == 1
    assert stats["preprocessing_failed_redaction"] == 0
    assert stats["model_output_invalid"] == 0
    assert stats["client_not_initialized"] == 0
    assert stats["evaluator_failed"] == 0
    assert stats["incomplete_routing"] == 1
    assert stats["validation"]["policy_artifact_integrity"] == {"Verified": 8, "Not applicable": 3}
    assert stats["validation"]["record_to_artifact_binding"] == {"Matched": 4, "Not applicable": 7}
    assert stats["validation"]["historical_policy_consistency"] == {"Consistent": 3, "Not applicable": 8}
    assert stats["validation"]["historical_evaluator_validation"] == {"Unavailable": 3, "Not applicable": 8}
    assert stats["validation"]["current_evaluator_compatibility"] == {"Compatible": 3, "Not applicable": 8}
    assert stats["findings"] == {"unvalidatable": 3, "malformed": 1, "unrecognized schema version": 1}
    output = capsys.readouterr().out
    assert "Human Routing Rate: 66.7% (2/3)" in output


def test_stats_denominator_zero(tmp_path, capsys):
    """With no completed decisions, the rate and averages are None and display as Unavailable, not 0 percent."""
    entries = [_failed_record("f1", "api_failed", REASON_API_FAILED)]
    _write_fixture(tmp_path, entries)
    viewer = _viewer(tmp_path)
    stats = viewer.generate_summary_stats()
    assert stats["total_parseable"] == 1
    assert stats["completed_decisions"] == 0
    assert stats["human_routing_rate"] is None
    assert stats["average_confidence"] is None
    assert stats["average_confidence_by_route"]["human_agent"] is None
    assert stats["average_confidence_by_route"]["automated_response"] is None
    assert stats["api_failed"] == 1
    output = capsys.readouterr().out
    assert "Human Routing Rate: Unavailable" in output
    assert "Human Routing Rate: 0.0%" not in output


def test_stats_population_caveat(tmp_path, capsys):
    """Stats state that they describe the parseable records, not a guaranteed complete population."""
    _write_fixture(tmp_path, _stats_entries())
    viewer = _viewer(tmp_path)
    viewer.generate_summary_stats()
    output = capsys.readouterr().out
    assert "parseable records" in output
    assert "not a guaranteed complete population" in output
    assert "Fallback Rate" not in output


def test_stats_nonfinite_confidence(tmp_path):
    """NaN and infinite confidence values make a completed record malformed, so they are excluded from the average."""
    entries = [
        _new_record("c1", result={"confidence_score": float("nan")}),
        _new_record("c2", result={"confidence_score": float("inf")}),
        _new_record("c3", result={"confidence_score": float("-inf")}),
        _new_record("c4", result={"confidence_score": 0.80}),
    ]
    _write_fixture(tmp_path, entries)
    viewer = _viewer(tmp_path)
    stats = viewer.generate_summary_stats()
    assert stats["total_parseable"] == 4
    assert stats["malformed"] == 3
    assert stats["completed_decisions"] == 1
    assert stats["automated"] == 1
    assert stats["average_confidence"] == pytest.approx(0.80)


def test_stats_malformed_flags(tmp_path):
    """Malformed flag values make the record malformed and are never silently treated as False."""
    g1 = _new_record("g1", result={"api_failed": "false"})
    g2 = _new_record("g2", result={"preprocessing_failed": None})
    g3 = _skipped_record("g3", "empty_input")
    g3["result"]["model_skip"] = 0
    g4 = _new_record("g4", result={"confidence_score": 0.90})
    _write_fixture(tmp_path, [g1, g2, g3, g4])
    viewer = _viewer(tmp_path)
    stats = viewer.generate_summary_stats()
    assert stats["total_parseable"] == 4
    assert stats["malformed"] == 3
    assert stats["api_failed"] == 0
    assert stats["preprocessing_failed"] == 0
    assert stats["completed_decisions"] == 1
    assert stats["automated"] == 1


def test_nested_structure_fixture(tmp_path):
    """Malformed nested structures do not crash, are counted as malformed or legacy uninterpretable, and a valid ticket string still matches a text search."""
    n1 = {"decision_id": "n1", "ticket": "Please reset my password.",
          "result": "not a dict", "timestamp": TS}
    n2 = _new_record("n2")
    n2["result"] = None
    n3 = _new_record("n3", result={"routing_decision": "human_agent"})
    n4 = _legacy_record("n4", "automated_response", HISTORICAL_REASONS["default"],
                        result={"ticket_type": ["access_request"]})
    n5 = _new_record("n5", subject=123, ticket="Please reset my password for the widget.")
    _write_fixture(tmp_path, [n1, n2, n3, n4, n5])
    viewer = _viewer(tmp_path)
    stats = viewer.generate_summary_stats()
    assert stats["total_parseable"] == 5
    assert stats["legacy_uninterpretable"] == 1
    assert stats["malformed"] == 2
    assert stats["derived_automated_handling"] == 1
    assert stats["completed_decisions"] == 1
    assert stats["automated"] == 1
    viewer.display_entries()
    out = tmp_path / "out.csv"
    viewer.export_to_csv(out)
    assert len(list(csv.DictReader(out.open()))) == 5
    viewer = _viewer(tmp_path)
    viewer.filter_by_text("widget")
    assert [e["decision_id"] for e in viewer.entries] == ["n5"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_routing("automated_response")
    assert [e["decision_id"] for e in viewer.entries] == ["n4", "n5"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_routing("human_agent")
    assert viewer.entries == []


def test_top_level_values_skipped(tmp_path):
    """Null, list, string, and number lines are skipped safely with a warning and counted in nothing."""
    content = "\n".join([
        "null",
        "[1, 2]",
        '"a string"',
        "42",
        json.dumps(_new_record("ok-1")),
        "",
    ]) + "\n"
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "2026-11-19.jsonl").write_text(content)
    viewer = _viewer(tmp_path)
    assert len(viewer.entries) == 1
    stats = viewer.generate_summary_stats()
    assert stats["total_parseable"] == 1


def test_malformed_lines_skipped(tmp_path, capsys):
    """Malformed lines and partial lines are skipped with a warning and do not crash load, stats, or export."""
    content = "\n".join([
        "{not json",
        '{"decision_id": "partial-1", "ticket": "trunc',
        json.dumps(_new_record("good-1")),
        "",
    ]) + "\n"
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "2026-11-19.jsonl").write_text(content)
    viewer = _viewer(tmp_path)
    assert len(viewer.entries) == 1
    assert viewer.entries[0]["decision_id"] == "good-1"
    output = capsys.readouterr().out
    assert output.count("Warning: Skipping malformed log entry") == 2
    stats = viewer.generate_summary_stats()
    assert stats["total_parseable"] == 1
    viewer.display_entries()
    out = tmp_path / "report.csv"
    viewer.export_to_csv(out)
    assert len(list(csv.DictReader(out.open()))) == 1


def test_complete_looking_line_loaded(tmp_path):
    """A complete-looking line from a failed write is loaded as a parseable entry, because the viewer cannot distinguish it from an ordinary successful write."""
    _write_fixture(tmp_path, [_new_record("complete-1")])
    viewer = _viewer(tmp_path)
    assert len(viewer.entries) == 1
    stats = viewer.generate_summary_stats()
    assert stats["total_parseable"] == 1
    assert stats["completed_decisions"] == 1


def test_missing_path_warning(tmp_path, capsys):
    """A missing log path keeps the warning and an empty result."""
    viewer = _viewer(tmp_path / "does-not-exist")
    assert viewer.entries == []
    output = capsys.readouterr().out
    assert "Warning: Log file not found" in output
    stats = viewer.generate_summary_stats()
    assert stats["total_parseable"] == 0
    assert stats["completed_decisions"] == 0
    assert stats["human_routing_rate"] is None
    assert stats["average_confidence"] is None
    assert stats["human"] == 0
    assert stats["automated"] == 0


def test_pii_display(tmp_path, capsys):
    """Display shows Yes for Boolean True, No for Boolean False, and Unknown for missing or malformed pii_detected, while stats and filtering keep strict Boolean identity."""
    yes = _new_record("p-yes", result={"pii_detected": True}, pii_types=["email"])
    no = _new_record("p-no", result={"pii_detected": False})
    missing = _new_record("p-missing")
    del missing["result"]["pii_detected"]
    malformed = _new_record("p-malformed", result={"pii_detected": "yes"})
    legacy_yes = _legacy_record("p-leg-yes", "human_agent", HISTORICAL_REASONS["pii"],
                                result={"contains_pii": True})
    _write_fixture(tmp_path, [yes, no, missing, malformed, legacy_yes])
    viewer = _viewer(tmp_path)
    viewer.display_entries()
    output = capsys.readouterr().out
    assert output.count("PII:         Yes") == 2
    assert output.count("PII:         No") == 1
    assert output.count("PII:         Unknown") == 2
    stats = viewer.generate_summary_stats()
    assert stats["pii_count"] == 2
    viewer = _viewer(tmp_path)
    viewer.filter_by_pii(True)
    assert [e["decision_id"] for e in viewer.entries] == ["p-yes", "p-leg-yes"]
    viewer = _viewer(tmp_path)
    viewer.filter_by_pii(False)
    assert [e["decision_id"] for e in viewer.entries] == ["p-no"]


def test_legacy_pii_reason_display(tmp_path, capsys):
    """A legacy record with the historical contains_pii reason displays the human-readable explanation PII detected, not the historical reason string."""
    legacy = _legacy_record("L1", "human_agent", HISTORICAL_REASONS["pii"],
                            result={"contains_pii": True})
    _write_fixture(tmp_path, [legacy])
    viewer = _viewer(tmp_path)
    viewer.display_entries()
    output = capsys.readouterr().out
    assert "Reason:      PII detected" in output
    assert HISTORICAL_REASONS["pii"] not in output


def test_display_malformed_and_validation(tmp_path, capsys):
    """Display of a malformed record lists its malformed reasons and the five validation checks with their statuses."""
    entry = _new_record("m1", result={"routing_decision": None})
    _write_fixture(tmp_path, [entry])
    viewer = _viewer(tmp_path)
    viewer.display_entries()
    output = capsys.readouterr().out
    assert "Malformed:" in output
    assert "classification_status 'completed' with no routing decision" in output
    assert "policy_artifact_integrity: Verified" in output
    assert "record_to_artifact_binding: Matched" in output
    assert "historical_policy_consistency: Not applicable" in output
    assert "Handled by:  Automated handling" in output


def test_9_5c_no_match_fallback_rule_id_is_malformed():
    """Section 9.5: a new-schema routing_decision with rule_id no_match_fallback is malformed, because all valid policy versions contain an else rule, making the fallback unreachable."""
    entry = _new_record("nmf", result={"routing_decision": {
        "rule_id": "no_match_fallback", "route": "human_agent",
        "reason": "No matching rule; defaulted to human review"},
        "handling_disposition": "human_review"})
    result = _validate(entry)
    assert result["malformed"] == [
        "routing_decision rule_id 'no_match_fallback' is malformed for a new-schema record"]
    assert result["category"] == "malformed"


def test_2_6c_display_explanation_for_failed_and_skipped(tmp_path, capsys):
    """Section 2.6: for a failed or skipped record the displayed explanation is the handling_reason; for a record with no routing reason and no handling_reason it is Unavailable."""
    failed = _failed_record("f1", "api_failed", REASON_API_FAILED)
    legacy_missing = _legacy_record("L-missing", "human_agent",
                                    HISTORICAL_REASONS["compliance"])
    del legacy_missing["result"]["routing_decision"]
    _write_fixture(tmp_path, [failed, legacy_missing])
    viewer = _viewer(tmp_path)
    viewer.display_entries()
    output = capsys.readouterr().out
    assert "Reason:      " + REASON_API_FAILED in output
    assert "Reason:      Unavailable" in output


def test_export_columns_and_order(tmp_path):
    """Export writes one row per filtered entry with the Rev11 columns present, in the stated order."""
    entry = _new_record("exp-1", subject="Password help", sender="Jane <jane@example.com>",
                        sender_domain="example.com", source_ticket_id="INC-7")
    _write_fixture(tmp_path, [entry])
    viewer = _viewer(tmp_path)
    out = tmp_path / "report.csv"
    viewer.export_to_csv(out)
    with out.open(newline="") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == CSV_COLUMNS
        assert reader.fieldnames == [
            "timestamp", "decision_id", "classification_status", "ticket_type",
            "confidence_score", "pii_detected", "contains_pii", "ticket_text",
            "subject", "sender", "sender_domain", "source_ticket_id", "route",
            "rule_id", "reason", "handling_disposition", "handling_reason",
            "skip_reason", "routing_policy_version", "routing_policy_fingerprint",
            "evaluator_version", "evaluator_revision", "evaluator_revision_status",
        ]
        rows = list(reader)
    assert len(rows) == 1
    row = rows[0]
    assert row["decision_id"] == "exp-1"
    assert row["subject"] == "Password help"
    assert row["sender"] == "Jane <jane@example.com>"
    assert row["sender_domain"] == "example.com"
    assert row["source_ticket_id"] == "INC-7"
    assert row["route"] == "automated_response"
    assert row["rule_id"] == "default_automated_response"
    assert row["reason"] == "No preceding escalation rule matched"
    assert row["timestamp"] == TS
    assert row["ticket_type"] == "access_request"
    assert row["classification_status"] == "completed"
    assert row["pii_detected"] == "False"
    assert row["contains_pii"] == ""
    assert row["handling_disposition"] == "automated_handling"
    assert row["routing_policy_version"] == "1.0"
    assert row["routing_policy_fingerprint"] == FINGERPRINT
    assert row["evaluator_version"] == "1.0"
    assert row["evaluator_revision"] == HEAD
    assert row["evaluator_revision_status"] == "working_tree_modified"


def test_export_formula_protection(tmp_path):
    """Every exported cell starting with =, +, -, or @, including after leading space or tab, carries the single-quote prefix."""
    entry = _new_record("-abc", ticket="=1+1", subject=" =2+2", sender="\t=3+3",
                        sender_domain="@evil.com", source_ticket_id="+123",
                        result={"confidence_score": -0.5,
                                "routing_decision": {"rule_id": "default_automated_response",
                                                     "route": "automated_response",
                                                     "reason": "=reason"}})
    _write_fixture(tmp_path, [entry])
    viewer = _viewer(tmp_path)
    out = tmp_path / "report.csv"
    viewer.export_to_csv(out)
    rows = list(csv.DictReader(out.open()))
    assert len(rows) == 1
    row = rows[0]
    assert row["ticket_text"] == "'=1+1"
    assert row["subject"] == "' =2+2"
    assert row["sender"] == "'\t=3+3"
    assert row["sender_domain"] == "'@evil.com"
    assert row["source_ticket_id"] == "'+123"
    assert row["decision_id"] == "'-abc"
    assert row["reason"] == "'=reason"
    assert row["confidence_score"] == "'-0.5"
    assert row["ticket_type"] == "access_request"
    assert row["route"] == "automated_response"


def test_export_missing_values_are_empty(tmp_path):
    """Missing values export as empty strings."""
    entry = _new_record("exp-2")
    _write_fixture(tmp_path, [entry])
    viewer = _viewer(tmp_path)
    out = tmp_path / "report.csv"
    viewer.export_to_csv(out)
    rows = list(csv.DictReader(out.open()))
    assert rows[0]["subject"] == ""
    assert rows[0]["sender"] == ""
    assert rows[0]["sender_domain"] == ""
    assert rows[0]["source_ticket_id"] == ""
    assert rows[0]["handling_reason"] == ""
    assert rows[0]["skip_reason"] == ""


def test_export_legacy_row(tmp_path):
    """A legacy row exports contains_pii from the legacy result and leaves pii_detected empty."""
    legacy = _legacy_record("L1", "human_agent", HISTORICAL_REASONS["pii"],
                            result={"contains_pii": True})
    _write_fixture(tmp_path, [legacy])
    viewer = _viewer(tmp_path)
    out = tmp_path / "report.csv"
    viewer.export_to_csv(out)
    rows = list(csv.DictReader(out.open()))
    assert rows[0]["contains_pii"] == "True"
    assert rows[0]["pii_detected"] == ""
    assert rows[0]["route"] == "human_agent"
    assert rows[0]["reason"] == HISTORICAL_REASONS["pii"]
    assert rows[0]["routing_policy_version"] == ""
    assert rows[0]["classification_status"] == ""


def test_cli_route_rejects_bad_value(monkeypatch):
    """--route accepts only human_agent or automated_response and fails with a usage error otherwise."""
    import sys
    monkeypatch.setattr(sys, "argv", ["fallback_viewer.py", "--route", "bogus"])
    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 2
