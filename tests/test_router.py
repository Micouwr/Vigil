# tests/test_router.py
import contextlib
import json
import os
import re
import shutil
import uuid
import pytest
import httpx2
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch, MagicMock
from google.genai import errors as genai_errors
from bot_engine import routing_policy
from bot_engine.router import (
    classify_ticket,
    load_config,
    ClientNotInitializedError,
    ModelOutputValidationError,
    POLICY,
    process_llm_response,
    invoke_llm,
    prepare_prompt,
    TICKET_TYPES,
)

# The real seven in-scope ticket categories (Rev11 Section 8).
REAL_TICKET_TYPES = [
    "access_request",
    "password_reset",
    "software_issue",
    "hardware_issue",
    "billing_question",
    "compliance_flag",
    "unknown",
]

EXPECTED_FINGERPRINT = "498f5525795b0e2ccf4c8edf5da9600478811862d9bb7ba29340c5c8679e1ee7"


def _read_day_entries(tmp_path):
    """Reads all entries from the tmp_path day files, in file order."""
    entries = []
    logs_dir = tmp_path / "logs"
    for day_file in sorted(logs_dir.glob("*.jsonl")):
        entries.extend(
            json.loads(line) for line in day_file.read_text().splitlines() if line.strip()
        )
    return entries

@contextlib.contextmanager
def _tmp_project_root(tmp_path):
    """Yields a tmp project root holding the prompt template, with get_project_root patched."""
    (tmp_path / "prompts").mkdir(exist_ok=True)
    shutil.copy(
        Path(__file__).parent.parent / "prompts" / "classification_prompt.txt",
        tmp_path / "prompts" / "classification_prompt.txt",
    )
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        yield tmp_path

def _mock_llm(mock_client, category, confidence):
    """Configures the mocked LLM client to return one classification."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({"category": category, "confidence": confidence})
    mock_client.models.generate_content.return_value = mock_response

@pytest.fixture(autouse=True)
def _isolate_project_root(tmp_path):
    """Routes every test's logging, prompt, and config reads to a tmp project root.

    The router logs unconditionally, so a test that classifies a ticket
    would otherwise write a real day file into the repo. This fixture
    copies the prompt template and the scope config into a tmp root and
    points get_project_root there for the whole test. Tests that patch
    get_project_root to their own tmp_path keep working: the inner patch
    wins while it is active.
    """
    project_root = Path(__file__).parent.parent
    (tmp_path / "prompts").mkdir(exist_ok=True)
    shutil.copy(
        project_root / "prompts" / "classification_prompt.txt",
        tmp_path / "prompts" / "classification_prompt.txt",
    )
    scope_dir = tmp_path / "governance" / "config"
    scope_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(
        project_root / "governance" / "config" / "scope.yaml",
        scope_dir / "scope.yaml",
    )
    with patch("bot_engine.router.get_project_root", return_value=tmp_path):
        yield

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_classify_password_reset(mock_client):
    """Test classification for a password reset request."""
    # Arrange: Configure the mock LLM response
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "access_request",
        "confidence": 0.92
    })
    mock_client.models.generate_content.return_value = mock_response

    ticket_text = "Please reset my password ASAP."

    # Act: Call the function under test
    result = classify_ticket(ticket_text)

    # Assert: Verify the outcome
    assert result["classification_status"] == "completed"
    assert result["ticket_type"] == "access_request"
    assert result["confidence_score"] == 0.92
    assert result["pii_detected"] is False
    assert result["pii_detection_completed"] is True
    assert result["routing_decision"]["route"] == "automated_response"
    assert result["handling_disposition"] == "automated_handling"
    assert result["failure_kind"] is None
    assert "model_skip" not in result
    assert "handling_reason" not in result
    assert "skip_reason" not in result
    assert "contains_pii" not in result

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_phone_number(mock_client):
    """Test that PII is correctly detected."""
    # Arrange
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "software_issue",
        "confidence": 0.85
    })
    mock_client.models.generate_content.return_value = mock_response

    ticket_text = "My phone number is 555-123-4567."

    # Act
    result = classify_ticket(ticket_text)

    # Assert
    assert result["classification_status"] == "completed"
    assert result["pii_detected"] is True
    assert result["ticket_type"] == "software_issue"
    assert result["routing_decision"]["route"] == "human_agent"
    assert result["routing_decision"]["rule_id"] == "pii_escalation"
    assert result["handling_disposition"] == "human_review"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_classify_billing_question(mock_client):
    """Test classification for a standard billing question."""
    # Arrange
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "billing_question",
        "confidence": 0.88
    })
    mock_client.models.generate_content.return_value = mock_response

    ticket_text = "Can you explain this invoice?"

    # Act
    result = classify_ticket(ticket_text)

    # Assert
    assert result["classification_status"] == "completed"
    assert result["ticket_type"] == "billing_question"
    assert result["confidence_score"] == 0.88
    assert result["pii_detected"] is False
    assert result["routing_decision"]["route"] == "automated_response"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_classify_unknown_with_pii(mock_client):
    """Test a low-confidence classification with PII."""
    # Arrange
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "unknown",
        "confidence": 0.40
    })
    mock_client.models.generate_content.return_value = mock_response

    ticket_text = "My ZIP is 40202 and my SSN is 123-45-6789."

    # Act
    result = classify_ticket(ticket_text)

    # Assert
    assert result["classification_status"] == "completed"
    assert result["ticket_type"] == "unknown"
    assert result["confidence_score"] == 0.40
    assert result["pii_detected"] is True
    assert result["routing_decision"]["route"] == "human_agent"
    assert result["routing_decision"]["rule_id"] == "unknown_type_escalation"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_llm_failure_fallback(mock_client):
    """Test the fallback mechanism when the LLM call fails."""
    # Arrange: Simulate a service failure from the LLM
    mock_client.models.generate_content.side_effect = genai_errors.ServerError(503, {"error": {"message": "Service Unavailable"}})

    ticket_text = "My request is urgent."

    # Act
    result = classify_ticket(ticket_text)

    # Assert: an API failure fails closed to human review with no routing decision.
    assert result["classification_status"] == "failed"
    assert result["api_failed"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["pii_detected"] is False
    assert result["routing_decision"] is None
    assert result["handling_disposition"] == "human_review"
    assert result["handling_reason"] == "The API call failed; human review required as the fail-closed handling."
    assert result["record_status"] == "recorded"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router._log_fallback_validated', return_value=(True, None, None))
@patch('bot_engine.router.client')
def test_low_confidence_triggers_fallback_log(mock_client, mock_log_fallback):
    """Test that low confidence scores trigger fallback logging."""
    # Arrange
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "software_issue",
        "confidence": 0.49
    })
    mock_client.models.generate_content.return_value = mock_response

    ticket_text = "The app is crashing."

    # Act
    classify_ticket(ticket_text)

    # Assert
    mock_log_fallback.assert_called_once()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router._log_fallback_validated', return_value=(True, None, None))
@patch('bot_engine.router.client')
def test_high_confidence_triggers_fallback_log(mock_client, mock_log_fallback):
    """Test that high confidence scores trigger logging: every controlled decision is logged."""
    # Arrange
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "access_request",
        "confidence": 0.90
    })
    mock_client.models.generate_content.return_value = mock_response

    ticket_text = "I need to reset my 2FA."

    # Act
    classify_ticket(ticket_text)

    # Assert
    mock_log_fallback.assert_called_once()

# --- Routing decision tests (escalation rules from governance/config/scope.yaml) ---

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_routing_escalates_below_07_confidence(mock_client):
    """A 0.65 score passes the 0.5 fallback-logging threshold but must still escalate per scope.yaml."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "software_issue",
        "confidence": 0.65
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("The app is crashing.")

    assert result["classification_status"] == "completed"
    assert result["routing_decision"]["route"] == "human_agent"
    assert result["routing_decision"]["rule_id"] == "confidence_escalation"
    assert result["routing_decision"]["reason"] == "Confidence below the configured threshold"
    assert result["handling_disposition"] == "human_review"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_routing_escalates_compliance_flag(mock_client):
    """A compliance_flag ticket escalates even at high confidence."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "compliance_flag",
        "confidence": 0.95
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Delete all customer records immediately.")

    assert result["routing_decision"]["route"] == "human_agent"
    assert result["routing_decision"]["rule_id"] == "compliance_escalation"
    assert result["routing_decision"]["reason"] == "Compliance-related ticket requires human review"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_routing_escalates_pii(mock_client):
    """A PII-flagged ticket escalates even at high confidence."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "software_issue",
        "confidence": 0.90
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("My phone number is 555-123-4567.")

    assert result["pii_detected"] is True
    assert result["routing_decision"]["route"] == "human_agent"
    assert result["routing_decision"]["rule_id"] == "pii_escalation"
    assert result["routing_decision"]["reason"] == "PII detected"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_routing_automated_response(mock_client):
    """A high-confidence, non-PII ticket routes to automated response."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "access_request",
        "confidence": 0.92
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Please reset my password ASAP.")

    assert result["classification_status"] == "completed"
    assert result["routing_decision"]["route"] == "automated_response"
    assert result["routing_decision"]["rule_id"] == "default_automated_response"
    assert result["handling_disposition"] == "automated_handling"

def test_routing_empty_ticket_escalates():
    """An unknown ticket at 0.0 escalates through the evaluator, not just unknown fields."""
    decision, failure = routing_policy.evaluate(POLICY, {
        "ticket_type": "unknown",
        "confidence_score": 0.0,
        "pii_detected": False,
    })
    assert failure is None
    assert decision["route"] == "human_agent"
    assert decision["rule_id"] == "unknown_type_escalation"

def test_routing_first_matching_rule_wins():
    """Rules apply in order: a compliance_flag at low confidence cites the compliance rule."""
    decision, failure = routing_policy.evaluate(POLICY, {
        "ticket_type": "compliance_flag",
        "confidence_score": 0.40,
        "pii_detected": False,
    })
    assert failure is None
    assert decision["route"] == "human_agent"
    assert decision["rule_id"] == "compliance_escalation"
    assert decision["reason"] == "Compliance-related ticket requires human review"

def test_routing_escalates_confident_unknown():
    """A confident 'unknown' classification must still go to a human, not automated response."""
    decision, failure = routing_policy.evaluate(POLICY, {
        "ticket_type": "unknown",
        "confidence_score": 0.95,
        "pii_detected": False,
    })
    assert failure is None
    assert decision["route"] == "human_agent"
    assert decision["rule_id"] == "unknown_type_escalation"

# --- Error-log redaction (A1) and config validation (A2) ---

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_llm_failure_redacts_pii_in_error_log(mock_client, tmp_path):
    """When the LLM fails on a PII ticket, the error log must not hold raw PII."""
    mock_client.models.generate_content.side_effect = genai_errors.ServerError(503, {"error": {"message": "Service Unavailable"}})

    # Route logs and the prompt template at a scratch root so the test
    # never writes into the real repo.
    (tmp_path / "prompts").mkdir(exist_ok=True)
    shutil.copy(
        Path(__file__).parent.parent / "prompts" / "classification_prompt.txt",
        tmp_path / "prompts" / "classification_prompt.txt",
    )
    ticket_text = "My SSN is 123-45-6789, please verify my account."
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        result = classify_ticket(ticket_text)

    assert result["classification_status"] == "failed"
    assert result["api_failed"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["routing_decision"] is None
    assert result["handling_disposition"] == "human_review"

    error_log = tmp_path / "governance" / "llm_error_log.jsonl"
    error_entry = json.loads(error_log.read_text().splitlines()[-1])
    assert "123-45-6789" not in error_entry["ticket_preview"]
    assert "[REDACTED_SSN]" in error_entry["ticket_preview"]
    assert error_entry["pii_types"] == ["ssn"]

    # The fallback log written for the same ticket is redacted too.
    fallback_entry = _read_day_entries(tmp_path)[-1]
    assert "123-45-6789" not in fallback_entry["ticket"]
    assert "[REDACTED_SSN]" in fallback_entry["ticket"]


def _policy_text(rules):
    """Builds policy YAML text for the given rules with a correct fingerprint."""
    parsed_rules = []
    for rule_id, condition, route, reason in rules:
        parsed = routing_policy.parse_condition(condition)
        parsed_rules.append(routing_policy.Rule(
            rule_id, condition, route, reason, parsed,
            routing_policy.canonical_condition(parsed)))
    fingerprint = routing_policy.compute_fingerprint(parsed_rules)
    lines = ['routing_policy_version: "1.0"', 'fingerprint: "' + fingerprint + '"', "rules:"]
    for rule_id, condition, route, reason in rules:
        lines.append("  - rule_id: " + rule_id)
        lines.append("    condition: '" + condition.replace("'", "''") + "'")
        lines.append("    route: " + route)
        lines.append("    reason: " + reason)
    return "\n".join(lines) + "\n"


def test_policy_loader_raises_on_malformed_policy():
    """A malformed policy raises ValueError at load time."""
    with pytest.raises(ValueError):
        routing_policy.load_policy_from_text("not: [valid policy")
    with pytest.raises(ValueError):
        routing_policy.load_policy_from_text(_policy_text([
            ("only_rule", 'ticket_type == "unknown"', "human_agent", "Unknown"),
        ]))


def test_policy_loader_loads_shipped_v1_0_artifact():
    """The shipped v1.0 artifact loads with version 1.0 and the expected fingerprint."""
    assert POLICY.version == "1.0"
    assert POLICY.fingerprint == EXPECTED_FINGERPRINT
    assert [rule.rule_id for rule in POLICY.rules] == [
        "compliance_escalation",
        "unknown_type_escalation",
        "confidence_escalation",
        "pii_escalation",
        "default_automated_response",
    ]
    assert [rule.condition for rule in POLICY.rules] == [
        'ticket_type == "compliance_flag"',
        'ticket_type == "unknown"',
        "confidence_score < 0.7",
        "pii_detected",
        "else",
    ]


def test_policy_loader_rejects_fingerprint_mismatch():
    """Changing the rules without updating the stored fingerprint fails."""
    shipped = (Path(__file__).parent.parent / "governance" / "config"
               / "routing_policies" / "v1.0.yaml").read_text()
    changed = shipped.replace("Confidence below the configured threshold",
                              "Confidence is too low")
    with pytest.raises(ValueError):
        routing_policy.load_policy_from_text(changed)
    tampered = shipped.replace(EXPECTED_FINGERPRINT, "0" * 64)
    with pytest.raises(ValueError):
        routing_policy.load_policy_from_text(tampered)


def test_load_config_accepts_current_scope():
    """The shipped scope.yaml passes validation unchanged."""
    config = load_config()
    assert config["bot_config"]["model_name"] == "gemini-3.8-flash"


def test_load_config_rejects_missing_routing_policy_version(tmp_path):
    """A scope.yaml without routing_policy_version raises ValueError."""
    scope_yaml = tmp_path / "scope.yaml"
    scope_yaml.write_text(
        "bot_config:\n"
        "  model_name: gemini-3.8-flash\n"
        "ticket_types: [access_request]\n"
    )
    with pytest.raises(ValueError):
        load_config(scope_yaml)


def test_load_config_accepts_routing_policy_version(tmp_path):
    """A scope.yaml with routing_policy_version 1.0 loads."""
    scope_yaml = tmp_path / "scope.yaml"
    scope_yaml.write_text(
        "bot_config:\n"
        "  model_name: gemini-3.8-flash\n"
        "ticket_types: [access_request]\n"
        "routing_policy_version: \"1.0\"\n"
    )
    config = load_config(scope_yaml)
    assert config["bot_config"]["model_name"] == "gemini-3.8-flash"
    assert config["routing_policy_version"] == "1.0"

# --- Code-fix spec: unrounded confidence, validation, fences, timeout, redaction ---

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_routing_uses_unrounded_confidence_below_gate(mock_client):
    """0.696 rounds to 0.7 for display but must still escalate on the raw value."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "software_issue",
        "confidence": 0.696
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("The app is crashing.")

    assert result["routing_decision"]["route"] == "human_agent"
    assert result["routing_decision"]["rule_id"] == "confidence_escalation"
    assert result["confidence_score"] == 0.696

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_routing_uses_unrounded_confidence_above_gate(mock_client):
    """0.704 rounds to 0.7 for display but must still automate on the raw value."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "software_issue",
        "confidence": 0.704
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("The app is crashing.")

    assert result["routing_decision"]["route"] == "automated_response"
    assert result["routing_decision"]["rule_id"] == "default_automated_response"
    assert result["confidence_score"] == 0.704

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.log_llm_error')
@patch('bot_engine.router.log_fallback')
@patch('bot_engine.router.client')
def test_confidence_above_one_rejected(mock_client, mock_log_fallback, mock_log_error):
    """A confidence of 95.0 is rejected: failed, model_output_invalid, and an error log entry."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "access_request",
        "confidence": 95.0
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Please reset my password ASAP.")

    assert result["classification_status"] == "failed"
    assert result["model_output_invalid"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["routing_decision"] is None
    assert result["handling_disposition"] == "human_review"
    mock_log_error.assert_called_once()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.log_llm_error')
@patch('bot_engine.router.log_fallback')
@patch('bot_engine.router.client')
def test_confidence_below_zero_rejected(mock_client, mock_log_fallback, mock_log_error):
    """A confidence of -0.1 is rejected: failed, model_output_invalid, and an error log entry."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "access_request",
        "confidence": -0.1
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Please reset my password ASAP.")

    assert result["classification_status"] == "failed"
    assert result["model_output_invalid"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["routing_decision"] is None
    mock_log_error.assert_called_once()

def test_confidence_boundaries_pass_validation():
    """0.0 and 1.0 are valid confidences and pass through unchanged."""
    assert process_llm_response({"category": "access_request", "confidence": 0.0}) == ("access_request", 0.0)
    assert process_llm_response({"category": "access_request", "confidence": 1.0}) == ("access_request", 1.0)

def test_missing_confidence_raises_validation_error():
    """A response without a confidence key raises ModelOutputValidationError."""
    with pytest.raises(ModelOutputValidationError):
        process_llm_response({"category": "access_request"})
    with pytest.raises(ModelOutputValidationError):
        process_llm_response({"category": "access_request", "confidence": None})
    with pytest.raises(ModelOutputValidationError):
        process_llm_response({"category": "access_request", "confidence": True})
    with pytest.raises(ModelOutputValidationError):
        process_llm_response({"category": "access_request", "confidence": float("nan")})
    with pytest.raises(ModelOutputValidationError):
        process_llm_response({"category": "access_request", "confidence": float("inf")})

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.log_llm_error')
@patch('bot_engine.router.log_fallback')
@patch('bot_engine.router.client')
def test_string_confidence_fails_closed(mock_client, mock_log_fallback, mock_log_error):
    """A non-numeric confidence string fails closed: failed, model_output_invalid, and an error log entry."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "access_request",
        "confidence": "high"
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Please reset my password ASAP.")

    assert result["classification_status"] == "failed"
    assert result["model_output_invalid"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    mock_log_error.assert_called_once()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.log_llm_error')
@patch('bot_engine.router.log_fallback')
@patch('bot_engine.router.client')
def test_none_confidence_fails_closed(mock_client, mock_log_fallback, mock_log_error):
    """A null confidence fails closed: failed, model_output_invalid, and an error log entry."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "access_request",
        "confidence": None
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Please reset my password ASAP.")

    assert result["classification_status"] == "failed"
    assert result["model_output_invalid"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    mock_log_error.assert_called_once()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_fenced_json_response_parses(mock_client):
    """A response wrapped in a ```json fence parses and classifies normally."""
    mock_response = MagicMock()
    mock_response.text = '```json\n{"category": "access_request", "confidence": 0.92}\n```'
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Please reset my password ASAP.")

    assert result["ticket_type"] == "access_request"
    assert result["confidence_score"] == 0.92

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_fenced_json_with_surrounding_whitespace_parses(mock_client):
    """A fenced response with leading and trailing whitespace parses."""
    mock_response = MagicMock()
    mock_response.text = '\n\n  ```\n{"category": "billing_question", "confidence": 0.88}\n```  \n\n'
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Can you explain this invoice?")

    assert result["ticket_type"] == "billing_question"
    assert result["confidence_score"] == 0.88

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.log_llm_error')
@patch('bot_engine.router.log_fallback')
@patch('bot_engine.router.client')
def test_malformed_json_still_fails_closed(mock_client, mock_log_fallback, mock_log_error):
    """A genuinely malformed response still fails closed with an error log entry."""
    mock_response = MagicMock()
    mock_response.text = 'not json at all'
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Please reset my password ASAP.")

    assert result["classification_status"] == "failed"
    assert result["model_output_invalid"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    mock_log_error.assert_called_once()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.log_llm_error')
@patch('bot_engine.router.log_fallback')
@patch('bot_engine.router.client')
def test_api_failure_sets_api_failed_flag(mock_client, mock_log_fallback, mock_log_error):
    """A raising LLM call produces api_failed True, unknown, and an error log entry."""
    mock_client.models.generate_content.side_effect = genai_errors.ServerError(503, {"error": {"message": "Service Unavailable"}})

    result = classify_ticket("My request is urgent.")

    assert result["classification_status"] == "failed"
    assert result["api_failed"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["routing_decision"] is None
    mock_log_error.assert_called_once()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_successful_call_sets_api_failed_false(mock_client):
    """A successful LLM call produces api_failed False."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "access_request",
        "confidence": 0.92
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Please reset my password ASAP.")

    assert result["api_failed"] is False

@patch('bot_engine.router.client')
def test_generate_call_uses_30_second_timeout(mock_client):
    """The generate call carries http_options with a 30-second timeout."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "access_request",
        "confidence": 0.92
    })
    mock_client.models.generate_content.return_value = mock_response

    invoke_llm("Classify this ticket.")

    config = mock_client.models.generate_content.call_args.kwargs["config"]
    assert config.http_options.timeout == 30000

def test_error_log_redacts_error_field(tmp_path):
    """An error string carrying PII is redacted in the written error log entry."""
    from bot_engine.router import log_llm_error
    ticket_text = "Please verify my account."
    error_msg = "LLM returned malformed JSON: {\"ssn\": \"123-45-6789\"}"
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        log_llm_error(ticket_text, error_msg)

    error_log = tmp_path / "governance" / "llm_error_log.jsonl"
    entry = json.loads(error_log.read_text().splitlines()[-1])
    assert "123-45-6789" not in entry["error"]
    assert "[REDACTED_SSN]" in entry["error"]

@patch('bot_engine.router.client')
def test_malformed_json_error_bounded_to_200_chars(mock_client):
    """The malformed-JSON error message carries at most 200 chars of response text."""
    mock_response = MagicMock()
    mock_response.text = "x" * 500
    mock_client.models.generate_content.return_value = mock_response

    with pytest.raises(ValueError) as excinfo:
        invoke_llm("Classify this ticket.")

    assert str(excinfo.value) == "LLM returned malformed JSON: " + "x" * 200

def test_invalid_category_raises_validation_error():
    """A category string outside the configured types raises ModelOutputValidationError."""
    with pytest.raises(ModelOutputValidationError):
        process_llm_response({"category": "not_a_category", "confidence": 0.9})
    with pytest.raises(ModelOutputValidationError):
        process_llm_response({"confidence": 0.9})
    assert process_llm_response({"category": "software_issue", "confidence": 0.9}) == ("software_issue", 0.9)

@patch('bot_engine.router.log_llm_error')
@patch('bot_engine.router.log_fallback')
def test_empty_input_returns_skipped_with_decision_id_and_record(mock_log_fallback, mock_log_error, tmp_path):
    """Empty and whitespace-only tickets skip with a decision ID and one persisted record."""
    with _tmp_project_root(tmp_path):
        for ticket_text in ("", "   "):
            result = classify_ticket(ticket_text)
            assert result["classification_status"] == "skipped"
            assert result["skip_reason"] == "empty_input"
            assert result["ticket_type"] is None
            assert result["confidence_score"] is None
            assert result["api_failed"] is False
            assert result["model_skip"] is False
            assert result["routing_decision"] is None
            assert result["handling_disposition"] == "human_review"
            assert result["handling_reason"] == "No meaningful ticket content was available; human review required as the deterministic handling."
            assert result["pii_detection_completed"] is False
            assert result["pii_detected"] is None
            assert UUIDV4_PATTERN.fullmatch(result["decision_id"])
            assert result["record_status"] == "recorded"
    assert len(_read_day_entries(tmp_path)) == 2
    for entry in _read_day_entries(tmp_path):
        assert entry["ticket"] == ""
        assert entry["result"]["classification_status"] == "skipped"
    mock_log_fallback.assert_not_called()
    mock_log_error.assert_not_called()

def test_prepare_prompt_formats_ticket_and_categories():
    """prepare_prompt loads the template and formats in the ticket and categories."""
    ticket_text = "My printer is jammed."
    prompt = prepare_prompt(ticket_text)
    assert ticket_text in prompt
    assert ", ".join(TICKET_TYPES) in prompt
    assert "JSON object" in prompt


# --- PII ordering: redact before submission (approved spec, 2026-11-18) ---

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_ordering_email_redacted_before_model(mock_client):
    """An email is redacted in the text sent to the model, and the flag still forces human routing."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "software_issue",
        "confidence": 0.90
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Email me at j.smith@example.com about my ticket.")

    contents = mock_client.models.generate_content.call_args.kwargs["contents"]
    assert "[REDACTED_EMAIL]" in contents
    assert "j.smith@example.com" not in contents
    assert result["pii_detected"] is True
    assert result["routing_decision"]["route"] == "human_agent"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_ordering_phone_redacted_before_model(mock_client):
    """A phone number is redacted in the text sent to the model, and the flag still forces human routing."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "software_issue",
        "confidence": 0.90
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("My phone number is 555-123-4567, call me back.")

    contents = mock_client.models.generate_content.call_args.kwargs["contents"]
    assert "[REDACTED_PHONE]" in contents
    assert "555-123-4567" not in contents
    assert result["pii_detected"] is True
    assert result["routing_decision"]["route"] == "human_agent"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_ordering_card_redacted_before_model(mock_client):
    """A Luhn-valid card number is redacted in the text sent to the model."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "billing_question",
        "confidence": 0.90
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("My card 4242424242424242 was charged twice, please refund.")

    contents = mock_client.models.generate_content.call_args.kwargs["contents"]
    assert "[REDACTED_CARD]" in contents
    assert "4242424242424242" not in contents
    assert result["pii_detected"] is True
    assert result["routing_decision"]["route"] == "human_agent"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_ordering_ssn_redacted_before_model(mock_client):
    """A dashed SSN is redacted in the text sent to the model."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "software_issue",
        "confidence": 0.90
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("My SSN is 123-45-6789, please verify my account.")

    contents = mock_client.models.generate_content.call_args.kwargs["contents"]
    assert "[REDACTED_SSN]" in contents
    assert "123-45-6789" not in contents
    assert result["pii_detected"] is True
    assert result["routing_decision"]["route"] == "human_agent"

# LIMITATION test, not a pass: a card-like number that fails the Luhn check
# is treated as not PII, is not redacted, and reaches the model raw.
@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_luhn_fail_card_reaches_model_limitation(mock_client):
    """A Luhn-failing card number is not detected and is sent to the model raw."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "software_issue",
        "confidence": 0.92
    })
    mock_client.models.generate_content.return_value = mock_response

    result = classify_ticket("Order number 4111111111111112, please check the status.")

    contents = mock_client.models.generate_content.call_args.kwargs["contents"]
    assert "4111111111111112" in contents
    assert "[REDACTED_CARD]" not in contents
    assert result["pii_detected"] is False
    assert result["routing_decision"]["route"] == "automated_response"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_ordering_no_pii_prompt_unchanged(mock_client):
    """A ticket with no PII sends the same prompt as the original text would."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "access_request",
        "confidence": 0.92
    })
    mock_client.models.generate_content.return_value = mock_response

    ticket_text = "Please reset my password ASAP."
    result = classify_ticket(ticket_text)

    contents = mock_client.models.generate_content.call_args.kwargs["contents"]
    assert contents == prepare_prompt(ticket_text)
    assert result["pii_detected"] is False
    assert result["ticket_type"] == "access_request"
    assert result["routing_decision"]["route"] == "automated_response"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_ordering_only_pii_skips_model(mock_client, tmp_path):
    """A ticket with only PII values skips the model call and logs the correct types."""
    (tmp_path / "prompts").mkdir(exist_ok=True)
    shutil.copy(
        Path(__file__).parent.parent / "prompts" / "classification_prompt.txt",
        tmp_path / "prompts" / "classification_prompt.txt",
    )
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        result = classify_ticket("123-45-6789   ")

    mock_client.models.generate_content.assert_not_called()
    assert result["classification_status"] == "skipped"
    assert result["skip_reason"] == "no_meaningful_text"
    assert result["model_skip"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["pii_detected"] is True
    assert result["routing_decision"] is None

    entry = _read_day_entries(tmp_path)[-1]
    assert entry["pii_types"] == ["ssn"]
    assert "123-45-6789" not in entry["ticket"]
    assert "[REDACTED_SSN]" in entry["ticket"]

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_ordering_literal_tokens_only_keep_flag_false(mock_client):
    """Literal token text with no real PII skips the model but keeps pii_detected False."""
    result = classify_ticket("[REDACTED_SSN]   ")

    mock_client.models.generate_content.assert_not_called()
    assert result["classification_status"] == "skipped"
    assert result["skip_reason"] == "no_meaningful_text"
    assert result["model_skip"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["pii_detected"] is False
    assert result["routing_decision"] is None

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.detect_pii_types', side_effect=RuntimeError("detection boom"))
@patch('bot_engine.router.client')
def test_pii_ordering_detection_failure_fails_closed(mock_client, mock_detect, tmp_path):
    """A detection failure fails closed with a detection_failed entry and no model call."""
    (tmp_path / "prompts").mkdir(exist_ok=True)
    shutil.copy(
        Path(__file__).parent.parent / "prompts" / "classification_prompt.txt",
        tmp_path / "prompts" / "classification_prompt.txt",
    )
    ticket_text = "My SSN is 123-45-6789, please verify my account."
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        result = classify_ticket(ticket_text)

    mock_client.models.generate_content.assert_not_called()
    assert result["classification_status"] == "failed"
    assert result["preprocessing_failed"] is True
    assert result["failure_kind"] == "detection"
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["pii_detected"] is None
    assert result["pii_detection_completed"] is False
    assert result["api_failed"] is False
    assert result["routing_decision"] is None
    assert result["handling_reason"] == "PII screening could not be completed; human review required as a safeguard."
    entry = _read_day_entries(tmp_path)[-1]
    assert "123-45-6789" not in json.dumps(entry)
    assert entry["ticket"] == "[Ticket withheld: PII detection failed]"
    assert "pii_types" not in entry
    assert entry["detection_failed"] is True
    assert entry["redaction_failed"] is False
    assert not (tmp_path / "governance" / "llm_error_log.jsonl").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.redact_pii', side_effect=RuntimeError("redaction boom"))
@patch('bot_engine.router.client')
def test_pii_ordering_redaction_failure_preserves_types(mock_client, mock_redact, tmp_path):
    """A redaction failure preserves the detected types with a redaction_failed entry."""
    (tmp_path / "prompts").mkdir(exist_ok=True)
    shutil.copy(
        Path(__file__).parent.parent / "prompts" / "classification_prompt.txt",
        tmp_path / "prompts" / "classification_prompt.txt",
    )
    ticket_text = "Email j.smith@example.com about my ticket."
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        result = classify_ticket(ticket_text)

    mock_client.models.generate_content.assert_not_called()
    assert result["classification_status"] == "failed"
    assert result["preprocessing_failed"] is True
    assert result["failure_kind"] == "redaction"
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["pii_detected"] is True
    assert result["pii_detection_completed"] is True
    assert result["api_failed"] is False
    assert result["routing_decision"] is None
    assert result["handling_reason"] == "A configured PII pattern was detected and PII redaction failed; human review required."

    entry = _read_day_entries(tmp_path)[-1]
    assert "j.smith@example.com" not in json.dumps(entry)
    assert entry["ticket"] == "[Ticket withheld: PII redaction failed]"
    assert entry["pii_types"] == ["email"]
    assert entry["redaction_failed"] is True
    assert entry["detection_failed"] is False
    assert not (tmp_path / "governance" / "llm_error_log.jsonl").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_ordering_gemini_failure_with_pii_ticket(mock_client, tmp_path):
    """When Gemini fails on a PII ticket, both logs are redacted with correct types."""
    mock_client.models.generate_content.side_effect = genai_errors.ServerError(503, {"error": {"message": "Service Unavailable"}})
    (tmp_path / "prompts").mkdir(exist_ok=True)
    shutil.copy(
        Path(__file__).parent.parent / "prompts" / "classification_prompt.txt",
        tmp_path / "prompts" / "classification_prompt.txt",
    )
    ticket_text = "My SSN is 123-45-6789, please verify my account."
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        result = classify_ticket(ticket_text)

    assert result["classification_status"] == "failed"
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["pii_detected"] is True
    assert result["api_failed"] is True
    assert result["routing_decision"] is None

    contents = mock_client.models.generate_content.call_args.kwargs["contents"]
    assert "[REDACTED_SSN]" in contents
    assert "123-45-6789" not in contents

    error_log = tmp_path / "governance" / "llm_error_log.jsonl"
    error_entry = json.loads(error_log.read_text().splitlines()[-1])
    assert "123-45-6789" not in json.dumps(error_entry)
    assert "[REDACTED_SSN]" in error_entry["ticket_preview"]
    assert error_entry["pii_types"] == ["ssn"]

    fallback_entry = _read_day_entries(tmp_path)[-1]
    assert "123-45-6789" not in json.dumps(fallback_entry)
    assert "[REDACTED_SSN]" in fallback_entry["ticket"]
    assert fallback_entry["pii_types"] == ["ssn"]

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_ordering_malformed_json_echo_redacted_in_error_log(mock_client, tmp_path):
    """PII echoed in a malformed model response is redacted in the error log."""
    mock_response = MagicMock()
    mock_response.text = "not json: SSN 123-45-6789, email j.smith@example.com"
    mock_client.models.generate_content.return_value = mock_response
    (tmp_path / "prompts").mkdir(exist_ok=True)
    shutil.copy(
        Path(__file__).parent.parent / "prompts" / "classification_prompt.txt",
        tmp_path / "prompts" / "classification_prompt.txt",
    )
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        result = classify_ticket("Please verify my account.")

    assert result["classification_status"] == "failed"
    assert result["model_output_invalid"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["api_failed"] is False

    error_log = tmp_path / "governance" / "llm_error_log.jsonl"
    error_entry = json.loads(error_log.read_text().splitlines()[-1])
    assert "123-45-6789" not in json.dumps(error_entry)
    assert "j.smith@example.com" not in json.dumps(error_entry)
    assert "[REDACTED_SSN]" in error_entry["error"]
    assert "[REDACTED_EMAIL]" in error_entry["error"]

def test_pii_ordering_direct_log_fallback_preserves_types(tmp_path):
    """A direct log_fallback call with original text records redacted text and correct types."""
    from bot_engine.router import log_fallback
    ticket_text = "My SSN is 123-45-6789, please verify my account."
    result = {"ticket_type": "unknown", "confidence_score": 0.0, "pii_detected": True,
              "decision_id": str(uuid.uuid4())}
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        log_fallback(ticket_text, result)

    entry = _read_day_entries(tmp_path)[-1]
    assert "123-45-6789" not in json.dumps(entry)
    assert "[REDACTED_SSN]" in entry["ticket"]
    assert entry["pii_types"] == ["ssn"]
    assert entry["detection_failed"] is False
    assert entry["redaction_failed"] is False

def test_pii_ordering_direct_log_llm_error_preserves_types(tmp_path):
    """A direct log_llm_error call with original text records redacted fields and correct types."""
    from bot_engine.router import log_llm_error
    ticket_text = "Contact j.smith@example.com about my account."
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        log_llm_error(ticket_text, "API failed for j.smith@example.com")

    entry = json.loads((tmp_path / "governance" / "llm_error_log.jsonl").read_text().splitlines()[-1])
    assert "j.smith@example.com" not in json.dumps(entry)
    assert "[REDACTED_EMAIL]" in entry["ticket_preview"]
    assert "[REDACTED_EMAIL]" in entry["error"]
    assert entry["pii_types"] == ["email"]

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_ordering_classify_path_preserves_types(mock_client, tmp_path):
    """A low-confidence PII ticket keeps correct types in the fallback log on the real path."""
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "category": "software_issue",
        "confidence": 0.40
    })
    mock_client.models.generate_content.return_value = mock_response
    (tmp_path / "prompts").mkdir(exist_ok=True)
    shutil.copy(
        Path(__file__).parent.parent / "prompts" / "classification_prompt.txt",
        tmp_path / "prompts" / "classification_prompt.txt",
    )
    ticket_text = "My phone number is 555-123-4567, the app crashes."
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        result = classify_ticket(ticket_text)

    contents = mock_client.models.generate_content.call_args.kwargs["contents"]
    assert "[REDACTED_PHONE]" in contents
    assert "555-123-4567" not in contents
    assert result["pii_detected"] is True
    assert result["routing_decision"]["route"] == "human_agent"

    entry = _read_day_entries(tmp_path)[-1]
    assert "555-123-4567" not in json.dumps(entry)
    assert "[REDACTED_PHONE]" in entry["ticket"]
    assert entry["pii_types"] == ["phone"]

# --- Full-decision logging: Fix 1 and Fix 2 (spec Revision 25) ---

UUIDV4_PATTERN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)

def _read_error_entries(tmp_path):
    """Reads all entries from the tmp_path diagnostic error log, or an empty list."""
    error_log = tmp_path / "governance" / "llm_error_log.jsonl"
    if not error_log.exists():
        return []
    return [json.loads(line) for line in error_log.read_text().splitlines() if line.strip()]

def _fdopen_with_fault(fault):
    """Returns an fdopen replacement whose file faults on the named method.

    The write fault writes the data first, then raises, simulating a
    partial write. The flush fault raises instead of flushing. The close
    fault runs the real close, then raises, simulating a close error.
    """
    real_fdopen = os.fdopen
    def faulty_fdopen(fd, mode):
        f = real_fdopen(fd, mode)
        if fault == "write":
            real_write = f.write
            def write(data):
                real_write(data)
                raise OSError("disk full")
            f.write = write
        elif fault == "flush":
            def flush():
                raise OSError("flush failed")
            f.flush = flush
        elif fault == "close":
            real_close = f.close
            def close():
                real_close()
                raise OSError("close failed")
            f.close = close
        return f
    return faulty_fdopen

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_every_decision_logged_automated_099(mock_client, tmp_path):
    """A 0.99 ticket with no PII routes automated and writes one entry to today's day file."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        result = classify_ticket("Please reset my password.")
    assert result["routing_decision"]["route"] == "automated_response"
    assert result["logging_failed"] is False
    assert result["record_status"] == "recorded"
    assert "record_failure_category" not in result
    assert "persistence_error_type" not in result
    day_files = sorted((tmp_path / "logs").glob("*.jsonl"))
    assert len(day_files) == 1
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 1
    entry = entries[0]
    assert day_files[0].name == entry["timestamp"][:10] + ".jsonl"
    assert entry["decision_id"] == result["decision_id"]
    assert entry["result"]["decision_id"] == result["decision_id"]
    assert entry["result"]["routing_decision"] == result["routing_decision"]

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_every_decision_logged_human_06(mock_client, tmp_path):
    """A 0.6 ticket with a known category routes to human and writes one entry."""
    _mock_llm(mock_client, "software_issue", 0.6)
    with _tmp_project_root(tmp_path):
        result = classify_ticket("The app crashes on launch.")
    assert result["routing_decision"]["route"] == "human_agent"
    assert result["record_status"] == "recorded"
    assert len(_read_day_entries(tmp_path)) == 1

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_every_decision_logged_pii_099(mock_client, tmp_path):
    """A 0.99 ticket with PII routes to human and writes one redacted entry with pii_types."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        result = classify_ticket("My SSN is 123-45-6789, please verify my account.")
    assert result["routing_decision"]["route"] == "human_agent"
    assert result["pii_detected"] is True
    assert result["record_status"] == "recorded"
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 1
    entry = entries[0]
    assert "123-45-6789" not in json.dumps(entry)
    assert "[REDACTED_SSN]" in entry["ticket"]
    assert entry["pii_types"] == ["ssn"]

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_every_decision_logged_unknown_099(mock_client, tmp_path):
    """An unknown category at 0.99 routes to human and writes one entry."""
    _mock_llm(mock_client, "unknown", 0.99)
    with _tmp_project_root(tmp_path):
        result = classify_ticket("Something odd happened.")
    assert result["classification_status"] == "completed"
    assert result["ticket_type"] == "unknown"
    assert result["confidence_score"] == 0.99
    assert result["routing_decision"]["route"] == "human_agent"
    assert result["routing_decision"]["rule_id"] == "unknown_type_escalation"
    assert len(_read_day_entries(tmp_path)) == 1

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_api_failure_writes_decision_and_error_entries(mock_client, tmp_path):
    """An API failure returns one decision entry with api_failed True and one error log entry."""
    mock_client.models.generate_content.side_effect = httpx2.ConnectError("connection refused")
    with _tmp_project_root(tmp_path):
        result = classify_ticket("Please reset my password.")
    assert result["classification_status"] == "failed"
    assert result["api_failed"] is True
    assert result["routing_decision"] is None
    assert result["handling_disposition"] == "human_review"
    assert result["record_status"] == "recorded"
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 1
    assert entries[0]["result"]["api_failed"] is True
    error_entries = _read_error_entries(tmp_path)
    assert len(error_entries) == 1
    assert error_entries[0]["decision_id"] == result["decision_id"]

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_model_call_exception_boundary(mock_client, tmp_path):
    """A programming error in prompt preparation or response processing propagates as classify_failed."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.prepare_prompt', side_effect=TypeError("prompt boom")):
            with pytest.raises(TypeError):
                classify_ticket("Please reset my password.")
        assert not (tmp_path / "logs").exists()
        assert not (tmp_path / "governance" / "llm_error_log.jsonl").exists()
        with patch('bot_engine.router.process_llm_response', side_effect=TypeError("response boom")):
            with pytest.raises(TypeError):
                classify_ticket("Please reset my password.")
        assert not (tmp_path / "logs").exists()
        assert not (tmp_path / "governance" / "llm_error_log.jsonl").exists()
        # A transport error from the provider call still returns an api_failed result.
        # The mock is a real transport exception type (httpx2.ConnectError),
        # not a generic stand-in, so the test exercises the narrowed handler.
        mock_client.models.generate_content.side_effect = httpx2.ConnectError("connection refused")
        result = classify_ticket("Please reset my password.")
        assert result["api_failed"] is True
        assert result["record_status"] == "recorded"
        assert len(_read_day_entries(tmp_path)) == 1
        assert len(_read_error_entries(tmp_path)) == 1

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_model_call_valueerror_from_prepare_prompt_propagates(mock_client, tmp_path):
    """A ValueError from prepare_prompt propagates as classify_failed, not api_failed."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.prepare_prompt', side_effect=ValueError("template boom")):
            with pytest.raises(ValueError):
                classify_ticket("Please reset my password.")
        assert not (tmp_path / "logs").exists()
        assert not (tmp_path / "governance" / "llm_error_log.jsonl").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_model_call_valueerror_from_strip_json_fence_propagates(mock_client, tmp_path):
    """A ValueError from _strip_json_fence propagates as classify_failed, not api_failed."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router._strip_json_fence', side_effect=ValueError("fence boom")):
            with pytest.raises(ValueError):
                classify_ticket("Please reset my password.")
        assert not (tmp_path / "logs").exists()
        assert not (tmp_path / "governance" / "llm_error_log.jsonl").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_model_call_attributeerror_propagates(mock_client, tmp_path):
    """An AttributeError in prompt preparation or response processing propagates as classify_failed."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.prepare_prompt', side_effect=AttributeError("prompt boom")):
            with pytest.raises(AttributeError):
                classify_ticket("Please reset my password.")
        assert not (tmp_path / "logs").exists()
        assert not (tmp_path / "governance" / "llm_error_log.jsonl").exists()
        with patch('bot_engine.router.process_llm_response', side_effect=AttributeError("response boom")):
            with pytest.raises(AttributeError):
                classify_ticket("Please reset my password.")
        assert not (tmp_path / "logs").exists()
        assert not (tmp_path / "governance" / "llm_error_log.jsonl").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_provider_call_programming_error_propagates(mock_client, tmp_path):
    """A programming error from the provider call itself propagates as classify_failed, not api_failed."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        mock_client.models.generate_content.side_effect = TypeError("bad argument")
        with pytest.raises(TypeError):
            classify_ticket("Please reset my password.")
        assert not (tmp_path / "logs").exists()
        assert not (tmp_path / "governance" / "llm_error_log.jsonl").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_provider_timeout_is_api_failed(mock_client, tmp_path):
    """A timeout from the provider call returns an api_failed result that is recorded."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        mock_client.models.generate_content.side_effect = httpx2.TimeoutException("timed out")
        result = classify_ticket("Please reset my password.")
        assert result["api_failed"] is True
        assert result["record_status"] == "recorded"
        assert len(_read_day_entries(tmp_path)) == 1

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_provider_client_error_is_api_failed(mock_client, tmp_path):
    """A 4xx service error from the provider call returns an api_failed result that is recorded."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        mock_client.models.generate_content.side_effect = genai_errors.ClientError(400, {"error": {"message": "Bad request"}})
        result = classify_ticket("Please reset my password.")
        assert result["api_failed"] is True
        assert result["record_status"] == "recorded"
        assert len(_read_day_entries(tmp_path)) == 1

@patch('bot_engine.router.client')
def test_malformed_json_raises_controlled_validation_error(mock_client):
    """Malformed JSON raises the dedicated controlled validation failure type, a ValueError subclass."""
    mock_response = MagicMock()
    mock_response.text = "not json at all"
    mock_client.models.generate_content.return_value = mock_response

    with pytest.raises(ModelOutputValidationError) as excinfo:
        invoke_llm("Classify this ticket.")

    assert "LLM returned malformed JSON" in str(excinfo.value)

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_pii_only_ticket_skips_model_with_decision_id(mock_client, tmp_path):
    """A ticket of only PII tokens skips the model, returns skipped with model_skip True and a decision ID."""
    with _tmp_project_root(tmp_path):
        result = classify_ticket("123-45-6789")
    mock_client.models.generate_content.assert_not_called()
    assert result["classification_status"] == "skipped"
    assert result["skip_reason"] == "no_meaningful_text"
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["pii_detected"] is True
    assert result["model_skip"] is True
    assert result["routing_decision"] is None
    assert UUIDV4_PATTERN.fullmatch(result["decision_id"])
    assert result["record_status"] == "recorded"
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 1
    assert entries[0]["result"]["model_skip"] is True
    assert entries[0]["decision_id"] == result["decision_id"]

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.detect_pii_types', side_effect=RuntimeError("detection boom"))
@patch('bot_engine.router.client')
def test_preprocessing_detection_failure_single_entry(mock_client, mock_detect, tmp_path):
    """A detection failure writes exactly one entry with the ID and marker, and no second entry."""
    with _tmp_project_root(tmp_path):
        result = classify_ticket("Please reset my password.")
    mock_client.models.generate_content.assert_not_called()
    assert mock_detect.call_count == 1
    assert result["classification_status"] == "failed"
    assert result["preprocessing_failed"] is True
    assert result["failure_kind"] == "detection"
    assert result["pii_detected"] is None
    assert result["pii_detection_completed"] is False
    assert result["routing_decision"] is None
    assert result["record_status"] == "recorded"
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 1
    entry = entries[0]
    assert entry["decision_id"] == result["decision_id"]
    assert entry["ticket"] == "[Ticket withheld: PII detection failed]"
    assert entry["detection_failed"] is True
    assert entry["redaction_failed"] is False
    assert "pii_types" not in entry
    assert "Please reset my password." not in json.dumps(entry)

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.redact_pii', side_effect=RuntimeError("redaction boom"))
@patch('bot_engine.router.client')
def test_preprocessing_redaction_failure_single_entry(mock_client, mock_redact, tmp_path):
    """A redaction failure preserves the detected types, writes exactly one entry, and redacts once."""
    with _tmp_project_root(tmp_path):
        result = classify_ticket("Email j.smith@example.com about my ticket.")
    mock_client.models.generate_content.assert_not_called()
    assert mock_redact.call_count == 1
    assert result["classification_status"] == "failed"
    assert result["preprocessing_failed"] is True
    assert result["failure_kind"] == "redaction"
    assert result["pii_detected"] is True
    assert result["pii_detection_completed"] is True
    assert result["routing_decision"] is None
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 1
    entry = entries[0]
    assert entry["ticket"] == "[Ticket withheld: PII redaction failed]"
    assert entry["redaction_failed"] is True
    assert entry["detection_failed"] is False
    assert entry["pii_types"] == ["email"]
    assert "j.smith@example.com" not in json.dumps(entry)

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.detect_pii_types', side_effect=RuntimeError("detection boom"))
@patch('bot_engine.router.client')
def test_preprocessing_failure_with_metadata(mock_client, mock_detect, tmp_path):
    """A preprocessing failure with metadata stores the metadata redacted, with sender_domain."""
    with _tmp_project_root(tmp_path):
        result = classify_ticket(
            "Please reset my password.",
            subject="Reset for jane@example.com",
            sender="Jane Smith <jane@example.com>",
            source_ticket_id="INC-42",
        )
    assert result["record_status"] == "recorded"
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 1
    entry = entries[0]
    assert entry["subject"] == "Reset for [REDACTED_EMAIL]"
    assert entry["sender"] == "Jane Smith <[REDACTED_EMAIL]>"
    assert entry["sender_domain"] == "example.com"
    assert entry["source_ticket_id"] == "INC-42"
    assert "jane@example.com" not in json.dumps(entry)

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_preparation_failure_writes_no_entry(mock_client, tmp_path):
    """If metadata preparation fails after subject redaction succeeds, no entry is written at all."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router._extract_sender_domain', side_effect=RuntimeError("domain boom")):
            result = classify_ticket(
                "Please reset my password.",
                subject="A subject",
                sender="Jane <jane@example.com>",
            )
    assert result["logging_failed"] is True
    assert result["record_status"] == "record_failed"
    assert result["record_failure_category"] == "privacy_preparation_failed"
    assert "persistence_error_type" not in result
    assert not (tmp_path / "logs").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_decision_id_uuidv4_unique_and_unseeded(mock_client, tmp_path):
    """Decision IDs are UUIDv4, differ across attempts, and a pre-seeded day file does not affect the next ID."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        logs_dir = tmp_path / "logs"
        logs_dir.mkdir()
        seeded_id = "11111111-1111-4111-8111-111111111111"
        day_file = logs_dir / (datetime.now(timezone.utc).date().isoformat() + ".jsonl")
        day_file.write_text(json.dumps({"decision_id": seeded_id}) + "\n")
        result1 = classify_ticket("Please reset my password.")
        result2 = classify_ticket("Please reset my password.")
    assert UUIDV4_PATTERN.fullmatch(result1["decision_id"])
    assert UUIDV4_PATTERN.fullmatch(result2["decision_id"])
    assert result1["decision_id"] != result2["decision_id"]
    assert result1["decision_id"] != seeded_id
    assert result2["decision_id"] != seeded_id
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 3
    assert entries[0]["decision_id"] == seeded_id

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_metadata_stored_redacted_and_excluded_from_prompt(mock_client, tmp_path):
    """Subject and sender are stored redacted, sender_domain is derived, source ID is verbatim, and none reach the prompt."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        result = classify_ticket(
            "Please reset my password.",
            subject="Reset request for jane@example.com",
            sender="Jane",
            source_ticket_id="INC-12345",
        )
    assert result["record_status"] == "recorded"
    entry = _read_day_entries(tmp_path)[0]
    assert entry["subject"] == "Reset request for [REDACTED_EMAIL]"
    assert entry["sender"] == "Jane"
    assert "sender_domain" not in entry
    assert entry["source_ticket_id"] == "INC-12345"
    assert "jane@example.com" not in json.dumps(entry)
    contents = mock_client.models.generate_content.call_args.kwargs["contents"]
    assert "Reset request for jane@example.com" not in contents
    assert "jane@example.com" not in contents
    assert "INC-12345" not in contents

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_metadata_keys_absent_when_blank(mock_client, tmp_path):
    """When no metadata is supplied, the entry carries no subject, sender, sender_domain, or source_ticket_id keys."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        result = classify_ticket("Please reset my password.")
    entry = _read_day_entries(tmp_path)[0]
    for key in ("subject", "sender", "sender_domain", "source_ticket_id"):
        assert key not in entry
    assert result["record_status"] == "recorded"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_sender_examples(mock_client, tmp_path):
    """Sender examples: name with email, bare email, multiple emails, and malformed addresses."""
    _mock_llm(mock_client, "access_request", 0.99)
    cases = [
        ("John Smith <john@example.com>", "John Smith <[REDACTED_EMAIL]>", "example.com"),
        ("john@example.com", "[REDACTED_EMAIL]", "example.com"),
        ("a@x.com and b@y.com", "[REDACTED_EMAIL] and [REDACTED_EMAIL]", "x.com"),
        ("john@", "john@", None),
        ("john@example", "john@example", None),
    ]
    with _tmp_project_root(tmp_path):
        for sender, expected_stored, expected_domain in cases:
            result = classify_ticket("Please reset my password.", sender=sender)
            assert result["record_status"] == "recorded"
    entries = _read_day_entries(tmp_path)
    assert len(entries) == len(cases)
    for entry, (sender, expected_stored, expected_domain) in zip(entries, cases):
        assert entry["sender"] == expected_stored
        if expected_domain is None:
            assert "sender_domain" not in entry
        else:
            assert entry["sender_domain"] == expected_domain

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_metadata_validation_raises_before_id_assignment(mock_client, tmp_path):
    """Invalid metadata raises before any ID is assigned and before any write."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with pytest.raises(TypeError):
            classify_ticket("Please reset my password.", subject=0)
        with pytest.raises(TypeError):
            classify_ticket("Please reset my password.", sender=False)
        with pytest.raises(ValueError):
            classify_ticket("Please reset my password.", source_ticket_id="x" * 201)
    assert not (tmp_path / "logs").exists()
    mock_client.models.generate_content.assert_not_called()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_persistence_failure_keeps_result_and_next_id_differs(mock_client, tmp_path):
    """A log write raising OSError returns the result with storage_failed, and the next attempt gets a different ID."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.log_entry', side_effect=OSError("disk full")):
            result1 = classify_ticket("Please reset my password.")
        assert result1["logging_failed"] is True
        assert result1["record_status"] == "record_failed"
        assert result1["record_failure_category"] == "storage_failed"
        assert result1["persistence_error_type"] == "OSError"
        assert result1["ticket_type"] == "access_request"
        assert result1["routing_decision"]["route"] == "automated_response"
        assert not (tmp_path / "logs").exists()
        result2 = classify_ticket("Please reset my password.")
        assert result2["decision_id"] != result1["decision_id"]
        assert result2["record_status"] == "recorded"
        assert len(_read_day_entries(tmp_path)) == 1

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_unexpected_classification_exception_writes_no_record(mock_client, tmp_path):
    """An unexpected classification exception before a usable result returns no result and writes no primary record."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        good = classify_ticket("Please reset my password.")
        assert good["record_status"] == "recorded"
        assert len(_read_day_entries(tmp_path)) == 1
        with patch('bot_engine.routing_policy.evaluate', side_effect=RuntimeError("routing boom")):
            with pytest.raises(RuntimeError):
                classify_ticket("Please reset my password.")
        assert len(_read_day_entries(tmp_path)) == 1

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.detect_pii_types', side_effect=RuntimeError("detection boom"))
@patch('bot_engine.router.client')
def test_persistence_failure_on_preprocessing_failure_path(mock_client, mock_detect, tmp_path):
    """A log write raising OSError on the preprocessing-failure path keeps the failure visible with storage_failed."""
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.log_entry', side_effect=OSError("disk full")):
            result = classify_ticket("Please reset my password.")
    assert result["classification_status"] == "failed"
    assert result["preprocessing_failed"] is True
    assert result["failure_kind"] == "detection"
    assert result["pii_detected"] is None
    assert result["logging_failed"] is True
    assert result["record_status"] == "record_failed"
    assert result["record_failure_category"] == "storage_failed"
    assert result["persistence_error_type"] == "OSError"
    assert not (tmp_path / "logs").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_unexpected_persistence_exception(mock_client, tmp_path):
    """A log write raising RuntimeError is still a storage_failed record_failed, with no expected/unexpected field."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.log_entry', side_effect=RuntimeError("weird boom")):
            result = classify_ticket("Please reset my password.")
    assert result["logging_failed"] is True
    assert result["record_status"] == "record_failed"
    assert result["record_failure_category"] == "storage_failed"
    assert result["persistence_error_type"] == "RuntimeError"
    assert result["ticket_type"] == "access_request"
    assert "expected" not in result
    assert "unexpected" not in result

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_diagnostic_log_failure_does_not_block_primary(mock_client, tmp_path):
    """A diagnostic log_llm_error raising OSError does not block the primary record or set its outcome."""
    mock_client.models.generate_content.side_effect = httpx2.ConnectError("connection refused")
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.log_llm_error', side_effect=OSError("diagnostic disk full")):
            result = classify_ticket("Please reset my password.")
    assert result["api_failed"] is True
    assert result["logging_failed"] is False
    assert result["record_status"] == "recorded"
    assert len(_read_day_entries(tmp_path)) == 1
    assert len(_read_error_entries(tmp_path)) == 0

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_diagnostic_preparation_failure_does_not_block_primary(mock_client, tmp_path):
    """A redact_pii failure inside log_llm_error does not block the primary record."""
    from bot_engine.router import redact_pii as real_redact
    mock_client.models.generate_content.side_effect = httpx2.ConnectError("connection refused")
    def scoped_redact(text):
        if "API call to Gemini failed" in text:
            raise RuntimeError("redaction boom")
        return real_redact(text)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.redact_pii', side_effect=scoped_redact):
            result = classify_ticket("Please reset my password.")
    assert result["api_failed"] is True
    assert result["logging_failed"] is False
    assert result["record_status"] == "recorded"
    assert len(_read_day_entries(tmp_path)) == 1
    assert len(_read_error_entries(tmp_path)) == 0

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_error_log_carries_decision_id(mock_client, tmp_path):
    """An API failure writes an error log entry whose decision_id matches the primary decision_id."""
    mock_client.models.generate_content.side_effect = httpx2.ConnectError("connection refused")
    with _tmp_project_root(tmp_path):
        result = classify_ticket("Please reset my password.")
    error_entries = _read_error_entries(tmp_path)
    assert len(error_entries) == 1
    assert error_entries[0]["decision_id"] == result["decision_id"]
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 1
    assert entries[0]["decision_id"] == result["decision_id"]

def test_direct_error_log_without_decision_id_omits_key(tmp_path):
    """A direct log_llm_error call without a decision_id omits the decision_id key."""
    from bot_engine.router import log_llm_error
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        log_llm_error("Please verify my account.", "API Error")
    error_entries = _read_error_entries(tmp_path)
    assert len(error_entries) == 1
    assert "decision_id" not in error_entries[0]

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_unexpected_diagnostic_exception_does_not_block_primary(mock_client, tmp_path):
    """A log_llm_error raising RuntimeError does not block the primary record and the result is returned."""
    mock_client.models.generate_content.side_effect = httpx2.ConnectError("connection refused")
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.log_llm_error', side_effect=RuntimeError("diagnostic boom")):
            result = classify_ticket("Please reset my password.")
    assert result["api_failed"] is True
    assert result["record_status"] == "recorded"
    assert len(_read_day_entries(tmp_path)) == 1

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_serialization_type_error_is_storage_failure(mock_client, tmp_path):
    """A mocked json.dumps raising TypeError in step 2 is a storage_failed record_failed, not a classification failure."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.json.dumps', side_effect=TypeError("not serializable")):
            result = classify_ticket("Please reset my password.")
    assert result["ticket_type"] == "access_request"
    assert result["logging_failed"] is True
    assert result["record_status"] == "record_failed"
    assert result["record_failure_category"] == "storage_failed"
    assert result["persistence_error_type"] == "TypeError"
    assert not (tmp_path / "logs").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_subject_preparation_failure(mock_client, tmp_path):
    """A redact_pii failure while redacting the subject is privacy_preparation_failed with no entry and no raw text."""
    from bot_engine.router import redact_pii as real_redact
    _mock_llm(mock_client, "access_request", 0.99)
    def scoped_redact(text):
        if text == "A subject":
            raise RuntimeError("redaction boom")
        return real_redact(text)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.redact_pii', side_effect=scoped_redact):
            result = classify_ticket("Please reset my password.", subject="A subject")
    assert result["logging_failed"] is True
    assert result["record_status"] == "record_failed"
    assert result["record_failure_category"] == "privacy_preparation_failed"
    assert "persistence_error_type" not in result
    assert not (tmp_path / "logs").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_sender_preparation_failure(mock_client, tmp_path):
    """A redact_pii failure while redacting the sender is privacy_preparation_failed with no entry and no raw text."""
    from bot_engine.router import redact_pii as real_redact
    _mock_llm(mock_client, "access_request", 0.99)
    def scoped_redact(text):
        if text == "Jane <jane@example.com>":
            raise RuntimeError("redaction boom")
        return real_redact(text)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.redact_pii', side_effect=scoped_redact):
            result = classify_ticket("Please reset my password.", sender="Jane <jane@example.com>")
    assert result["logging_failed"] is True
    assert result["record_status"] == "record_failed"
    assert result["record_failure_category"] == "privacy_preparation_failed"
    assert "persistence_error_type" not in result
    assert not (tmp_path / "logs").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_preprocessing_detection_runs_exactly_once(mock_client, tmp_path):
    """PII detection runs exactly once for the ticket per classification."""
    from bot_engine.router import detect_pii_types as real_detect
    _mock_llm(mock_client, "access_request", 0.99)
    calls = []
    def counting_detect(text):
        calls.append(text)
        return real_detect(text)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.detect_pii_types', side_effect=counting_detect):
            result = classify_ticket("Please reset my password.")
    assert calls == ["Please reset my password."]
    assert result["record_status"] == "recorded"
    assert len(_read_day_entries(tmp_path)) == 1

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_partial_write_is_record_failed(mock_client, tmp_path):
    """A write raising after a partial write is record_failed, and the result does not claim the record is absent."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.os.fdopen', side_effect=_fdopen_with_fault("write")):
            result = classify_ticket("Please reset my password.")
    assert result["logging_failed"] is True
    assert result["record_status"] == "record_failed"
    assert result["record_failure_category"] == "storage_failed"
    assert result["persistence_error_type"] == "OSError"
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 1
    assert entries[0]["decision_id"] == result["decision_id"]

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_flush_failure_is_record_failed(mock_client, tmp_path):
    """A mocked flush raising OSError is a storage_failed record_failed."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.os.fdopen', side_effect=_fdopen_with_fault("flush")):
            result = classify_ticket("Please reset my password.")
    assert result["logging_failed"] is True
    assert result["record_status"] == "record_failed"
    assert result["record_failure_category"] == "storage_failed"
    assert result["persistence_error_type"] == "OSError"

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_close_failure_is_record_failed(mock_client, tmp_path):
    """A mocked close raising OSError is a storage_failed record_failed."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.os.fdopen', side_effect=_fdopen_with_fault("close")):
            result = classify_ticket("Please reset my password.")
    assert result["logging_failed"] is True
    assert result["record_status"] == "record_failed"
    assert result["record_failure_category"] == "storage_failed"
    assert result["persistence_error_type"] == "OSError"

def test_log_entry_serializes_before_opening(tmp_path):
    """A mocked json.dumps raising TypeError creates no file and raises as an expected storage failure."""
    from bot_engine.router import log_entry
    log_path = tmp_path / "logs" / "2026-11-19.jsonl"
    with patch('bot_engine.router.json.dumps', side_effect=TypeError("not serializable")):
        with pytest.raises(TypeError):
            log_entry(log_path, {"decision_id": "x"})
    assert not log_path.exists()
    assert not (tmp_path / "logs").exists()

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_stored_entry_has_no_persistence_fields(mock_client, tmp_path):
    """The stored entry and its nested result carry no persistence fields, while the returned result does."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        result = classify_ticket("Please reset my password.")
    assert result["logging_failed"] is False
    assert result["record_status"] == "recorded"
    assert "record_failure_category" not in result
    assert "persistence_error_type" not in result
    entry = _read_day_entries(tmp_path)[0]
    for field in ("logging_failed", "record_status", "record_failure_category", "persistence_error_type"):
        assert field not in entry
        assert field not in entry["result"]
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.log_entry', side_effect=OSError("disk full")):
            failed = classify_ticket("Please reset my password.")
    assert failed["logging_failed"] is True
    assert failed["record_status"] == "record_failed"
    assert failed["record_failure_category"] == "storage_failed"
    assert failed["persistence_error_type"] == "OSError"
    assert len(_read_day_entries(tmp_path)) == 1

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_stored_entry_matches_returned_result(mock_client, tmp_path):
    """The stored routing_decision and decision_id match the returned result, top-level and nested."""
    _mock_llm(mock_client, "software_issue", 0.6)
    with _tmp_project_root(tmp_path):
        result = classify_ticket("The app crashes on launch.")
    entry = _read_day_entries(tmp_path)[0]
    assert entry["result"]["routing_decision"] == result["routing_decision"]
    assert entry["decision_id"] == result["decision_id"]
    assert entry["result"]["decision_id"] == result["decision_id"]
    assert entry["decision_id"] == entry["result"]["decision_id"]
    assert entry["schema_version"] == 1
    assert entry["routing_policy_version"] == "1.0"
    assert entry["routing_policy_fingerprint"] == EXPECTED_FINGERPRINT
    assert entry["evaluator_version"] == "1.0"
    assert entry["evaluator_revision"] == "unknown" or len(entry["evaluator_revision"]) == 40
    assert entry["evaluator_revision_status"] in ("verified_clean", "working_tree_modified", "unknown")
    assert entry["detection_failed"] is False
    assert entry["redaction_failed"] is False
    assert "pii_types" not in entry
    assert result["confidence_score"] == 0.6
    for field in ("logging_failed", "record_status", "record_failure_category", "persistence_error_type"):
        assert field not in entry
        assert field not in entry["result"]

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_empty_input_returns_skipped_with_decision_id_and_record(mock_client, tmp_path):
    """Empty input returns skipped with a decision ID and one persisted record."""
    with _tmp_project_root(tmp_path):
        result = classify_ticket("   ")
    assert result["classification_status"] == "skipped"
    assert result["skip_reason"] == "empty_input"
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["model_skip"] is False
    assert result["routing_decision"] is None
    assert UUIDV4_PATTERN.fullmatch(result["decision_id"])
    assert result["record_status"] == "recorded"
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 1
    assert entries[0]["ticket"] == ""
    assert entries[0]["decision_id"] == result["decision_id"]
    mock_client.models.generate_content.assert_not_called()

@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes do not apply on Windows")
def test_log_file_and_directory_permissions(tmp_path):
    """A day file created through log_entry under a wide umask has mode 0600 and its logs directory 0700 on POSIX."""
    import stat
    from bot_engine.router import log_entry
    old_umask = os.umask(0o022)
    try:
        log_entry(tmp_path / "logs" / "2026-11-19.jsonl", {"decision_id": "x"})
    finally:
        os.umask(old_umask)
    day_file = tmp_path / "logs" / "2026-11-19.jsonl"
    assert stat.S_IMODE(day_file.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "logs").stat().st_mode) == 0o700

@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes do not apply on Windows")
def test_diagnostic_log_permissions(tmp_path):
    """An error log file created through log_llm_error has mode 0600 on POSIX."""
    import stat
    from bot_engine.router import log_llm_error
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        log_llm_error("Please verify my account.", "API Error")
    error_log = tmp_path / "governance" / "llm_error_log.jsonl"
    assert stat.S_IMODE(error_log.stat().st_mode) == 0o600

def test_direct_log_fallback_ignores_caller_timestamp(tmp_path):
    """A direct log_fallback call uses its own captured timestamp, never the caller's result timestamp."""
    from bot_engine.router import log_fallback
    result = {"ticket_type": "unknown", "confidence_score": 0.0, "pii_detected": False,
              "decision_id": str(uuid.uuid4()), "timestamp": "2000-01-01T00:00:00+00:00"}
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        log_fallback("Please reset my password.", result)
    entry = _read_day_entries(tmp_path)[0]
    assert entry["timestamp"] != "2000-01-01T00:00:00+00:00"
    assert entry["timestamp"][:4] != "2000"
    day_files = sorted((tmp_path / "logs").glob("*.jsonl"))
    assert len(day_files) == 1
    assert day_files[0].name == entry["timestamp"][:10] + ".jsonl"

# --- Fix 2: always-redact storage ---

def test_direct_log_fallback_redacts_unflagged_pii(tmp_path):
    """A direct log_fallback call with pii_detected False and an SSN in the text stores a redacted text and pii_types ['ssn']."""
    from bot_engine.router import log_fallback
    ticket_text = "My SSN is 123-45-6789, please verify my account."
    result = {"ticket_type": "unknown", "confidence_score": 0.0, "pii_detected": False,
              "decision_id": str(uuid.uuid4())}
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        log_fallback(ticket_text, result)
    entry = _read_day_entries(tmp_path)[0]
    assert "123-45-6789" not in json.dumps(entry)
    assert "[REDACTED_SSN]" in entry["ticket"]
    assert entry["pii_types"] == ["ssn"]

def test_direct_log_fallback_non_pii_text_stored_verbatim(tmp_path):
    """A direct log_fallback call with non-PII text stores the text verbatim."""
    from bot_engine.router import log_fallback
    ticket_text = "Please reset my password."
    result = {"ticket_type": "access_request", "confidence_score": 0.99, "pii_detected": False,
              "decision_id": str(uuid.uuid4())}
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        log_fallback(ticket_text, result)
    entry = _read_day_entries(tmp_path)[0]
    assert entry["ticket"] == ticket_text
    assert "pii_types" not in entry

def test_direct_log_fallback_decision_id_validation(tmp_path):
    """A direct log_fallback call validates the decision ID before any write."""
    from bot_engine.router import log_fallback
    base = {"ticket_type": "unknown", "confidence_score": 0.0, "pii_detected": False}
    cases = [
        ({}, pytest.raises(TypeError)),
        ({"decision_id": None}, pytest.raises(TypeError)),
        ({"decision_id": 123}, pytest.raises(TypeError)),
        ({"decision_id": ""}, pytest.raises(ValueError)),
        ({"decision_id": "not-a-uuid"}, pytest.raises(ValueError)),
        ({"decision_id": "11111111-1111-3111-8111-111111111111"}, pytest.raises(ValueError)),
        ({"decision_id": "11111111-1111-4111-8111-11111111111"}, pytest.raises(ValueError)),
        ({"decision_id": "AAAAAAAA-1111-4111-8111-111111111111"}, pytest.raises(ValueError)),
    ]
    for extra, expectation in cases:
        result = dict(base)
        result.update(extra)
        with patch('bot_engine.router.get_project_root', return_value=tmp_path):
            with expectation:
                log_fallback("Please reset my password.", result)
        assert not (tmp_path / "logs").exists()
    valid_id = str(uuid.uuid4())
    result = dict(base)
    result["decision_id"] = valid_id
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        log_fallback("Please reset my password.", result)
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 1
    assert entries[0]["decision_id"] == valid_id
    assert entries[0]["result"]["decision_id"] == valid_id

def test_direct_log_fallback_metadata_validation(tmp_path):
    """A direct log_fallback call validates metadata: falsy non-strings raise TypeError, blank values become None."""
    from bot_engine.router import log_fallback
    base = {"ticket_type": "unknown", "confidence_score": 0.0, "pii_detected": False,
            "decision_id": str(uuid.uuid4())}
    for kwargs in ({"subject": 0}, {"subject": False}, {"sender": 0}, {"source_ticket_id": False}):
        with patch('bot_engine.router.get_project_root', return_value=tmp_path):
            with pytest.raises(TypeError):
                log_fallback("Please reset my password.", dict(base), **kwargs)
    assert not (tmp_path / "logs").exists()
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        log_fallback("Please reset my password.", dict(base), subject="  A subject  ", sender="   ",
                     source_ticket_id="  INC-1  ")
    entry = _read_day_entries(tmp_path)[0]
    assert entry["subject"] == "A subject"
    assert "sender" not in entry
    assert "sender_domain" not in entry
    assert entry["source_ticket_id"] == "INC-1"

def test_error_log_always_redacts_preview(tmp_path):
    """An unflagged error log entry still stores a redacted preview when the text contains PII."""
    from bot_engine.router import log_llm_error
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        log_llm_error("My SSN is 123-45-6789, please verify my account.", "API Error")
    entry = _read_error_entries(tmp_path)[0]
    assert "123-45-6789" not in json.dumps(entry)
    assert "[REDACTED_SSN]" in entry["ticket_preview"]
    assert entry["pii_types"] == ["ssn"]

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_preprocessing_redaction_runs_exactly_once(mock_client, tmp_path):
    """PII redaction runs exactly once for the ticket per classification."""
    from bot_engine.router import redact_pii as real_redact
    _mock_llm(mock_client, "access_request", 0.99)
    calls = []
    def counting_redact(text):
        calls.append(text)
        return real_redact(text)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router.redact_pii', side_effect=counting_redact):
            result = classify_ticket("My SSN is 123-45-6789, please verify my account.")
    assert calls == ["My SSN is 123-45-6789, please verify my account."]
    assert result["record_status"] == "recorded"
    assert result["pii_detected"] is True
    assert len(_read_day_entries(tmp_path)) == 1

# --- Rev11 Section 13.1: evaluator unit tests ---

def _make_policy(rules):
    """Builds a Policy from (rule_id, condition, route, reason) tuples."""
    parsed_rules = []
    for rule_id, condition, route, reason in rules:
        parsed = routing_policy.parse_condition(condition)
        parsed_rules.append(routing_policy.Rule(
            rule_id, condition, route, reason, parsed,
            routing_policy.canonical_condition(parsed)))
    return routing_policy.Policy(
        "1.0", routing_policy.compute_fingerprint(parsed_rules), parsed_rules)


def test_evaluator_first_match_prevents_later_rules():
    """An earlier matching rule returns without evaluating later rules."""
    policy = _make_policy([
        ("first", 'ticket_type == "compliance_flag"', "human_agent", "Compliance"),
        ("second", "confidence_score < 0.7", "human_agent", "Low confidence"),
        ("default", "else", "automated_response", "Default"),
    ])
    decision, failure = routing_policy.evaluate(policy, {
        "ticket_type": "compliance_flag", "confidence_score": 0.40, "pii_detected": False})
    assert failure is None
    assert decision["rule_id"] == "first"


def test_evaluator_missing_confidence_fails_only_when_reached():
    """A missing confidence fails only when a confidence rule is reached."""
    policy = _make_policy([
        ("compliance", 'ticket_type == "compliance_flag"', "human_agent", "Compliance"),
        ("confidence", "confidence_score < 0.7", "human_agent", "Low confidence"),
        ("default", "else", "automated_response", "Default"),
    ])
    decision, failure = routing_policy.evaluate(policy, {
        "ticket_type": "compliance_flag", "confidence_score": None, "pii_detected": False})
    assert failure is None
    assert decision["rule_id"] == "compliance"
    decision, failure = routing_policy.evaluate(policy, {
        "ticket_type": "access_request", "confidence_score": None, "pii_detected": False})
    assert decision is None
    assert failure["field"] == "confidence_score"
    assert failure["handling_reason"] == routing_policy.invalid_input_reason("confidence_score")


def test_evaluator_missing_ticket_type_fails_only_when_reached():
    """A missing ticket type fails only when a ticket-type rule is reached."""
    no_type_rule = _make_policy([
        ("confidence", "confidence_score < 0.7", "human_agent", "Low confidence"),
        ("default", "else", "automated_response", "Default"),
    ])
    decision, failure = routing_policy.evaluate(no_type_rule, {
        "ticket_type": None, "confidence_score": 0.90, "pii_detected": False})
    assert failure is None
    assert decision["rule_id"] == "default"
    type_first = _make_policy([
        ("compliance", 'ticket_type == "compliance_flag"', "human_agent", "Compliance"),
        ("default", "else", "automated_response", "Default"),
    ])
    decision, failure = routing_policy.evaluate(type_first, {
        "ticket_type": None, "confidence_score": 0.90, "pii_detected": False})
    assert decision is None
    assert failure["field"] == "ticket_type"
    assert failure["handling_reason"] == routing_policy.invalid_input_reason("ticket_type")


def test_evaluator_missing_field_in_later_rule_is_irrelevant():
    """A missing field in an unreachable later rule does not fail an established decision."""
    policy = _make_policy([
        ("compliance", 'ticket_type == "compliance_flag"', "human_agent", "Compliance"),
        ("confidence", "confidence_score < 0.7", "human_agent", "Low confidence"),
        ("default", "else", "automated_response", "Default"),
    ])
    decision, failure = routing_policy.evaluate(policy, {
        "ticket_type": "compliance_flag", "confidence_score": None, "pii_detected": False})
    assert failure is None
    assert decision["rule_id"] == "compliance"


def test_evaluator_pii_precondition_none_missing_and_non_boolean():
    """None, missing, and non-Boolean pii_detected fail the PII precondition."""
    for bad in (None, "yes", 1, 0, 0.5):
        result = {"ticket_type": "access_request", "confidence_score": 0.99,
                  "pii_detected": bad}
        decision, failure = routing_policy.evaluate(POLICY, result)
        assert decision is None
        assert failure == {"handling_reason": routing_policy.PII_INVARIANT_REASON}
    decision, failure = routing_policy.evaluate(POLICY, {
        "ticket_type": "access_request", "confidence_score": 0.99})
    assert decision is None
    assert failure == {"handling_reason": routing_policy.PII_INVARIANT_REASON}


def test_evaluator_pii_true_and_false_evaluated_normally():
    """True and False pii_detected are evaluated normally, not treated as unknown."""
    decision, failure = routing_policy.evaluate(POLICY, {
        "ticket_type": "access_request", "confidence_score": 0.99, "pii_detected": True})
    assert failure is None
    assert decision["rule_id"] == "pii_escalation"
    assert decision["route"] == "human_agent"
    decision, failure = routing_policy.evaluate(POLICY, {
        "ticket_type": "access_request", "confidence_score": 0.99, "pii_detected": False})
    assert failure is None
    assert decision["rule_id"] == "default_automated_response"
    assert decision["route"] == "automated_response"


def test_evaluator_invalid_input_names_the_field():
    """An invalid required input names the field in the handling reason."""
    decision, failure = routing_policy.evaluate(POLICY, {
        "ticket_type": "not_a_category", "confidence_score": 0.99, "pii_detected": False})
    assert decision is None
    assert failure["field"] == "ticket_type"
    assert "ticket_type" in failure["handling_reason"]
    decision, failure = routing_policy.evaluate(POLICY, {
        "ticket_type": "access_request", "confidence_score": "high", "pii_detected": False})
    assert decision is None
    assert failure["field"] == "confidence_score"
    assert "confidence_score" in failure["handling_reason"]


# --- Rev11 Section 13.3: condition parser ---

def test_parser_all_supported_operators():
    """All supported operators parse for their fields."""
    assert routing_policy.parse_condition("confidence_score == 0.7")["operator"] == "=="
    assert routing_policy.parse_condition("confidence_score < 0.7")["operator"] == "<"
    assert routing_policy.parse_condition("confidence_score > 0.7")["operator"] == ">"
    assert routing_policy.parse_condition("confidence_score <= 0.7")["operator"] == "<="
    assert routing_policy.parse_condition("confidence_score >= 0.7")["operator"] == ">="
    assert routing_policy.parse_condition('ticket_type == "unknown"')["operator"] == "=="
    assert routing_policy.parse_condition("pii_detected == True")["operator"] == "=="
    assert routing_policy.parse_condition("pii_detected") == {"kind": "bare", "field": "pii_detected"}
    assert routing_policy.parse_condition("else") == {"kind": "else"}


def test_parser_longest_match_tokenization():
    """<= and >= are single operators, not < or > followed by =."""
    assert routing_policy.parse_condition("confidence_score <= 0.7") == {
        "kind": "comparison", "field": "confidence_score", "operator": "<=", "value": 0.7}
    assert routing_policy.parse_condition("confidence_score >= 0.7") == {
        "kind": "comparison", "field": "confidence_score", "operator": ">=", "value": 0.7}


def test_parser_quoted_ticket_type_preserves_spaces():
    """A quoted ticket type with spaces parses as a single value."""
    parsed = routing_policy.parse_condition('ticket_type == "account access"')
    assert parsed["value"] == "account access"


def test_parser_escaped_quotes_handled():
    """An escaped quote inside a string literal is a literal quote."""
    parsed = routing_policy.parse_condition(r'ticket_type == "a\"b"')
    assert parsed["value"] == 'a"b'
    parsed = routing_policy.parse_condition(r'ticket_type == "a\\b"')
    assert parsed["value"] == "a\\b"


def test_parser_unsupported_escapes_rejected():
    """Unsupported escape sequences raise ValueError."""
    for condition in (r'ticket_type == "a\nb"', r'ticket_type == "a\tb"',
                      r'ticket_type == "a\rb"', 'ticket_type == "a\\"'):
        with pytest.raises(ValueError):
            routing_policy.parse_condition(condition)


def test_parser_numeric_grammar_accepts_valid():
    """The numeric grammar accepts decimal and scientific notation."""
    for literal, expected in [("0.7", 0.7), ("1", 1.0), ("1.0", 1.0), (".7", 0.7),
                              ("-0.25", -0.25), ("+0.5", 0.5), ("7e-1", 0.7),
                              ("1.25E+2", 125.0)]:
        parsed = routing_policy.parse_condition("confidence_score < " + literal)
        assert parsed["value"] == expected


def test_parser_numeric_grammar_rejects_invalid():
    """The numeric grammar rejects non-finite and malformed values."""
    for literal in ("nan", "inf", "-infinity", "0x1.0", "1_000", ".", "1e", "1e999"):
        with pytest.raises(ValueError):
            routing_policy.parse_condition("confidence_score < " + literal)


def test_parser_unsupported_fields_rejected():
    """Conditions referencing other fields raise ValueError."""
    for condition in ('sender == "x"', "foo < 1", "confidence == 0.5",
                      "ticket_type", "confidence_score"):
        with pytest.raises(ValueError):
            routing_policy.parse_condition(condition)


def test_parser_unsupported_field_operator_combinations_rejected():
    """Unsupported field and operator combinations raise ValueError."""
    for condition in ('ticket_type < "x"', 'ticket_type > "x"',
                      'ticket_type <= "x"', "pii_detected < True",
                      "pii_detected == true", "pii_detected == 1",
                      "confidence_score != 0.7"):
        with pytest.raises(ValueError):
            routing_policy.parse_condition(condition)


def test_parser_multiple_operators_and_trailing_content_rejected():
    """Multiple operators and trailing unparsed content raise ValueError."""
    for condition in ("confidence_score < 0.7 < 0.8",
                      'ticket_type == "x" extra',
                      "confidence_score < 0.7 extra",
                      "else x",
                      'ticket_type == "x" "y"'):
        with pytest.raises(ValueError):
            routing_policy.parse_condition(condition)


def test_parser_else_accepted_only_as_final_rule():
    """Else is accepted only as the final rule of a policy."""
    good = _policy_text([
        ("low", "confidence_score < 0.7", "human_agent", "Low"),
        ("default", "else", "automated_response", "Default"),
    ])
    policy = routing_policy.load_policy_from_text(good)
    assert policy.rules[-1].parsed == {"kind": "else"}
    early_else = _policy_text([
        ("default", "else", "automated_response", "Default"),
        ("low", "confidence_score < 0.7", "human_agent", "Low"),
    ])
    with pytest.raises(ValueError):
        routing_policy.load_policy_from_text(early_else)
    two_else = _policy_text([
        ("first", "else", "automated_response", "First"),
        ("default", "else", "automated_response", "Default"),
    ])
    with pytest.raises(ValueError):
        routing_policy.load_policy_from_text(two_else)


def test_parser_never_uses_eval_or_exec():
    """Condition evaluation uses no eval or exec call in the evaluator source."""
    import ast
    source = (Path(__file__).parent.parent / "bot_engine" / "routing_policy.py").read_text()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in ("eval", "exec")


# --- Rev11 Section 13.3: canonicalization ---

def test_canonical_formatting_only_differences_share_fingerprint():
    """Formatting-only differences give the same fingerprint and canonical condition."""
    spaced = _make_policy([
        ("low", "confidence_score < 0.7", "human_agent", "Low"),
        ("default", "else", "automated_response", "Default"),
    ])
    tight = _make_policy([
        ("low", "confidence_score<0.7", "human_agent", "Low"),
        ("default", "else", "automated_response", "Default"),
    ])
    assert spaced.fingerprint == tight.fingerprint
    assert spaced.rules[0].canonical_condition == tight.rules[0].canonical_condition
    assert spaced.rules[0].condition == "confidence_score < 0.7"
    assert tight.rules[0].condition == "confidence_score<0.7"


def test_canonical_numeric_literals():
    """0.70, 7e-1, and .7 canonicalize to 0.7."""
    for literal in ("0.70", "7e-1", ".7"):
        parsed = routing_policy.parse_condition("confidence_score == " + literal)
        assert routing_policy.canonical_condition(parsed) == "confidence_score == 0.7"
    policies = [_make_policy([
        ("rule", "confidence_score == " + literal, "human_agent", "Same"),
        ("default", "else", "automated_response", "Default"),
    ]) for literal in ("0.70", "7e-1", ".7")]
    assert policies[0].fingerprint == policies[1].fingerprint == policies[2].fingerprint


def test_canonical_negative_zero():
    """-0.0 and 0.0 canonicalize to 0.0 with the same fingerprint."""
    neg = routing_policy.parse_condition("confidence_score == -0.0")
    pos = routing_policy.parse_condition("confidence_score == 0.0")
    assert routing_policy.canonical_condition(neg) == "confidence_score == 0.0"
    assert routing_policy.canonical_condition(neg) == routing_policy.canonical_condition(pos)
    neg_policy = _make_policy([
        ("rule", "confidence_score == -0.0", "human_agent", "Same"),
        ("default", "else", "automated_response", "Default"),
    ])
    pos_policy = _make_policy([
        ("rule", "confidence_score == 0.0", "human_agent", "Same"),
        ("default", "else", "automated_response", "Default"),
    ])
    assert neg_policy.fingerprint == pos_policy.fingerprint


# --- Rev11 Section 13.4: fingerprint and artifact integrity ---

def test_fingerprint_changing_rules_without_updating_fingerprint_fails():
    """Changing a rule without updating the stored fingerprint fails to load."""
    shipped = (Path(__file__).parent.parent / "governance" / "config"
               / "routing_policies" / "v1.0.yaml").read_text()
    changed = shipped.replace("PII detected", "PII was detected")
    with pytest.raises(ValueError):
        routing_policy.load_policy_from_text(changed)


def test_fingerprint_changing_stored_fingerprint_without_changing_rules_fails():
    """Changing the stored fingerprint without changing the rules fails to load."""
    shipped = (Path(__file__).parent.parent / "governance" / "config"
               / "routing_policies" / "v1.0.yaml").read_text()
    tampered = shipped.replace(EXPECTED_FINGERPRINT, "f" * 64)
    with pytest.raises(ValueError):
        routing_policy.load_policy_from_text(tampered)


def test_policy_loader_rejects_unknown_fields():
    """Unknown policy-level and rule fields are rejected at load time."""
    shipped = (Path(__file__).parent.parent / "governance" / "config"
               / "routing_policies" / "v1.0.yaml").read_text()
    with pytest.raises(ValueError):
        routing_policy.load_policy_from_text(shipped + "extra_field: 1\n")
    with pytest.raises(ValueError):
        routing_policy.load_policy_from_text(
            shipped.replace("reason: PII detected", "reason: PII detected\n    extra: 1"))


# --- Rev11 Section 13.2: evaluator invocation boundary ---

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_evaluator_invocation_boundary(mock_client, tmp_path):
    """The evaluator runs only for a completed classification."""
    from bot_engine import router as router_module
    original_evaluate = routing_policy.evaluate
    calls = []

    def counting_evaluate(policy, result):
        calls.append((policy, dict(result)))
        return original_evaluate(policy, result)

    with _tmp_project_root(tmp_path):
        with patch('bot_engine.routing_policy.evaluate', side_effect=counting_evaluate):
            classify_ticket("")
            assert calls == []
            classify_ticket("123-45-6789")
            assert calls == []
            with patch('bot_engine.router.detect_pii_types', side_effect=RuntimeError("boom")):
                classify_ticket("Please reset my password.")
            assert calls == []
            with patch('bot_engine.router.redact_pii', side_effect=RuntimeError("boom")):
                classify_ticket("Please reset my password.")
            assert calls == []
            mock_client.models.generate_content.side_effect = genai_errors.ServerError(
                503, {"error": {"message": "Service Unavailable"}})
            classify_ticket("Please reset my password.")
            assert calls == []
            mock_client.models.generate_content.side_effect = None
            _mock_llm(mock_client, "not_a_category", 0.99)
            classify_ticket("Please reset my password.")
            assert calls == []
            with patch('bot_engine.router.client', None):
                classify_ticket("Please reset my password.")
            assert calls == []
            _mock_llm(mock_client, "access_request", 0.99)
            result = classify_ticket("Please reset my password.")
            assert len(calls) == 1
            assert calls[0][0] is POLICY
            assert calls[0][1] == {"ticket_type": "access_request",
                                   "confidence_score": 0.99, "pii_detected": False}
            assert result["classification_status"] == "completed"


# --- Rev11 Section 4.3: client initialization failure ---

def test_invoke_llm_client_none_raises_client_not_initialized():
    """invoke_llm with no client raises ClientNotInitializedError."""
    with patch('bot_engine.router.client', None):
        with pytest.raises(ClientNotInitializedError):
            invoke_llm("Classify this ticket.")


@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client', None)
def test_classify_client_not_initialized_fails_closed(tmp_path):
    """classify_ticket with no client returns a failed client_not_initialized result."""
    with _tmp_project_root(tmp_path):
        result = classify_ticket("Please reset my password.")
    assert result["classification_status"] == "failed"
    assert result["client_not_initialized"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] is None
    assert result["routing_decision"] is None
    assert result["handling_disposition"] == "human_review"
    assert result["handling_reason"] == "The AI client was not initialized; human review required as a safeguard."
    assert result["record_status"] == "recorded"
    assert len(_read_day_entries(tmp_path)) == 1


# --- Rev11 Section 3.8: evaluator failure sub-cases through classify_ticket ---

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_evaluator_no_match_fails_closed(mock_client, tmp_path):
    """An unexpected evaluator no-match keeps the model-produced values and redacts the ticket."""
    _mock_llm(mock_client, "access_request", 0.99)
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.routing_policy.evaluate',
                   return_value=(None, {"handling_reason": routing_policy.NO_MATCH_REASON})):
            result = classify_ticket("Please reset my password.")
    assert result["classification_status"] == "failed"
    assert result["evaluator_failed"] is True
    assert result["ticket_type"] == "access_request"
    assert result["confidence_score"] == 0.99
    assert result["routing_decision"] is None
    assert result["handling_reason"] == routing_policy.NO_MATCH_REASON
    entry = _read_day_entries(tmp_path)[0]
    assert entry["ticket"] == "Please reset my password."
    assert entry["result"]["ticket_type"] == "access_request"


@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_evaluator_invalid_ticket_type_nulls_only_that_field(mock_client, tmp_path):
    """An invalid ticket-type input nulls ticket_type and retains a valid confidence."""
    _mock_llm(mock_client, "access_request", 0.99)
    failure = {"handling_reason": routing_policy.invalid_input_reason("ticket_type"),
               "field": "ticket_type"}
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.routing_policy.evaluate', return_value=(None, failure)):
            result = classify_ticket("Please reset my password.")
    assert result["classification_status"] == "failed"
    assert result["evaluator_failed"] is True
    assert result["ticket_type"] is None
    assert result["confidence_score"] == 0.99
    assert "ticket_type" in result["handling_reason"]
    entry = _read_day_entries(tmp_path)[0]
    assert entry["result"]["ticket_type"] is None
    assert entry["result"]["confidence_score"] == 0.99


@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_evaluator_invalid_confidence_nulls_only_that_field(mock_client, tmp_path):
    """An invalid confidence input nulls confidence_score and retains a valid ticket type."""
    _mock_llm(mock_client, "access_request", 0.99)
    failure = {"handling_reason": routing_policy.invalid_input_reason("confidence_score"),
               "field": "confidence_score"}
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.routing_policy.evaluate', return_value=(None, failure)):
            result = classify_ticket("Please reset my password.")
    assert result["classification_status"] == "failed"
    assert result["evaluator_failed"] is True
    assert result["ticket_type"] == "access_request"
    assert result["confidence_score"] is None
    assert "confidence_score" in result["handling_reason"]
    entry = _read_day_entries(tmp_path)[0]
    assert entry["result"]["ticket_type"] == "access_request"
    assert entry["result"]["confidence_score"] is None


@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_evaluator_pii_invariant_violation_withholds_ticket(mock_client, tmp_path):
    """A PII invariant violation withholds the ticket and keeps the model-produced values."""
    _mock_llm(mock_client, "access_request", 0.99)
    failure = {"handling_reason": routing_policy.PII_INVARIANT_REASON}
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.routing_policy.evaluate', return_value=(None, failure)):
            result = classify_ticket("Please reset my password.")
    assert result["classification_status"] == "failed"
    assert result["evaluator_failed"] is True
    assert result["ticket_type"] == "access_request"
    assert result["confidence_score"] == 0.99
    assert result["pii_detection_completed"] is False
    assert result["pii_detected"] is None
    assert result["failure_kind"] is None
    assert result["handling_reason"] == routing_policy.PII_INVARIANT_REASON
    entry = _read_day_entries(tmp_path)[0]
    assert entry["ticket"] == "[Ticket withheld: PII state unavailable]"
    assert entry["detection_failed"] is False
    assert entry["redaction_failed"] is False
    assert "pii_types" not in entry


# --- Rev11 Section 13.1: end-to-end model-output validation ---

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_invalid_model_output_cannot_produce_persisted_completed_record(mock_client, tmp_path):
    """A missing or invalid model-output field yields model_output_invalid, never a completed record."""
    decision, failure = routing_policy.evaluate(POLICY, {
        "ticket_type": "compliance_flag", "confidence_score": None, "pii_detected": False})
    assert failure is None
    assert decision["rule_id"] == "compliance_escalation"
    with _tmp_project_root(tmp_path):
        _mock_llm(mock_client, "compliance_flag", None)
        result = classify_ticket("Delete all customer records immediately.")
        assert result["classification_status"] == "failed"
        assert result["model_output_invalid"] is True
        assert result["ticket_type"] is None
        assert result["confidence_score"] is None
        _mock_llm(mock_client, "not_a_category", 0.9)
        result = classify_ticket("Something odd happened.")
        assert result["classification_status"] == "failed"
        assert result["model_output_invalid"] is True
        assert result["ticket_type"] is None
        assert result["confidence_score"] is None
    entries = _read_day_entries(tmp_path)
    assert len(entries) == 2
    assert all(entry["result"]["classification_status"] == "failed" for entry in entries)
    assert all(entry["result"]["model_output_invalid"] is True for entry in entries)
    assert all(entry["result"]["routing_decision"] is None for entry in entries)


# --- Rev11 Section 13.5: persistence boundary ---

@patch('bot_engine.router.TICKET_TYPES', REAL_TICKET_TYPES)
@patch('bot_engine.router.client')
def test_persistence_receives_only_preprocessed_values(mock_client, tmp_path):
    """No call site passes the original ticket, subject, or sender to the persistence layer."""
    from bot_engine import router as router_module
    _mock_llm(mock_client, "access_request", 0.99)
    original_prepare = router_module._prepare_primary_entry
    original_log = router_module._log_fallback_validated
    seen = []

    def capturing_prepare(*args, **kwargs):
        seen.append((args, kwargs))
        return original_prepare(*args, **kwargs)

    def capturing_log(*args, **kwargs):
        seen.append((args, kwargs))
        return original_log(*args, **kwargs)

    ticket_text = "My SSN is 123-45-6789, please verify my account."
    with _tmp_project_root(tmp_path):
        with patch('bot_engine.router._prepare_primary_entry', side_effect=capturing_prepare):
            with patch('bot_engine.router._log_fallback_validated', side_effect=capturing_log):
                result = classify_ticket(
                    ticket_text,
                    subject="Reset for jane@example.com",
                    sender="Jane Smith <jane@example.com>",
                    source_ticket_id="INC-42",
                )
    assert result["record_status"] == "recorded"
    assert seen
    captured = repr(seen)
    assert "123-45-6789" not in captured
    assert "jane@example.com" not in captured
    assert "Reset for jane@example.com" not in captured
    assert "Jane Smith <jane@example.com>" not in captured
    assert "[REDACTED_SSN]" in captured
    assert "[REDACTED_EMAIL]" in captured
    entry = _read_day_entries(tmp_path)[0]
    assert entry["ticket"] == "My SSN is [REDACTED_SSN], please verify my account."


def test_prepare_primary_entry_does_no_pii_processing(tmp_path):
    """_prepare_primary_entry stores pre-processed values without detecting or redacting PII."""
    from bot_engine.router import _prepare_primary_entry
    decision_id = str(uuid.uuid4())
    result = {
        "classification_status": "completed",
        "routing_decision": {"rule_id": "default_automated_response",
                             "route": "automated_response",
                             "reason": "No preceding escalation rule matched"},
        "handling_disposition": "automated_handling",
        "ticket_type": "access_request",
        "confidence_score": 0.99,
        "model": "gemini-3.8-flash",
        "decision_id": decision_id,
        "pii_detection_completed": True,
        "pii_detected": True,
        "failure_kind": None,
        "api_failed": False,
        "preprocessing_failed": False,
        "model_output_invalid": False,
        "client_not_initialized": False,
        "evaluator_failed": False,
    }
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        with patch('bot_engine.router.detect_pii_types', side_effect=RuntimeError("must not run")):
            with patch('bot_engine.router.redact_pii', side_effect=RuntimeError("must not run")):
                entry = _prepare_primary_entry(
                    "My SSN is [REDACTED_SSN], please verify my account.",
                    result, decision_id, datetime.now(timezone.utc),
                    redacted_subject="Reset for [REDACTED_EMAIL]",
                    redacted_sender="Jane <[REDACTED_EMAIL]>",
                    sender_domain="example.com",
                    source_ticket_id="INC-42",
                    pii_types=["ssn"], failure_kind=None)
    assert entry["ticket"] == "My SSN is [REDACTED_SSN], please verify my account."
    assert entry["pii_types"] == ["ssn"]
    assert entry["subject"] == "Reset for [REDACTED_EMAIL]"
    assert entry["sender"] == "Jane <[REDACTED_EMAIL]>"
    assert entry["sender_domain"] == "example.com"
    assert entry["detection_failed"] is False
    assert entry["redaction_failed"] is False


def test_log_fallback_validated_does_no_pii_processing(tmp_path):
    """_log_fallback_validated stores pre-processed values without detecting or redacting PII."""
    from bot_engine.router import _log_fallback_validated
    decision_id = str(uuid.uuid4())
    result = {
        "classification_status": "completed",
        "routing_decision": {"rule_id": "default_automated_response",
                             "route": "automated_response",
                             "reason": "No preceding escalation rule matched"},
        "handling_disposition": "automated_handling",
        "ticket_type": "access_request",
        "confidence_score": 0.99,
        "model": "gemini-3.8-flash",
        "decision_id": decision_id,
        "pii_detection_completed": True,
        "pii_detected": False,
        "failure_kind": None,
        "api_failed": False,
        "preprocessing_failed": False,
        "model_output_invalid": False,
        "client_not_initialized": False,
        "evaluator_failed": False,
    }
    with patch('bot_engine.router.get_project_root', return_value=tmp_path):
        with patch('bot_engine.router.detect_pii_types', side_effect=RuntimeError("must not run")):
            with patch('bot_engine.router.redact_pii', side_effect=RuntimeError("must not run")):
                recorded, category, error_type = _log_fallback_validated(
                    "Please reset my password.", result, decision_id,
                    datetime.now(timezone.utc), pii_types=None, failure_kind=None)
    assert recorded is True
    assert category is None
    assert error_type is None
    entry = _read_day_entries(tmp_path)[0]
    assert entry["ticket"] == "Please reset my password."
    assert "pii_types" not in entry
