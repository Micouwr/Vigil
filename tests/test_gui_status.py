# tests/test_gui_status.py
import pytest
from main_gui import build_status_text

# Rev11 result shape (spec sections 4.4, 5.3): classification_status,
# handling_disposition, pii_detected, and all five failure indicators are
# present. A failed or skipped record carries routing_decision None, not
# a missing key. model_skip follows the section 4.4 contract: False for
# empty input, True for no meaningful text, False or absent otherwise.
# record_status is a return-only field on the returned result, so it
# still appears here; it is never persisted.


def _make_result(status="completed", route="human_agent", record_status="recorded",
                 routing_decision="default", preprocessing=None, api_failed=False,
                 model_output_invalid=False, client_not_initialized=False,
                 evaluator_failed=False, model_skip=None, skip_reason=None,
                 pii_detected=False, handling_reason=None):
    """Builds one Rev11-shaped result dict for the status matrix.

    preprocessing, model_skip, skip_reason, and handling_reason are the
    exact values to set, or None to omit the key. routing_decision
    "default" builds a dict with the given route for a completed
    record, and None for a failed or skipped record, per the Rev11
    contract; "missing" omits the key; any other value is used as-is.
    record_status None omits the key.
    """
    result = {
        "ticket_type": "access_request",
        "confidence_score": 0.99,
        "pii_detected": pii_detected,
        "pii_detection_completed": True,
        "model": "gemini-3.8-flash",
        "classification_status": status,
        "api_failed": api_failed,
        "preprocessing_failed": False,
        "model_output_invalid": model_output_invalid,
        "client_not_initialized": client_not_initialized,
        "evaluator_failed": evaluator_failed,
        "decision_id": "11111111-1111-4111-8111-111111111111",
    }
    if preprocessing is not None:
        result["preprocessing_failed"] = preprocessing
    if model_skip is not None:
        result["model_skip"] = model_skip
    if skip_reason is not None:
        result["skip_reason"] = skip_reason
    if handling_reason is not None:
        result["handling_reason"] = handling_reason
    if routing_decision == "default":
        if status == "completed":
            result["routing_decision"] = {"route": route, "reason": "Test reason."}
        else:
            result["routing_decision"] = None
    elif routing_decision == "missing":
        pass
    else:
        result["routing_decision"] = routing_decision
    if status == "completed":
        result["handling_disposition"] = (
            "automated_handling" if route == "automated_response" else "human_review")
    else:
        result["handling_disposition"] = "human_review"
    if record_status is not None:
        result["record_status"] = record_status
    return result


# Rev11-shaped matrix. A failed or skipped record carries
# routing_decision None, so build_status_text cannot confirm a human
# route for those records and the routing claim is absent. That is the
# current behavior against real Rev11-shaped results; the confirmed
# wording only survives in the synthetic routing-confirmation cases
# below, which use a shape a persisted Rev11 record cannot have.
CASES = [
    # Successful classification across the three persistence states.
    ("success recorded",
     _make_result(route="automated_response", record_status="recorded"),
     "Classification complete. Recorded."),
    ("success record_failed",
     _make_result(route="automated_response", record_status="record_failed"),
     "Classification complete. Persistence not confirmed."),
    ("success missing status",
     _make_result(route="automated_response", record_status=None),
     "Classification complete. Persistence unknown."),
    ("success unrecognized status",
     _make_result(route="automated_response", record_status="weird"),
     "Classification complete. Persistence unknown."),
    # PII preprocessing failure across the persistence states.
    # routing_decision is None, so no routing claim is made.
    ("preprocessing recorded",
     _make_result(status="failed", preprocessing=True, record_status="recorded",
                  handling_reason="PII screening could not be completed; human review required as a safeguard."),
     "PII preprocessing failed. Recorded."),
    ("preprocessing record_failed",
     _make_result(status="failed", preprocessing=True, record_status="record_failed",
                  handling_reason="PII screening could not be completed; human review required as a safeguard."),
     "PII preprocessing failed. Persistence not confirmed."),
    ("preprocessing missing status",
     _make_result(status="failed", preprocessing=True, record_status=None,
                  handling_reason="PII screening could not be completed; human review required as a safeguard."),
     "PII preprocessing failed. Persistence unknown."),
    ("preprocessing malformed routing",
     _make_result(status="failed", preprocessing=True, record_status="recorded", routing_decision="human_agent",
                  handling_reason="PII screening could not be completed; human review required as a safeguard."),
     "PII preprocessing failed. Recorded."),
    # API failure across the persistence states.
    ("api recorded",
     _make_result(status="failed", api_failed=True, record_status="recorded",
                  handling_reason="The API call failed; human review required as the fail-closed handling."),
     "API call failed. Recorded."),
    ("api record_failed",
     _make_result(status="failed", api_failed=True, record_status="record_failed",
                  handling_reason="The API call failed; human review required as the fail-closed handling."),
     "API call failed. Persistence not confirmed."),
    ("api missing status",
     _make_result(status="failed", api_failed=True, record_status=None,
                  handling_reason="The API call failed; human review required as the fail-closed handling."),
     "API call failed. Persistence unknown."),
    ("api malformed routing",
     _make_result(status="failed", api_failed=True, record_status="recorded", routing_decision="human_agent",
                  handling_reason="The API call failed; human review required as the fail-closed handling."),
     "API call failed. Recorded."),
    # Meaningful-text skip across the persistence states.
    ("skip recorded",
     _make_result(status="skipped", model_skip=True, skip_reason="no_meaningful_text",
                  record_status="recorded",
                  handling_reason="No meaningful text remained after PII redaction; human review required as the deterministic handling."),
     "No meaningful text to classify. Recorded."),
    ("skip record_failed",
     _make_result(status="skipped", model_skip=True, skip_reason="no_meaningful_text",
                  record_status="record_failed",
                  handling_reason="No meaningful text remained after PII redaction; human review required as the deterministic handling."),
     "No meaningful text to classify. Persistence not confirmed."),
    ("skip missing status",
     _make_result(status="skipped", model_skip=True, skip_reason="no_meaningful_text",
                  record_status=None,
                  handling_reason="No meaningful text remained after PII redaction; human review required as the deterministic handling."),
     "No meaningful text to classify. Persistence unknown."),
    ("skip malformed routing",
     _make_result(status="skipped", model_skip=True, skip_reason="no_meaningful_text",
                  record_status="recorded", routing_decision="human_agent",
                  handling_reason="No meaningful text remained after PII redaction; human review required as the deterministic handling."),
     "No meaningful text to classify. Recorded."),
    # Empty-input skip: model_skip is False per the section 4.4
    # contract, so the model_skip wording does not fire and the status
    # falls through to the success wording. That is the current
    # behavior; build_status_text has no empty-input wording.
    ("empty input recorded",
     _make_result(status="skipped", model_skip=False, skip_reason="empty_input",
                  record_status="recorded",
                  handling_reason="No meaningful ticket content was available; human review required as the deterministic handling."),
     "Classification complete. Recorded."),
    ("empty input record_failed",
     _make_result(status="skipped", model_skip=False, skip_reason="empty_input",
                  record_status="record_failed",
                  handling_reason="No meaningful ticket content was available; human review required as the deterministic handling."),
     "Classification complete. Persistence not confirmed."),
    # Overlapping flags verify the priority order.
    ("preprocessing plus api",
     _make_result(status="failed", preprocessing=True, api_failed=True, record_status="recorded",
                  handling_reason="PII screening could not be completed; human review required as a safeguard."),
     "PII preprocessing failed. Recorded."),
    ("api plus skip",
     _make_result(status="failed", api_failed=True, model_skip=True, record_status="recorded",
                  handling_reason="The API call failed; human review required as the fail-closed handling."),
     "API call failed. Recorded."),
    ("all three flags",
     _make_result(status="failed", preprocessing=True, api_failed=True, model_skip=True,
                  record_status="recorded",
                  handling_reason="PII screening could not be completed; human review required as a safeguard."),
     "PII preprocessing failed. Recorded."),
    # Malformed processing-flag values do not activate their message.
    ("preprocessing string False",
     _make_result(preprocessing="False", record_status="recorded"),
     "Classification complete. Recorded."),
    ("api string false",
     _make_result(api_failed="false", record_status="recorded"),
     "Classification complete. Recorded."),
    ("skip integer 1",
     _make_result(model_skip=1, record_status="recorded"),
     "Classification complete. Recorded."),
]

# The three new failure categories (spec section 4.1). build_status_text
# has no wording for any of them, so a failed record in one of these
# categories falls through to "Classification complete." KNOWN GUI
# DEGRADATION to be addressed by GUI remediation (Rev5), not correct
# behavior: the classification did not complete, it failed.
NEW_FAILURE_CASES = [
    ("model output invalid recorded",
     _make_result(status="failed", model_output_invalid=True, record_status="recorded",
                  handling_reason="The model response did not meet Vigil's requirements; human review required as the fail-closed handling."),
     "Classification complete. Recorded."),
    ("model output invalid record_failed",
     _make_result(status="failed", model_output_invalid=True, record_status="record_failed",
                  handling_reason="The model response did not meet Vigil's requirements; human review required as the fail-closed handling."),
     "Classification complete. Persistence not confirmed."),
    ("model output invalid missing status",
     _make_result(status="failed", model_output_invalid=True, record_status=None,
                  handling_reason="The model response did not meet Vigil's requirements; human review required as the fail-closed handling."),
     "Classification complete. Persistence unknown."),
    ("client not initialized recorded",
     _make_result(status="failed", client_not_initialized=True, record_status="recorded",
                  handling_reason="The AI client was not initialized; human review required as a safeguard."),
     "Classification complete. Recorded."),
    ("client not initialized record_failed",
     _make_result(status="failed", client_not_initialized=True, record_status="record_failed",
                  handling_reason="The AI client was not initialized; human review required as a safeguard."),
     "Classification complete. Persistence not confirmed."),
    ("client not initialized missing status",
     _make_result(status="failed", client_not_initialized=True, record_status=None,
                  handling_reason="The AI client was not initialized; human review required as a safeguard."),
     "Classification complete. Persistence unknown."),
    ("evaluator failed recorded",
     _make_result(status="failed", evaluator_failed=True, record_status="recorded",
                  handling_reason="The routing evaluator encountered an unexpected no-match condition; human review required as a safeguard."),
     "Classification complete. Recorded."),
    ("evaluator failed record_failed",
     _make_result(status="failed", evaluator_failed=True, record_status="record_failed",
                  handling_reason="The routing evaluator encountered an unexpected no-match condition; human review required as a safeguard."),
     "Classification complete. Persistence not confirmed."),
    ("evaluator failed missing status",
     _make_result(status="failed", evaluator_failed=True, record_status=None,
                  handling_reason="The routing evaluator encountered an unexpected no-match condition; human review required as a safeguard."),
     "Classification complete. Persistence unknown."),
]

# Routing-confirmation logic, kept from the earlier matrix. These shapes
# are synthetic: a failed record with a routing_decision contradicts the
# Rev11 persisted-record contract (the viewer reports it malformed), so
# they do not represent real Rev11-shaped results. They pin the
# build_status_text routing-confirmation branch itself, which is
# unchanged: a routing decision confirming human_agent adds the routing
# claim, a non-dictionary routing decision does not.
ROUTING_CONFIRMATION_CASES = [
    ("preprocessing confirmed recorded",
     _make_result(status="failed", preprocessing=True, record_status="recorded",
                  routing_decision={"route": "human_agent", "reason": "Test reason."},
                  handling_reason="PII screening could not be completed; human review required as a safeguard."),
     "PII preprocessing failed; routed to human review. Recorded."),
    ("preprocessing confirmed record_failed",
     _make_result(status="failed", preprocessing=True, record_status="record_failed",
                  routing_decision={"route": "human_agent", "reason": "Test reason."},
                  handling_reason="PII screening could not be completed; human review required as a safeguard."),
     "PII preprocessing failed; routed to human review. Persistence not confirmed."),
    ("preprocessing confirmed missing status",
     _make_result(status="failed", preprocessing=True, record_status=None,
                  routing_decision={"route": "human_agent", "reason": "Test reason."},
                  handling_reason="PII screening could not be completed; human review required as a safeguard."),
     "PII preprocessing failed; routed to human review. Persistence unknown."),
    ("api confirmed recorded",
     _make_result(status="failed", api_failed=True, record_status="recorded",
                  routing_decision={"route": "human_agent", "reason": "Test reason."},
                  handling_reason="The API call failed; human review required as the fail-closed handling."),
     "API call failed; ticket routed to human review. Recorded."),
    ("api confirmed record_failed",
     _make_result(status="failed", api_failed=True, record_status="record_failed",
                  routing_decision={"route": "human_agent", "reason": "Test reason."},
                  handling_reason="The API call failed; human review required as the fail-closed handling."),
     "API call failed; ticket routed to human review. Persistence not confirmed."),
    ("api confirmed missing status",
     _make_result(status="failed", api_failed=True, record_status=None,
                  routing_decision={"route": "human_agent", "reason": "Test reason."},
                  handling_reason="The API call failed; human review required as the fail-closed handling."),
     "API call failed; ticket routed to human review. Persistence unknown."),
    ("skip confirmed recorded",
     _make_result(status="skipped", model_skip=True, skip_reason="no_meaningful_text",
                  record_status="recorded",
                  routing_decision={"route": "human_agent", "reason": "Test reason."},
                  handling_reason="No meaningful text remained after PII redaction; human review required as the deterministic handling."),
     "No meaningful text to classify; routed to human review. Recorded."),
    ("skip confirmed record_failed",
     _make_result(status="skipped", model_skip=True, skip_reason="no_meaningful_text",
                  record_status="record_failed",
                  routing_decision={"route": "human_agent", "reason": "Test reason."},
                  handling_reason="No meaningful text remained after PII redaction; human review required as the deterministic handling."),
     "No meaningful text to classify; routed to human review. Persistence not confirmed."),
    ("skip confirmed missing status",
     _make_result(status="skipped", model_skip=True, skip_reason="no_meaningful_text",
                  record_status=None,
                  routing_decision={"route": "human_agent", "reason": "Test reason."},
                  handling_reason="No meaningful text remained after PII redaction; human review required as the deterministic handling."),
     "No meaningful text to classify; routed to human review. Persistence unknown."),
    ("preprocessing unconfirmed automated route",
     _make_result(status="failed", preprocessing=True, record_status="recorded",
                  routing_decision={"route": "automated_response", "reason": "Test reason."},
                  handling_reason="PII screening could not be completed; human review required as a safeguard."),
     "PII preprocessing failed. Recorded."),
    ("api unconfirmed automated route",
     _make_result(status="failed", api_failed=True, record_status="recorded",
                  routing_decision={"route": "automated_response", "reason": "Test reason."},
                  handling_reason="The API call failed; human review required as the fail-closed handling."),
     "API call failed. Recorded."),
]


@pytest.mark.parametrize("label,result,expected", CASES, ids=[c[0] for c in CASES])
def test_status_matrix(label, result, expected):
    """The status matrix on Rev11-shaped results: processing failures with routing_decision None, across each persistence state, plus overlaps and malformed values."""
    assert build_status_text(result) == expected


@pytest.mark.parametrize("label,result,expected", NEW_FAILURE_CASES, ids=[c[0] for c in NEW_FAILURE_CASES])
def test_status_new_failure_categories(label, result, expected):
    """The three new failure categories fall through to the success wording. KNOWN GUI DEGRADATION to be addressed by GUI remediation (Rev5), not correct behavior: each of these records failed, so "Classification complete." misstates the outcome."""
    assert build_status_text(result) == expected


def test_status_new_failure_categories_are_failures():
    """The pinned degradation is real: every new-category fixture is a failed record, yet the status text claims completion."""
    for label, result, expected in NEW_FAILURE_CASES:
        assert result["classification_status"] == "failed"
        assert expected.startswith("Classification complete.")


@pytest.mark.parametrize("label,result,expected", ROUTING_CONFIRMATION_CASES, ids=[c[0] for c in ROUTING_CONFIRMATION_CASES])
def test_status_routing_confirmation(label, result, expected):
    """The routing-confirmation branch is unchanged: a human_agent routing decision adds the routing claim, an automated_response routing decision does not. These fixtures are synthetic shapes, not valid persisted Rev11 records."""
    assert build_status_text(result) == expected


def test_status_never_claims_not_recorded():
    """No composed status uses the wording Not recorded, because a partial write may have occurred."""
    for label, result, expected in CASES + NEW_FAILURE_CASES + ROUTING_CONFIRMATION_CASES:
        assert "Not recorded" not in build_status_text(result)


def test_status_failed_record_never_claims_routing():
    """With a Rev11-shaped failed record (routing_decision None), the status text never claims the ticket was routed to human review."""
    for label, result, expected in CASES + NEW_FAILURE_CASES:
        if result["classification_status"] == "failed":
            assert "routed to human review" not in build_status_text(result)
