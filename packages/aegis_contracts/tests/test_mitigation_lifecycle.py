"""M7 contract tests for mitigation lifecycle graph, attempts and retries."""

from __future__ import annotations

import uuid

import pytest
from pydantic import ValidationError

from aegis_contracts import (
    ALLOWED_TRANSITIONS,
    TERMINAL_LIFECYCLE_STATES,
    AttemptResultRequest,
    MitigationAttemptOutcome,
    MitigationDecisionOutcome,
    MitigationFailureClass,
    MitigationLifecycleState,
    MitigationOperationCreate,
    MitigationRecoveryDecision,
    MitigationRecoveryObservedState,
    MitigationRetryMetadata,
    OperationReconcileRequest,
    allowed_next_states,
    is_legal_transition,
    validate_lifecycle_transition,
)


def test_every_lifecycle_state_has_an_explicit_transition_entry() -> None:
    assert set(ALLOWED_TRANSITIONS) == set(MitigationLifecycleState)
    assert len(MitigationLifecycleState) == 12
    for state in MitigationLifecycleState:
        allowed = ALLOWED_TRANSITIONS[state]
        assert isinstance(allowed, frozenset)
        for target in allowed:
            assert is_legal_transition(state, target)
            assert target in allowed_next_states(state)
    for terminal in (
        MitigationLifecycleState.SUCCEEDED,
        MitigationLifecycleState.REJECTED,
        MitigationLifecycleState.CANCELLED,
        MitigationLifecycleState.RECOVERED,
    ):
        assert terminal in TERMINAL_LIFECYCLE_STATES
        assert ALLOWED_TRANSITIONS[terminal] == frozenset()
        assert allowed_next_states(terminal) == frozenset()


def test_transition_graph_accepts_explicit_edges_and_rejects_every_other_pair() -> None:
    # Exhaustive matrix: every pair either validates or raises ValueError.
    for previous in MitigationLifecycleState:
        for target in MitigationLifecycleState:
            legal = target in ALLOWED_TRANSITIONS[previous]
            assert is_legal_transition(previous, target) is legal
            if legal:
                validate_lifecycle_transition(previous, target)
            else:
                with pytest.raises(ValueError, match="Illegal mitigation lifecycle"):
                    validate_lifecycle_transition(previous, target)
    # Initial state can only be REQUESTED.
    for target in MitigationLifecycleState:
        legal = target == MitigationLifecycleState.REQUESTED
        assert is_legal_transition(None, target) is legal
        if legal:
            validate_lifecycle_transition(None, target)
        else:
            with pytest.raises(ValueError):
                validate_lifecycle_transition(None, target)
    assert is_legal_transition("not-a-state", "ready") is False
    assert is_legal_transition("ready", "not-a-state") is False
    assert allowed_next_states("not-a-state") == frozenset()


def _operation_payload(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "action_id": str(uuid.uuid4()),
        "decision_id": str(uuid.uuid4()),
        "report_id": str(uuid.uuid4()),
        "threat_indicator": "203.0.113.77",
        "action_type": "simulated_block_ip",
        "policy_version": 1,
        "decision_outcome": "execute",
    }
    payload.update(overrides)
    return payload


def test_operation_create_requires_actionable_decision_and_valid_ip() -> None:
    parsed = MitigationOperationCreate.model_validate(_operation_payload())
    assert parsed.threat_indicator == "203.0.113.77"
    ipv6 = MitigationOperationCreate.model_validate(
        _operation_payload(threat_indicator="2001:0db8::0001")
    )
    assert ipv6.threat_indicator == "2001:db8::1"
    assert ipv6.action_type.value == "simulated_block_ip"

    with pytest.raises(ValidationError, match="NO_ACTION"):
        MitigationOperationCreate.model_validate(
            _operation_payload(
                decision_outcome=MitigationDecisionOutcome.NO_ACTION.value
            )
        )
    for bad in ("not-an-ip", "203.0.113.0/24", ""):
        with pytest.raises(ValidationError):
            MitigationOperationCreate.model_validate(
                _operation_payload(threat_indicator=bad)
            )
    with pytest.raises(ValidationError):
        MitigationOperationCreate.model_validate(_operation_payload(policy_version=0))
    with pytest.raises(ValidationError):
        MitigationOperationCreate.model_validate(_operation_payload(extra_field=1))


def test_attempt_result_and_reconcile_models_enforce_explicit_evidence() -> None:
    block_id = uuid.uuid4()
    ok = AttemptResultRequest(
        outcome=MitigationAttemptOutcome.SUCCEEDED, block_id=block_id
    )
    assert ok.failure_class is None and ok.failure_code is None
    with pytest.raises(ValidationError):
        AttemptResultRequest(outcome=MitigationAttemptOutcome.SUCCEEDED)
    with pytest.raises(ValidationError):
        AttemptResultRequest(
            outcome=MitigationAttemptOutcome.SUCCEEDED,
            block_id=block_id,
            failure_code="bad",
        )
    failed = AttemptResultRequest(
        outcome=MitigationAttemptOutcome.FAILED,
        failure_class=MitigationFailureClass.TRANSIENT,
        failure_code="simulated_timeout",
    )
    assert failed.block_id is None
    with pytest.raises(ValidationError):
        AttemptResultRequest(
            outcome=MitigationAttemptOutcome.FAILED,
            failure_class=MitigationFailureClass.TRANSIENT,
            failure_code="x",
            block_id=block_id,
        )
    with pytest.raises(ValidationError):
        AttemptResultRequest(
            outcome=MitigationAttemptOutcome.FAILED,
            failure_class=MitigationFailureClass.UNCERTAIN,
            failure_code="x",
        )
    with pytest.raises(ValidationError):
        AttemptResultRequest(
            outcome=MitigationAttemptOutcome.FAILED,
            failure_class=MitigationFailureClass.PERMANENT,
            failure_code="BADCASE",
        )
    uncertain = AttemptResultRequest(outcome=MitigationAttemptOutcome.UNCERTAIN)
    assert uncertain.failure_class is None
    with pytest.raises(ValidationError):
        AttemptResultRequest(
            outcome=MitigationAttemptOutcome.UNCERTAIN,
            failure_class=MitigationFailureClass.PERMANENT,
        )
    with pytest.raises(ValidationError):
        AttemptResultRequest(
            outcome=MitigationAttemptOutcome.UNCERTAIN, block_id=block_id
        )

    attempt_id = uuid.uuid4()
    reconcile_ok = OperationReconcileRequest(
        attempt_id=attempt_id,
        observed_state=MitigationRecoveryObservedState.SUCCEEDED,
        block_id=block_id,
    )
    assert reconcile_ok.block_id == block_id
    with pytest.raises(ValidationError):
        OperationReconcileRequest(
            attempt_id=attempt_id,
            observed_state=MitigationRecoveryObservedState.SUCCEEDED,
        )
    for state in (
        MitigationRecoveryObservedState.NOT_EXECUTED,
        MitigationRecoveryObservedState.UNCERTAIN,
    ):
        with pytest.raises(ValidationError):
            OperationReconcileRequest(
                attempt_id=attempt_id, observed_state=state, block_id=block_id
            )
    with pytest.raises(ValidationError):
        OperationReconcileRequest(
            attempt_id=attempt_id,
            observed_state=MitigationRecoveryObservedState.FAILED,
            failure_class=MitigationFailureClass.UNCERTAIN,
            failure_code="x",
        )
    with pytest.raises(ValidationError):
        OperationReconcileRequest(
            attempt_id=attempt_id,
            observed_state=MitigationRecoveryObservedState.FAILED,
            failure_class=MitigationFailureClass.PERMANENT,
        )


def test_retry_metadata_and_recovery_decisions_are_strict() -> None:
    retry = MitigationRetryMetadata(
        attempt_count=1,
        max_attempts=3,
        retry_eligible=True,
        backoff_seconds=5,
        last_failure_class=MitigationFailureClass.TRANSIENT,
        last_failure_code="simulated_transient_failure",
    )
    assert retry.attempt_count == 1
    with pytest.raises(ValidationError):
        MitigationRetryMetadata(attempt_count=-1, max_attempts=3)
    with pytest.raises(ValidationError):
        MitigationRetryMetadata(attempt_count=0, max_attempts=0)
    with pytest.raises(ValidationError):
        MitigationRetryMetadata(attempt_count=0, max_attempts=3, extra="x")
    assert {decision.value for decision in MitigationRecoveryDecision} == {
        "confirm_succeeded",
        "requeue",
        "mark_failed",
        "cancel",
    }
