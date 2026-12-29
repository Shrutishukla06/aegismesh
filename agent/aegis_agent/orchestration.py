"""M7 agent-side central mitigation operation orchestration.

The backend is the lifecycle/retry authority; the agent remains the only
executor of the local *simulated* block write.  This module registers validated
local actions as backend operations, claims explicit execution attempts, reports
results only after local persistence, and safely reconciles interrupted work.
Nothing here performs a real OS, firewall, subprocess or network modification.
"""

from __future__ import annotations

import os
import re
from typing import Any
from uuid import UUID, uuid4

from aegis_agent.client import (
    BackendClient,
    BackendHTTPError,
    BackendProtocolError,
    TransientBackendError,
)
from aegis_agent.identity import AgentIdentity
from aegis_agent.intel import IntelStore
from aegis_agent.mitigation import (
    MitigationError,
    MitigationStore,
    execution_block_reason,
)
from aegis_contracts import (
    AttemptResultRequest,
    MitigationAttemptOutcome,
    MitigationFailureClass,
    MitigationLifecycleState,
    MitigationOperationCreate,
    MitigationOperationDetail,
    MitigationOperationRecord,
    MitigationRecoveryObservedState,
    OperationClaimRequest,
    OperationReconcileRequest,
    PolicySnapshot,
)

_RECORD_FIELDS = frozenset(MitigationOperationRecord.model_fields)
_FAILURE_CODE_PATTERN = re.compile(r"^[a-z][a-z0-9_.-]*$")
_POLICY_DENIAL_REASONS = frozenset(
    {"stale_policy", "kill_switch", "mode_off", "allowlisted"}
)
_CLAIMMABLE_STATES = frozenset(
    {
        MitigationLifecycleState.AWAITING_APPROVAL.value,
        MitigationLifecycleState.APPROVED.value,
        MitigationLifecycleState.READY.value,
        MitigationLifecycleState.FAILED.value,
    }
)
_OUTCOME_ATTEMPT_STATUSES = frozenset({"succeeded", "failed", "uncertain"})


def _operation_dict(record: MitigationOperationRecord | MitigationOperationDetail) -> dict[str, Any]:
    if isinstance(record, MitigationOperationDetail):
        return record.model_dump(mode="json", include=set(_RECORD_FIELDS))
    return record.model_dump(mode="json")


def _state_value(record: MitigationOperationRecord | MitigationOperationDetail) -> str:
    state = record.state
    return state.value if hasattr(state, "value") else str(state)


def _upsert_link(
    store: MitigationStore,
    record: MitigationOperationRecord | MitigationOperationDetail,
    *,
    identity: AgentIdentity,
    reason: str,
    actor_type: str = "node",
) -> None:
    store.upsert_operation_link(
        _operation_dict(record),
        transition_reason=reason,
        actor_type=actor_type,
        actor_id=str(identity.node_id),
    )


def _mirror_attempts(
    store: MitigationStore,
    action_id: str,
    detail: MitigationOperationDetail,
) -> None:
    for attempt in detail.attempts:
        store.adopt_backend_attempt(
            attempt_id=str(attempt.attempt_id),
            action_id=action_id,
            node_id=str(attempt.node_id),
            attempt_number=int(attempt.attempt_number),
            status=(
                attempt.status.value
                if hasattr(attempt.status, "value")
                else str(attempt.status)
            ),
            claimed_at=attempt.claimed_at,
            failure_class=(
                attempt.failure_class.value
                if attempt.failure_class is not None
                and hasattr(attempt.failure_class, "value")
                else (str(attempt.failure_class) if attempt.failure_class else None)
            ),
            failure_code=attempt.failure_code,
            block_id=str(attempt.block_id) if attempt.block_id is not None else None,
            details=dict(attempt.details or {}),
            reported=attempt.reported_at is not None,
            synced_at=attempt.reported_at,
        )


def _simulated_failure() -> tuple[str | None, str | None]:
    raw_class = os.environ.get("AEGIS_SIMULATED_FAILURE_CLASS", "").strip().lower()
    raw_code = os.environ.get("AEGIS_SIMULATED_FAILURE_CODE", "").strip()
    if not raw_class:
        return None, None
    if raw_class not in ("transient", "permanent", "uncertain"):
        raise MitigationError(
            "AEGIS_SIMULATED_FAILURE_CLASS must be transient, permanent or uncertain."
        )
    code = raw_code or f"simulated_{raw_class}_failure"
    if len(code) > 64 or not _FAILURE_CODE_PATTERN.match(code):
        raise MitigationError(
            "AEGIS_SIMULATED_FAILURE_CODE must match ^[a-z][a-z0-9_.-]*$ and be <= 64 chars."
        )
    return raw_class, code


def _observe_local(
    store: MitigationStore, action_id: str, attempt_id: str
) -> tuple[str, str | None, str | None, str | None]:
    """Derive the agent's concrete local observation for an operation.

    Local simulated block and attempt rows are written atomically, so a missing
    block without a recorded failure is safe evidence that the interrupted
    attempt did not execute locally.
    """

    block = store.get_block_for_action(action_id)
    if block is not None:
        return "succeeded", str(block["block_id"]), None, None
    attempt = store.get_local_attempt(attempt_id)
    if attempt is not None and attempt["status"] == "failed":
        failure_class = attempt.get("failure_class")
        if failure_class not in ("transient", "permanent"):
            failure_class = "permanent"
        failure_code = attempt.get("failure_code") or "observed_failed"
        return "failed", None, str(failure_class), str(failure_code)
    return "not_executed", None, None, None


def _reconcile_request(
    attempt_id: str,
    observed: tuple[str, str | None, str | None, str | None],
) -> OperationReconcileRequest:
    observed_state, block_id, failure_class, failure_code = observed
    kwargs: dict[str, Any] = {
        "attempt_id": UUID(attempt_id),
        "observed_state": MitigationRecoveryObservedState(observed_state),
        "details": {"source": "agent_reconciliation"},
    }
    if block_id is not None:
        kwargs["block_id"] = UUID(block_id)
    if failure_class is not None:
        kwargs["failure_class"] = MitigationFailureClass(failure_class)
    if failure_code is not None:
        kwargs["failure_code"] = failure_code
    return OperationReconcileRequest(**kwargs)


def _report_local_attempt(
    identity: AgentIdentity,
    store: MitigationStore,
    client: BackendClient,
    counters: dict[str, Any],
    action_id: str,
    attempt: dict[str, Any],
) -> None:
    attempt_id = str(attempt["attempt_id"])
    status = str(attempt["status"])
    details = dict(attempt.get("details") or {})
    if status == "succeeded":
        block_id = attempt.get("block_id")
        if not block_id:
            raise MitigationError("Local succeeded attempt is missing its block_id.")
        payload = AttemptResultRequest(
            outcome=MitigationAttemptOutcome.SUCCEEDED,
            block_id=UUID(str(block_id)),
            details=details,
        )
    elif status == "failed":
        failure_class = attempt.get("failure_class")
        if failure_class not in ("transient", "permanent"):
            failure_class = "permanent"
        failure_code = attempt.get("failure_code") or "simulated_failure"
        payload = AttemptResultRequest(
            outcome=MitigationAttemptOutcome.FAILED,
            failure_class=MitigationFailureClass(failure_class),
            failure_code=str(failure_code),
            details=details,
        )
    elif status == "uncertain":
        payload = AttemptResultRequest(
            outcome=MitigationAttemptOutcome.UNCERTAIN,
            failure_class=MitigationFailureClass.UNCERTAIN,
            failure_code=str(attempt.get("failure_code") or "simulated_uncertain_failure"),
            details=details,
        )
    else:
        raise MitigationError(f"Unsupported local attempt result status: {status!r}")

    response = client.report_attempt_result(action_id, attempt_id, payload)
    store.mark_local_attempt_report_synced(attempt_id)
    _upsert_link(
        store,
        response.operation,
        identity=identity,
        reason="attempt_result_reported",
    )
    if not response.duplicate:
        counters["results_reported"] = int(counters.get("results_reported", 0)) + 1


def _settle_terminal_attempts(
    store: MitigationStore,
    action_id: str,
    operation: MitigationOperationRecord,
    state: str,
) -> None:
    """Mark already-resolved local attempt results as backend-synchronized."""

    for attempt in store.list_local_attempts(action_id=action_id):
        if attempt.get("report_synced"):
            continue
        status = str(attempt["status"])
        if status not in _OUTCOME_ATTEMPT_STATUSES:
            continue
        if state == MitigationLifecycleState.SUCCEEDED.value and status == "succeeded":
            store.mark_local_attempt_report_synced(str(attempt["attempt_id"]))
        elif state == MitigationLifecycleState.RECOVERED.value:
            observed_block = (
                str(operation.observed_block_id)
                if operation.observed_block_id is not None
                else None
            )
            local_block = attempt.get("block_id")
            if status == "succeeded" and observed_block == (
                None if local_block is None else str(local_block)
            ):
                store.mark_local_attempt_report_synced(str(attempt["attempt_id"]))
        elif state == MitigationLifecycleState.FAILED.value and status == "failed":
            retry = operation.retry
            last_class = (
                retry.last_failure_class.value
                if retry.last_failure_class is not None
                and hasattr(retry.last_failure_class, "value")
                else (str(retry.last_failure_class) if retry.last_failure_class else None)
            )
            last_code = retry.last_failure_code
            if (
                (last_class is None or last_class == attempt.get("failure_class"))
                and (last_code is None or last_code == attempt.get("failure_code"))
            ):
                store.mark_local_attempt_report_synced(str(attempt["attempt_id"]))


def _process_executing(
    identity: AgentIdentity,
    store: MitigationStore,
    client: BackendClient,
    counters: dict[str, Any],
    action_id: str,
) -> None:
    detail = client.get_operation(action_id)
    _upsert_link(store, detail, identity=identity, reason="operation_state_synced")
    _mirror_attempts(store, action_id, detail)
    attempt_id = (
        str(detail.current_attempt_id)
        if detail.current_attempt_id is not None
        else None
    )
    if attempt_id is None:
        return
    local_attempt = store.get_local_attempt(attempt_id)
    if (
        local_attempt is not None
        and local_attempt["status"] in _OUTCOME_ATTEMPT_STATUSES
        and not local_attempt["report_synced"]
    ):
        _report_local_attempt(
            identity, store, client, counters, action_id, local_attempt
        )
        return
    observed = _observe_local(store, action_id, attempt_id)
    response = client.reconcile_operation(
        action_id, _reconcile_request(attempt_id, observed)
    )
    _upsert_link(
        store,
        response.operation,
        identity=identity,
        reason="agent_reconciled",
    )
    store.update_local_attempt_from_reconcile(
        attempt_id,
        observed_state=observed[0],
        block_id=observed[1],
        failure_class=observed[2],
        failure_code=observed[3],
    )
    if not response.duplicate:
        counters["reconciled"] = int(counters.get("reconciled", 0)) + 1


def _process_recovery_required(
    identity: AgentIdentity,
    store: MitigationStore,
    client: BackendClient,
    counters: dict[str, Any],
    action_id: str,
) -> None:
    detail = client.get_operation(action_id)
    _upsert_link(store, detail, identity=identity, reason="operation_state_synced")
    _mirror_attempts(store, action_id, detail)
    attempt_id: str | None = None
    for candidate in (
        detail.observed_attempt_id,
        detail.current_attempt_id,
        detail.attempts[-1].attempt_id if detail.attempts else None,
    ):
        if candidate is not None:
            attempt_id = str(candidate)
            break
    if attempt_id is None:
        return
    local_attempt = store.get_local_attempt(attempt_id)
    if (
        local_attempt is not None
        and local_attempt["status"] in _OUTCOME_ATTEMPT_STATUSES
        and not local_attempt["report_synced"]
    ):
        _report_local_attempt(
            identity, store, client, counters, action_id, local_attempt
        )
        return
    observed = _observe_local(store, action_id, attempt_id)
    response = client.reconcile_operation(
        action_id, _reconcile_request(attempt_id, observed)
    )
    _upsert_link(
        store,
        response.operation,
        identity=identity,
        reason="agent_reconciled",
    )
    store.update_local_attempt_from_reconcile(
        attempt_id,
        observed_state=observed[0],
        block_id=observed[1],
        failure_class=observed[2],
        failure_code=observed[3],
    )
    if not response.duplicate:
        counters["reconciled"] = int(counters.get("reconciled", 0)) + 1


def _claim_and_execute(
    identity: AgentIdentity,
    store: MitigationStore,
    client: BackendClient,
    intel_store: IntelStore,
    snapshot: PolicySnapshot,
    counters: dict[str, Any],
    action: dict[str, Any],
) -> None:
    action_id = str(action["action_id"])
    attempt_id = str(uuid4())
    store.prepare_local_attempt(action_id, attempt_id, node_id=identity.node_id)
    try:
        claim = client.claim_operation(
            action_id,
            OperationClaimRequest(
                attempt_id=UUID(attempt_id),
                policy_version=snapshot.version,
            ),
        )
    except BaseException:
        # A transport error after the request may still have reached the backend;
        # the next cycle detects any EXECUTING operation from backend state and
        # reconciles it rather than blindly re-executing.
        store.discard_local_attempt(attempt_id)
        raise
    if not claim.claim_granted:
        store.discard_local_attempt(attempt_id)
        store.upsert_operation_link(
            _operation_dict(claim.operation),
            transition_reason="claim_denied",
            actor_type="system",
            actor_id="claim_gate",
        )
        if claim.reason_code in _POLICY_DENIAL_REASONS:
            if store.record_blocked_execution_once(
                action_id,
                reason_code=claim.reason_code,
                policy_version=snapshot.version,
            ):
                counters["blocked"] = int(counters.get("blocked", 0)) + 1
        if _state_value(claim.operation) == MitigationLifecycleState.CANCELLED.value:
            current = store.get_action(action_id)
            if current is not None and current["status"] in (
                "pending_approval",
                "approved",
            ):
                if store.mark_action_cancelled(
                    action_id,
                    reason="operator_cancelled",
                    operation_state=MitigationLifecycleState.CANCELLED.value,
                ):
                    counters["cancelled"] = int(counters.get("cancelled", 0)) + 1
        return

    attempt = claim.attempt
    if attempt is None:
        raise MitigationError("Backend granted an operation claim without an attempt.")
    store.mark_local_attempt_claimed(
        attempt_id,
        attempt_number=int(attempt.attempt_number),
        claimed_at=attempt.claimed_at,
    )
    store.upsert_operation_link(
        _operation_dict(claim.operation),
        transition_reason="attempt_claimed",
        actor_type="node",
        actor_id=str(identity.node_id),
    )
    counters["attempts_claimed"] = int(counters.get("attempts_claimed", 0)) + 1

    failure_class, failure_code = _simulated_failure()
    if failure_class in ("transient", "permanent"):
        store.record_local_attempt_failure(
            action_id,
            attempt_id,
            failure_class=str(failure_class),
            failure_code=str(failure_code),
        )
    elif failure_class == "uncertain":
        store.execute_local_attempt(
            action_id,
            attempt_id,
            policy_version=snapshot.version,
            outcome_status="uncertain",
            failure_code=str(failure_code),
        )
    else:
        _block, created = store.execute_local_attempt(
            action_id,
            attempt_id,
            policy_version=snapshot.version,
            outcome_status="succeeded",
        )
        if created:
            counters["executed"] = int(counters.get("executed", 0)) + 1
            counters["simulated_blocks_created"] = (
                int(counters.get("simulated_blocks_created", 0)) + 1
            )

    local_attempt = store.get_local_attempt(attempt_id)
    if local_attempt is None:
        raise MitigationError("Local attempt journal row disappeared after execution.")
    _report_local_attempt(
        identity, store, client, counters, action_id, local_attempt
    )


def _orchestrate(
    identity: AgentIdentity,
    store: MitigationStore,
    intel_store: IntelStore,
    client: BackendClient,
    snapshot: PolicySnapshot,
    counters: dict[str, Any],
) -> None:
    actions = {str(action["action_id"]): action for action in store.list_actions()}
    backend_operations = {
        str(record.action_id): record for record in client.list_operations(limit=500)
    }
    counters["operations_synced"] = len(backend_operations)

    # Register every actionable local action idempotently.  Pending approvals
    # are tracked centrally but never claimed until local approval verification
    # has moved the action to ``approved``.
    for action_id in sorted(actions):
        action = actions[action_id]
        if action["status"] not in ("pending_approval", "approved"):
            continue
        if action_id in backend_operations:
            continue
        decision = store.get_decision_by_id(str(action["decision_id"]))
        if decision is None:
            raise MitigationError(
                "Local mitigation action has no durable policy decision; refusing."
            )
        outcome = str(decision["outcome"])
        if outcome == "no_action":
            raise MitigationError(
                "A NO_ACTION decision must never register a mitigation operation."
            )
        payload = MitigationOperationCreate(
            action_id=UUID(action_id),
            decision_id=UUID(str(action["decision_id"])),
            report_id=UUID(str(action["report_id"])),
            threat_indicator=str(action["threat_indicator"]),
            action_type=str(action["action_type"]),
            policy_version=int(action["policy_version"]),
            decision_outcome=outcome,
        )
        response = client.create_operation(payload)
        _upsert_link(
            store,
            response.operation,
            identity=identity,
            reason="operation_registered",
            actor_type="system",
        )
        backend_operations[action_id] = response.operation
        if not response.duplicate:
            counters["operations_registered"] = (
                int(counters.get("operations_registered", 0)) + 1
            )

    for action_id in sorted(actions):
        action = actions[action_id]
        operation = backend_operations.get(action_id)
        if operation is None:
            continue
        _upsert_link(
            store,
            operation,
            identity=identity,
            reason="operation_state_synced",
            actor_type="system",
        )
        state = _state_value(operation)
        if state == MitigationLifecycleState.CANCELLED.value:
            current = store.get_action(action_id)
            if current is not None and current["status"] in (
                "pending_approval",
                "approved",
            ):
                if store.mark_action_cancelled(
                    action_id,
                    reason="operator_cancelled",
                    operation_state=state,
                ):
                    counters["cancelled"] = int(counters.get("cancelled", 0)) + 1
            _settle_terminal_attempts(store, action_id, operation, state)
            continue
        if state == MitigationLifecycleState.REJECTED.value:
            _settle_terminal_attempts(store, action_id, operation, state)
            continue
        if state in (
            MitigationLifecycleState.SUCCEEDED.value,
            MitigationLifecycleState.RECOVERED.value,
        ):
            _settle_terminal_attempts(store, action_id, operation, state)
            continue
        if state == MitigationLifecycleState.EXECUTING.value:
            _process_executing(identity, store, client, counters, action_id)
            continue
        if state == MitigationLifecycleState.RECOVERY_REQUIRED.value:
            _process_recovery_required(identity, store, client, counters, action_id)
            continue
        if state == MitigationLifecycleState.FAILED.value:
            _settle_terminal_attempts(store, action_id, operation, state)

        # Never claim/execute unless the fresh local policy, re-verified stored
        # report and local approval verification all currently permit it.
        if action["status"] != "approved":
            continue
        if state not in _CLAIMMABLE_STATES:
            continue
        blocked_reason = execution_block_reason(action, intel_store, snapshot)
        if blocked_reason is not None:
            if store.record_blocked_execution_once(
                action_id,
                reason_code=blocked_reason,
                policy_version=snapshot.version,
            ):
                counters["blocked"] = int(counters.get("blocked", 0)) + 1
            continue
        _claim_and_execute(
            identity,
            store,
            client,
            intel_store,
            snapshot,
            counters,
            action,
        )


def orchestrate_mitigation_operations(
    identity: AgentIdentity,
    store: MitigationStore,
    intel_store: IntelStore,
    client: BackendClient,
    snapshot: PolicySnapshot,
) -> dict[str, Any]:
    """Run one best-effort operation orchestration pass.

    Backend transport/protocol failures are reported in ``sync_error`` so the
    cycle still uploads audit events and the CLI can map deferred failures to
    stable exit codes.  Local integrity errors propagate fail-closed.
    """

    counters: dict[str, Any] = {
        "operations_registered": 0,
        "operations_synced": 0,
        "attempts_claimed": 0,
        "results_reported": 0,
        "reconciled": 0,
        "cancelled": 0,
        "executed": 0,
        "simulated_blocks_created": 0,
        "blocked": 0,
        "sync_error": None,
        "sync_error_type": None,
    }
    try:
        _orchestrate(identity, store, intel_store, client, snapshot, counters)
    except (TransientBackendError, BackendHTTPError, BackendProtocolError) as exc:
        counters["sync_error_type"] = type(exc).__name__
        counters["sync_error"] = f"{type(exc).__name__}: {exc}"
    return counters
