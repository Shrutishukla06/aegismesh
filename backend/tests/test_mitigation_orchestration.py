"""M7 backend tests for orchestration lifecycle, retries, recovery and migrations."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from aegis_backend.config import Settings
from aegis_backend.db import (
    DEFAULT_MIGRATIONS,
    Migration,
    applied_migration_versions,
    create_db_engine,
    run_migrations,
)
from aegis_backend.errors import APIError
from aegis_backend.main import create_app
from aegis_backend.models import (
    Event,
    MitigationApproval,
    MitigationAuditEvent,
    MitigationOperation,
    Node,
)
from aegis_backend.services.orchestration import (
    apply_recovery_decision,
    cancel_operation,
    claim_operation,
    create_operation,
    expire_stale_executing_operations,
    report_attempt_result,
    retry_operation,
)
from aegis_contracts import (
    AttemptResultRequest,
    MitigationAttemptOutcome,
    MitigationFailureClass,
    MitigationOperationCreate,
    MitigationRecoveryDecision,
    OperationClaimRequest,
    OperationReconcileRequest,
    RecoveryDecisionRequest,
    encode_public_key,
    generate_ed25519_private_key,
    public_key_fingerprint,
)

OPERATOR_TOKEN = "test-operator-token"


def _operator_headers(token: str = OPERATOR_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _auth(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}


def _register(client: TestClient, seeded, name: str) -> dict[str, str]:
    private_key = generate_ed25519_private_key()
    public_key = encode_public_key(private_key.public_key())
    response = client.post(
        "/api/v1/agent/register",
        headers=_auth(str(seeded[name]["api_key"])),
        json={
            "public_key": public_key,
            "hostname": "test-host",
            "platform": "test-os",
            "agent_version": "0.1.0",
        },
    )
    assert response.status_code == 200, response.text
    return _auth(str(seeded[name]["api_key"]))


def _op_payload(
    indicator: str = "203.0.113.88",
    *,
    decision_outcome: str = "execute",
    **overrides: object,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "action_id": str(uuid.uuid4()),
        "decision_id": str(uuid.uuid4()),
        "report_id": str(uuid.uuid4()),
        "threat_indicator": indicator,
        "action_type": "simulated_block_ip",
        "policy_version": 1,
        "decision_outcome": decision_outcome,
    }
    payload.update(overrides)
    return payload


def _create_op(client: TestClient, headers, payload) -> dict:
    response = client.post(
        "/api/v1/agent/mitigation/operations", headers=headers, json=payload
    )
    assert response.status_code in (200, 201), response.text
    return response.json()


def _claim(
    client: TestClient,
    headers,
    action_id: str,
    attempt_id: str,
    policy_version: int = 1,
):
    return client.post(
        f"/api/v1/agent/mitigation/operations/{action_id}/claim",
        headers=headers,
        json={"attempt_id": attempt_id, "policy_version": policy_version},
    )


def _report(
    client: TestClient,
    headers,
    action_id: str,
    attempt_id: str,
    body: dict[str, object],
):
    return client.post(
        f"/api/v1/agent/mitigation/operations/{action_id}/attempts/{attempt_id}/result",
        headers=headers,
        json=body,
    )


def _reconcile(
    client: TestClient,
    headers,
    action_id: str,
    body: dict[str, object],
):
    return client.post(
        f"/api/v1/agent/mitigation/operations/{action_id}/reconcile",
        headers=headers,
        json=body,
    )


def _approval_request(action_id: str, payload: dict[str, object]) -> dict[str, object]:
    return {
        "action_id": action_id,
        "decision_id": payload["decision_id"],
        "report_id": payload["report_id"],
        "threat_indicator": payload["threat_indicator"],
        "action_type": "simulated_block_ip",
        "policy_version": payload["policy_version"],
    }


def _node(session, node_id: str) -> Node:
    return session.get(Node, uuid.UUID(node_id))


def test_operation_registration_is_validated_idempotent_and_audited(
    client: TestClient, seeded
) -> None:
    headers_a = _register(client, seeded, "node-a")
    headers_b = _register(client, seeded, "node-b")

    payload = _op_payload("203.0.113.10")
    created = _create_op(client, headers_a, payload)
    assert created["duplicate"] is False
    op = created["operation"]
    assert op["state"] == "ready"
    assert op["approval_required"] is False
    assert op["retry"]["attempt_count"] == 0
    assert op["retry"]["max_attempts"] == 3
    action_id = payload["action_id"]

    detail = client.get(
        f"/api/v1/agent/mitigation/operations/{action_id}", headers=headers_a
    )
    assert detail.status_code == 200, detail.text
    body = detail.json()
    assert [t["new_state"] for t in body["transitions"]] == [
        "requested",
        "policy_validation",
        "ready",
    ]
    assert body["attempts"] == []
    assert body["permitted_recovery_actions"] == []

    replay = client.post(
        "/api/v1/agent/mitigation/operations", headers=headers_a, json=payload
    )
    assert replay.status_code == 200
    assert replay.json()["duplicate"] is True
    assert replay.json()["operation"]["state"] == "ready"
    # Replay must not add duplicate lifecycle transitions.
    again = client.get(
        f"/api/v1/agent/mitigation/operations/{action_id}", headers=headers_a
    ).json()
    assert len(again["transitions"]) == 3

    conflict = client.post(
        "/api/v1/agent/mitigation/operations",
        headers=headers_a,
        json={**payload, "threat_indicator": "203.0.113.11"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "operation_conflict"

    duplicate_indicator = client.post(
        "/api/v1/agent/mitigation/operations",
        headers=headers_a,
        json=_op_payload("203.0.113.10"),
    )
    assert duplicate_indicator.status_code == 409
    assert duplicate_indicator.json()["error"]["code"] == "operation_duplicate_indicator"

    no_action = client.post(
        "/api/v1/agent/mitigation/operations",
        headers=headers_a,
        json=_op_payload("203.0.113.12", decision_outcome="no_action"),
    )
    assert no_action.status_code == 422

    bad_ip = client.post(
        "/api/v1/agent/mitigation/operations",
        headers=headers_a,
        json=_op_payload("not-an-ip"),
    )
    assert bad_ip.status_code == 422

    # Same indicator on another node is an independent operation.
    other = _create_op(client, headers_b, _op_payload("203.0.113.10"))
    assert other["operation"]["node_name"] == "node-b"
    assert other["operation"]["state"] == "ready"

    # Every lifecycle transition is mirrored to the general audit event stream.
    with client.app.state.session_factory() as session:
        rows = list(
            session.scalars(
                select(Event).where(Event.action == "mitigation.lifecycle_transition")
            )
        )
    assert len(rows) >= 6
    for event in rows:
        assert "previous_state" in event.details
        assert "new_state" in event.details
        assert "reason_code" in event.details


def test_approval_operation_sync_and_claim_policy_gates(
    client: TestClient, seeded
) -> None:
    headers = _register(client, seeded, "node-a")
    payload = _op_payload("203.0.113.88", decision_outcome="approval_required")
    action_id = str(payload["action_id"])

    approval = client.post(
        "/api/v1/agent/mitigation/approval-requests",
        headers=headers,
        json=_approval_request(action_id, payload),
    )
    assert approval.status_code == 201, approval.text
    created = _create_op(client, headers, payload)["operation"]
    assert created["state"] == "awaiting_approval"
    assert created["approval_required"] is True

    pending_claim = _claim(client, headers, action_id, str(uuid.uuid4()))
    assert pending_claim.status_code == 200
    assert pending_claim.json()["claim_granted"] is False
    assert pending_claim.json()["reason_code"] == "approval_pending"

    decision = client.post(
        f"/api/v1/operator/mitigation/approvals/{action_id}/decision",
        headers=_operator_headers(),
        json={"decision": "approve", "reason": "verified"},
    )
    assert decision.status_code == 200, decision.text
    detail = client.get(
        f"/api/v1/operator/mitigation/operations/{action_id}",
        headers=_operator_headers(),
    ).json()
    assert detail["state"] == "approved"
    assert detail["transitions"][-1]["reason_code"] == "approval_approved"

    # Policy version increments invalidate stale agent policy snapshots.
    update = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={
            "expected_version": 1,
            "mode": "auto",
            "allowlist": ["203.0.113.88"],
        },
    )
    assert update.status_code == 200, update.text
    stale = _claim(client, headers, action_id, str(uuid.uuid4()), policy_version=1)
    assert stale.json()["claim_granted"] is False
    assert stale.json()["reason_code"] == "stale_policy"

    allowlisted = _claim(client, headers, action_id, str(uuid.uuid4()), policy_version=2)
    assert allowlisted.json()["claim_granted"] is False
    assert allowlisted.json()["reason_code"] == "allowlisted"

    update = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={"expected_version": 2, "allowlist": [], "mode": "off"},
    )
    assert update.status_code == 200, update.text
    mode_off = _claim(client, headers, action_id, str(uuid.uuid4()), policy_version=3)
    assert mode_off.json()["claim_granted"] is False
    assert mode_off.json()["reason_code"] == "mode_off"

    update = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={"expected_version": 3, "mode": "auto"},
    )
    assert update.status_code == 200, update.text
    kill = client.post(
        "/api/v1/operator/nodes/node-a/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": 4, "enabled": True},
    )
    assert kill.status_code == 200, kill.text
    killed = _claim(client, headers, action_id, str(uuid.uuid4()), policy_version=5)
    assert killed.json()["claim_granted"] is False
    assert killed.json()["reason_code"] == "kill_switch"
    assert killed.json()["operation"]["state"] == "approved"

    kill_off = client.post(
        "/api/v1/operator/nodes/node-a/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": 5, "enabled": False},
    )
    assert kill_off.status_code == 200, kill_off.text

    attempt_id = str(uuid.uuid4())
    granted = _claim(client, headers, action_id, attempt_id, policy_version=6)
    assert granted.status_code == 200, granted.text
    granted_body = granted.json()
    assert granted_body["claim_granted"] is True
    assert granted_body["reason_code"] == "claimed"
    assert granted_body["operation"]["state"] == "executing"
    assert granted_body["attempt"]["attempt_id"] == attempt_id
    assert granted_body["attempt"]["attempt_number"] == 1
    assert granted_body["attempt"]["status"] == "claimed"

    replay = _claim(client, headers, action_id, attempt_id, policy_version=6)
    assert replay.json()["claim_granted"] is True
    assert replay.json()["reason_code"] == "already_claimed"

    duplicate_active = _claim(client, headers, action_id, str(uuid.uuid4()), policy_version=6)
    assert duplicate_active.json()["claim_granted"] is False
    assert duplicate_active.json()["reason_code"] == "operation_executing"

    block_id = str(uuid.uuid4())
    report_payload = {
        "outcome": "succeeded",
        "block_id": block_id,
        "details": {"simulated": True},
    }
    reported = _report(client, headers, action_id, attempt_id, report_payload)
    assert reported.status_code == 200, reported.text
    assert reported.json()["duplicate"] is False
    assert reported.json()["operation"]["state"] == "succeeded"
    assert reported.json()["operation"]["result_outcome"] == "succeeded"

    replay_report = _report(client, headers, action_id, attempt_id, report_payload)
    assert replay_report.status_code == 200
    assert replay_report.json()["duplicate"] is True
    conflicting_report = _report(
        client,
        headers,
        action_id,
        attempt_id,
        {"outcome": "succeeded", "block_id": str(uuid.uuid4()), "details": {"simulated": True}},
    )
    assert conflicting_report.status_code == 409
    assert conflicting_report.json()["error"]["code"] == "attempt_result_conflict"

    after_success = _claim(client, headers, action_id, str(uuid.uuid4()), policy_version=6)
    assert after_success.json()["claim_granted"] is False
    assert after_success.json()["reason_code"] == "already_succeeded"


def test_approval_rejected_operation_lifecycle_and_missing_approval(
    client: TestClient, seeded
) -> None:
    headers = _register(client, seeded, "node-a")

    # Approval-required operation without any approval row stays awaiting.
    unbacked = _op_payload("203.0.113.90", decision_outcome="approval_required")
    created = _create_op(client, headers, unbacked)["operation"]
    assert created["state"] == "awaiting_approval"
    claim = _claim(client, headers, str(unbacked["action_id"]), str(uuid.uuid4()))
    assert claim.json()["claim_granted"] is False
    assert claim.json()["reason_code"] == "approval_pending"

    # Rejected approval synchronizes and closes the operation.
    rejected = _op_payload("203.0.113.91", decision_outcome="approval_required")
    action_id = str(rejected["action_id"])
    resp = client.post(
        "/api/v1/agent/mitigation/approval-requests",
        headers=headers,
        json=_approval_request(action_id, rejected),
    )
    assert resp.status_code == 201, resp.text
    assert _create_op(client, headers, rejected)["operation"]["state"] == "awaiting_approval"
    decision = client.post(
        f"/api/v1/operator/mitigation/approvals/{action_id}/decision",
        headers=_operator_headers(),
        json={"decision": "reject", "reason": "false positive"},
    )
    assert decision.status_code == 200, decision.text
    detail = client.get(
        f"/api/v1/operator/mitigation/operations/{action_id}",
        headers=_operator_headers(),
    ).json()
    assert detail["state"] == "rejected"
    assert detail["transitions"][-1]["reason_code"] == "approval_rejected"
    denied = _claim(client, headers, action_id, str(uuid.uuid4()))
    assert denied.json()["claim_granted"] is False
    assert denied.json()["reason_code"] == "operation_rejected"
    assert denied.json()["operation"]["state"] == "rejected"
    cancelling = client.post(
        f"/api/v1/operator/mitigation/operations/{action_id}/cancel",
        headers=_operator_headers(),
        json={"reason": "too late"},
    )
    assert cancelling.status_code == 409
    assert cancelling.json()["error"]["code"] == "operation_not_cancellable"

    # A mismatched approval binding never lets a claim through.
    bound = _op_payload("203.0.113.92", decision_outcome="approval_required")
    bound_id = str(bound["action_id"])
    assert (
        client.post(
            "/api/v1/agent/mitigation/approval-requests",
            headers=headers,
            json=_approval_request(bound_id, bound),
        ).status_code
        == 201
    )
    assert _create_op(client, headers, bound)["operation"]["state"] == "awaiting_approval"
    assert (
        client.post(
            f"/api/v1/operator/mitigation/approvals/{bound_id}/decision",
            headers=_operator_headers(),
            json={"decision": "approve"},
        ).status_code
        == 200
    )
    with client.app.state.session_factory() as session:
        approval_row = session.get(MitigationApproval, uuid.UUID(bound_id))
        assert approval_row is not None
        approval_row.decision_id = uuid.uuid4()
        session.commit()
    mismatch = _claim(client, headers, bound_id, str(uuid.uuid4()))
    assert mismatch.json()["claim_granted"] is False
    assert mismatch.json()["reason_code"] == "approval_binding_mismatch"


def test_independent_agents_have_independent_outcomes_and_ownership(
    client: TestClient, seeded
) -> None:
    headers_a = _register(client, seeded, "node-a")
    headers_b = _register(client, seeded, "node-b")
    action_a = str(uuid.uuid4())
    action_b = str(uuid.uuid4())
    indicator = "203.0.113.120"
    base = _op_payload(indicator)
    op_a = _create_op(
        client, headers_a, {**base, "action_id": action_a}
    )["operation"]
    op_b = _create_op(
        client, headers_b, {**base, "action_id": action_b}
    )["operation"]
    assert op_a["node_id"] != op_b["node_id"]

    # Node B cannot read, claim, report or reconcile node A's operation.
    assert (
        client.get(
            f"/api/v1/agent/mitigation/operations/{action_a}", headers=headers_b
        ).status_code
        == 404
    )
    assert _claim(client, headers_b, action_a, str(uuid.uuid4())).status_code == 404
    assert (
        client.post(
            f"/api/v1/agent/mitigation/operations/{action_a}/reconcile",
            headers=headers_b,
            json={
                "attempt_id": str(uuid.uuid4()),
                "observed_state": "not_executed",
            },
        ).status_code
        == 404
    )
    # Each agent only lists its own operations.
    own_b = client.get(
        "/api/v1/agent/mitigation/operations", headers=headers_b
    ).json()
    assert [item["action_id"] for item in own_b] == [action_b]

    attempt_a = str(uuid.uuid4())
    grant_a = _claim(client, headers_a, action_a, attempt_a)
    assert grant_a.json()["claim_granted"] is True
    failed = _report(
        client,
        headers_a,
        action_a,
        attempt_a,
        {
            "outcome": "failed",
            "failure_class": "permanent",
            "failure_code": "simulated_permanent_failure",
        },
    )
    assert failed.status_code == 200, failed.text
    assert failed.json()["operation"]["state"] == "failed"

    attempt_b = str(uuid.uuid4())
    grant_b = _claim(client, headers_b, action_b, attempt_b)
    assert grant_b.json()["claim_granted"] is True
    block_b = str(uuid.uuid4())
    succeeded = _report(
        client,
        headers_b,
        action_b,
        attempt_b,
        {"outcome": "succeeded", "block_id": block_b, "details": {"simulated": True}},
    )
    assert succeeded.status_code == 200, succeeded.text
    assert succeeded.json()["operation"]["state"] == "succeeded"

    # Operator can filter failed / recovery / per-node operations independently.
    failed_list = client.get(
        "/api/v1/operator/mitigation/operations?state=failed",
        headers=_operator_headers(),
    ).json()
    assert [item["action_id"] for item in failed_list] == [action_a]
    succeeded_list = client.get(
        "/api/v1/operator/mitigation/operations?node=node-b&state=succeeded",
        headers=_operator_headers(),
    ).json()
    assert [item["action_id"] for item in succeeded_list] == [action_b]


def test_transient_retry_backoff_operator_retry_idempotency_and_exhaustion(
    client: TestClient, seeded
) -> None:
    headers = _register(client, seeded, "node-a")
    settings = client.app.state.settings
    base_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    factory = client.app.state.session_factory

    # --- automatic retry eligibility, backoff and success on attempt 2 ---
    payload = _op_payload("203.0.113.130")
    action_id = uuid.UUID(str(payload["action_id"]))
    with factory() as session:
        node = _node(session, str(seeded["node-a"]["node_id"]))
        op, _created = create_operation(
            session,
            node,
            MitigationOperationCreate.model_validate(payload),
            settings,
            now=base_time,
        )
        attempt1 = uuid.uuid4()
        granted = claim_operation(
            session,
            node,
            action_id,
            OperationClaimRequest(attempt_id=attempt1, policy_version=1),
            settings,
            now=base_time,
        )
        assert granted.claim_granted is True
        failed = report_attempt_result(
            session,
            node,
            action_id,
            attempt1,
            AttemptResultRequest(
                outcome=MitigationAttemptOutcome.FAILED,
                failure_class=MitigationFailureClass.TRANSIENT,
                failure_code="simulated_transient_failure",
            ),
            settings,
            now=base_time + timedelta(seconds=1),
        )
        assert failed.operation.state.value == "failed"
        assert failed.operation.retry.retry_eligible is True
        assert failed.operation.retry.last_failure_class == MitigationFailureClass.TRANSIENT
        assert failed.operation.retry.backoff_seconds == 5
        assert failed.operation.retry.next_retry_at == base_time + timedelta(seconds=6)
        session.commit()

    # Inside the backoff window no new attempt may be claimed.
    with factory() as session:
        node = _node(session, str(seeded["node-a"]["node_id"]))
        early = claim_operation(
            session,
            node,
            action_id,
            OperationClaimRequest(attempt_id=uuid.uuid4(), policy_version=1),
            settings,
            now=base_time + timedelta(seconds=2),
        )
        assert early.claim_granted is False
        assert early.reason_code == "retry_backoff_pending"
        # Denied claim attempt id is not registered.
        assert early.attempt is None
        session.rollback()

    with factory() as session:
        node = _node(session, str(seeded["node-a"]["node_id"]))
        attempt2 = uuid.uuid4()
        retried = claim_operation(
            session,
            node,
            action_id,
            OperationClaimRequest(attempt_id=attempt2, policy_version=1),
            settings,
            now=base_time + timedelta(seconds=7),
        )
        assert retried.claim_granted is True
        assert retried.reason_code == "claimed"
        assert retried.attempt is not None
        assert retried.attempt.attempt_number == 2
        assert retried.operation.retry.attempt_count == 2
        block_id = uuid.uuid4()
        success = report_attempt_result(
            session,
            node,
            action_id,
            attempt2,
            AttemptResultRequest(
                outcome=MitigationAttemptOutcome.SUCCEEDED, block_id=block_id
            ),
            settings,
            now=base_time + timedelta(seconds=8),
        )
        assert success.operation.state.value == "succeeded"
        assert success.operation.retry.retry_eligible is False
        assert success.operation.retry.next_retry_at is None
        session.commit()

    # --- manual operator retry requires elapsed backoff and is idempotent ---
    manual_payload = _op_payload("203.0.113.131")
    manual_id = uuid.UUID(str(manual_payload["action_id"]))
    with factory() as session:
        node = _node(session, str(seeded["node-a"]["node_id"]))
        create_operation(
            session,
            node,
            MitigationOperationCreate.model_validate(manual_payload),
            settings,
            now=base_time,
        )
        attempt1 = uuid.uuid4()
        assert claim_operation(
            session,
            node,
            manual_id,
            OperationClaimRequest(attempt_id=attempt1, policy_version=1),
            settings,
            now=base_time,
        ).claim_granted
        report_attempt_result(
            session,
            node,
            manual_id,
            attempt1,
            AttemptResultRequest(
                outcome=MitigationAttemptOutcome.FAILED,
                failure_class=MitigationFailureClass.TRANSIENT,
                failure_code="simulated_transient_failure",
            ),
            settings,
            now=base_time + timedelta(seconds=1),
        )
        session.commit()

    with factory() as session:
        with pytest.raises(APIError) as excinfo:
            retry_operation(
                session,
                manual_id,
                actor_id="operator",
                now=base_time + timedelta(seconds=2),
            )
        assert excinfo.value.code == "retry_backoff_pending"
        session.rollback()

    with factory() as session:
        manual = retry_operation(
            session,
            manual_id,
            actor_id="operator",
            reason="retry now",
            now=base_time + timedelta(seconds=7),
        )
        assert manual.duplicate is False
        assert manual.operation.state.value == "ready"
        assert manual.operation.retry.retry_eligible is False
        session.commit()

    with factory() as session:
        duplicate = retry_operation(
            session, manual_id, actor_id="operator", now=base_time + timedelta(seconds=8)
        )
        assert duplicate.duplicate is True
        assert duplicate.operation.state.value == "ready"
        session.commit()

    with factory() as session:
        node = _node(session, str(seeded["node-a"]["node_id"]))
        attempt2 = uuid.uuid4()
        resumed = claim_operation(
            session,
            node,
            manual_id,
            OperationClaimRequest(attempt_id=attempt2, policy_version=1),
            settings,
            now=base_time + timedelta(seconds=8),
        )
        assert resumed.claim_granted is True
        assert resumed.attempt is not None and resumed.attempt.attempt_number == 2
        session.rollback()

    # --- attempt limit exhaustion denies both claim and operator retry ---
    exhaust_payload = _op_payload("203.0.113.132")
    exhaust_id = uuid.UUID(str(exhaust_payload["action_id"]))
    with factory() as session:
        node = _node(session, str(seeded["node-a"]["node_id"]))
        op, _ = create_operation(
            session,
            node,
            MitigationOperationCreate.model_validate(exhaust_payload),
            settings,
            now=base_time,
        )
        op.max_attempts = 2
        session.commit()
    for attempt_number, offset in ((1, 0), (2, 20)):
        with factory() as session:
            node = _node(session, str(seeded["node-a"]["node_id"]))
            attempt_id = uuid.uuid4()
            granted = claim_operation(
                session,
                node,
                exhaust_id,
                OperationClaimRequest(attempt_id=attempt_id, policy_version=1),
                settings,
                now=base_time + timedelta(seconds=offset),
            )
            assert granted.claim_granted is True, granted.reason_code
            assert granted.attempt is not None
            assert granted.attempt.attempt_number == attempt_number
            result = report_attempt_result(
                session,
                node,
                exhaust_id,
                attempt_id,
                AttemptResultRequest(
                    outcome=MitigationAttemptOutcome.FAILED,
                    failure_class=MitigationFailureClass.TRANSIENT,
                    failure_code="simulated_transient_failure",
                ),
                settings,
                now=base_time + timedelta(seconds=offset + 1),
            )
            session.commit()
            if attempt_number == 2:
                assert result.operation.retry.attempt_count == 2
                assert result.operation.retry.retry_eligible is False
                assert result.operation.retry.next_retry_at is None
    with factory() as session:
        node = _node(session, str(seeded["node-a"]["node_id"]))
        late_claim = claim_operation(
            session,
            node,
            exhaust_id,
            OperationClaimRequest(attempt_id=uuid.uuid4(), policy_version=1),
            settings,
            now=base_time + timedelta(seconds=100),
        )
        assert late_claim.claim_granted is False
        assert late_claim.reason_code == "retry_limit_reached"
        with pytest.raises(APIError) as excinfo:
            retry_operation(
                session, exhaust_id, actor_id="operator", now=base_time + timedelta(seconds=100)
            )
        assert excinfo.value.code == "retry_limit_reached"
        session.rollback()

    # --- permanent failures are never retried ---
    permanent_payload = _op_payload("203.0.113.133")
    permanent_id = uuid.UUID(str(permanent_payload["action_id"]))
    with factory() as session:
        node = _node(session, str(seeded["node-a"]["node_id"]))
        create_operation(
            session,
            node,
            MitigationOperationCreate.model_validate(permanent_payload),
            settings,
            now=base_time,
        )
        attempt_id = uuid.uuid4()
        assert claim_operation(
            session,
            node,
            permanent_id,
            OperationClaimRequest(attempt_id=attempt_id, policy_version=1),
            settings,
            now=base_time,
        ).claim_granted
        reported = report_attempt_result(
            session,
            node,
            permanent_id,
            attempt_id,
            AttemptResultRequest(
                outcome=MitigationAttemptOutcome.FAILED,
                failure_class=MitigationFailureClass.PERMANENT,
                failure_code="simulated_permanent_failure",
            ),
            settings,
            now=base_time + timedelta(seconds=1),
        )
        assert reported.operation.retry.retry_eligible is False
        assert reported.operation.retry.next_retry_at is None
        assert reported.operation.retry.backoff_seconds is None
        denied = claim_operation(
            session,
            node,
            permanent_id,
            OperationClaimRequest(attempt_id=uuid.uuid4(), policy_version=1),
            settings,
            now=base_time + timedelta(seconds=100),
        )
        assert denied.claim_granted is False
        assert denied.reason_code == "retry_not_eligible"
        with pytest.raises(APIError) as excinfo:
            retry_operation(
                session, permanent_id, actor_id="operator", now=base_time + timedelta(seconds=100)
            )
        assert excinfo.value.code == "retry_not_eligible"
        session.commit()


def test_uncertain_report_reconciliation_observations_and_recovery_decisions(
    client: TestClient, seeded
) -> None:
    headers = _register(client, seeded, "node-a")

    # --- uncertain -> refine observation -> operator confirm succeeded ---
    payload = _op_payload("203.0.113.140")
    action_id = str(payload["action_id"])
    _create_op(client, headers, payload)
    attempt_id = str(uuid.uuid4())
    assert _claim(client, headers, action_id, attempt_id).json()["claim_granted"]
    uncertain = _report(
        client,
        headers,
        action_id,
        attempt_id,
        {
            "outcome": "uncertain",
            "failure_class": "uncertain",
            "failure_code": "simulated_uncertain_failure",
            "details": {"simulated": True},
        },
    )
    assert uncertain.status_code == 200, uncertain.text
    op = uncertain.json()["operation"]
    assert op["state"] == "recovery_required"
    assert op["observed_state"] == "uncertain"
    assert op["observed_attempt_id"] == attempt_id
    detail = client.get(
        f"/api/v1/operator/mitigation/operations/{action_id}",
        headers=_operator_headers(),
    ).json()
    assert [item for item in detail["permitted_recovery_actions"]] == [
        "mark_failed",
        "cancel",
    ]
    # Exact duplicate uncertain report is idempotent while in recovery.
    dup = _report(
        client,
        headers,
        action_id,
        attempt_id,
        {
            "outcome": "uncertain",
            "failure_class": "uncertain",
            "failure_code": "simulated_uncertain_failure",
            "details": {"simulated": True},
        },
    )
    assert dup.status_code == 200
    assert dup.json()["duplicate"] is True
    # Claiming during recovery is denied.
    denied = _claim(client, headers, action_id, str(uuid.uuid4()))
    assert denied.json()["claim_granted"] is False
    assert denied.json()["reason_code"] == "recovery_required"

    block_id = str(uuid.uuid4())
    refine = _reconcile(
        client,
        headers,
        action_id,
        {
            "attempt_id": attempt_id,
            "observed_state": "succeeded",
            "block_id": block_id,
            "details": {"source": "agent_reconciliation"},
        },
    )
    assert refine.status_code == 200, refine.text
    assert refine.json()["duplicate"] is False
    assert refine.json()["operation"]["observed_state"] == "succeeded"
    assert refine.json()["operation"]["observed_block_id"] == block_id
    detail = client.get(
        f"/api/v1/operator/mitigation/operations/{action_id}",
        headers=_operator_headers(),
    ).json()
    assert detail["permitted_recovery_actions"] == ["confirm_succeeded", "cancel"]
    # Conflicting concrete observation fails closed.
    conflict = _reconcile(
        client,
        headers,
        action_id,
        {"attempt_id": attempt_id, "observed_state": "not_executed"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "recovery_observation_conflict"
    # Marking failed is disallowed once a block was observed.
    rejected = client.post(
        f"/api/v1/operator/mitigation/operations/{action_id}/recovery-decision",
        headers=_operator_headers(),
        json={"decision": "mark_failed", "reason": "nope"},
    )
    assert rejected.status_code == 409
    assert rejected.json()["error"]["code"] == "recovery_action_not_permitted"

    confirmed = client.post(
        f"/api/v1/operator/mitigation/operations/{action_id}/recovery-decision",
        headers=_operator_headers(),
        json={"decision": "confirm_succeeded", "reason": "block exists"},
    )
    assert confirmed.status_code == 200, confirmed.text
    confirmed_op = confirmed.json()["operation"]
    assert confirmed_op["state"] == "recovered"
    assert confirmed_op["result_outcome"] == "succeeded"
    recovered_detail = client.get(
        f"/api/v1/operator/mitigation/operations/{action_id}",
        headers=_operator_headers(),
    ).json()
    assert recovered_detail["attempts"][0]["status"] == "succeeded"
    assert recovered_detail["attempts"][0]["block_id"] == block_id
    assert recovered_detail["transitions"][-1]["reason_code"] == "recovery_confirmed_succeeded"
    assert (
        client.get(
            f"/api/v1/operator/mitigation/operations/{action_id}/transitions",
            headers=_operator_headers(),
        ).json()
        == recovered_detail["transitions"]
    )
    again = client.post(
        f"/api/v1/operator/mitigation/operations/{action_id}/recovery-decision",
        headers=_operator_headers(),
        json={"decision": "cancel"},
    )
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "operation_not_in_recovery"
    terminal_claim = _claim(client, headers, action_id, str(uuid.uuid4()))
    assert terminal_claim.json()["claim_granted"] is False
    assert terminal_claim.json()["reason_code"] == "already_recovered"

    # --- reconcile during EXECUTING with not_executed, then requeue ---
    payload2 = _op_payload("203.0.113.141")
    action2 = str(payload2["action_id"])
    _create_op(client, headers, payload2)
    attempt2 = str(uuid.uuid4())
    assert _claim(client, headers, action2, attempt2).json()["claim_granted"]
    reconcile2 = _reconcile(
        client,
        headers,
        action2,
        {"attempt_id": attempt2, "observed_state": "not_executed"},
    )
    assert reconcile2.status_code == 200, reconcile2.text
    assert reconcile2.json()["operation"]["state"] == "recovery_required"
    assert reconcile2.json()["operation"]["observed_state"] == "not_executed"
    detail2 = client.get(
        f"/api/v1/operator/mitigation/operations/{action2}",
        headers=_operator_headers(),
    ).json()
    assert detail2["transitions"][-1]["reason_code"] == "agent_reconciled"
    assert detail2["attempts"][0]["status"] == "uncertain"
    assert detail2["attempts"][0]["details"].get("reconciled") is True
    assert detail2["permitted_recovery_actions"] == ["requeue", "mark_failed", "cancel"]
    requeued = client.post(
        f"/api/v1/operator/mitigation/operations/{action2}/recovery-decision",
        headers=_operator_headers(),
        json={"decision": "requeue", "reason": "safe to retry"},
    )
    assert requeued.status_code == 200, requeued.text
    ready = requeued.json()["operation"]
    assert ready["state"] == "ready"
    assert ready["observed_state"] is None
    assert ready["retry"]["attempt_count"] == 1
    assert ready["retry"]["last_failure_class"] == "uncertain"
    assert ready["retry"]["last_failure_code"] == "recovery_requeued"
    attempt2b = str(uuid.uuid4())
    regrant = _claim(client, headers, action2, attempt2b)
    assert regrant.json()["claim_granted"] is True
    assert regrant.json()["attempt"]["attempt_number"] == 2
    # Reconciling with the older attempt id while attempt 2 is executing is rejected.
    stale_reconcile = _reconcile(
        client,
        headers,
        action2,
        {"attempt_id": attempt2, "observed_state": "not_executed"},
    )
    assert stale_reconcile.status_code == 409
    assert stale_reconcile.json()["error"]["code"] == "attempt_not_active"
    block2 = str(uuid.uuid4())
    done = _report(
        client,
        headers,
        action2,
        attempt2b,
        {"outcome": "succeeded", "block_id": block2},
    )
    assert done.json()["operation"]["state"] == "succeeded"

    # --- reconcile failed observation -> operator marks failed ---
    payload3 = _op_payload("203.0.113.142")
    action3 = str(payload3["action_id"])
    _create_op(client, headers, payload3)
    attempt3 = str(uuid.uuid4())
    assert _claim(client, headers, action3, attempt3).json()["claim_granted"]
    reconcile3 = _reconcile(
        client,
        headers,
        action3,
        {
            "attempt_id": attempt3,
            "observed_state": "failed",
            "failure_class": "permanent",
            "failure_code": "observed_local_failure",
        },
    )
    assert reconcile3.status_code == 200, reconcile3.text
    detail3 = client.get(
        f"/api/v1/operator/mitigation/operations/{action3}",
        headers=_operator_headers(),
    ).json()
    assert detail3["permitted_recovery_actions"] == ["requeue", "mark_failed", "cancel"]
    marked = client.post(
        f"/api/v1/operator/mitigation/operations/{action3}/recovery-decision",
        headers=_operator_headers(),
        json={"decision": "mark_failed"},
    )
    assert marked.status_code == 200
    assert marked.json()["operation"]["state"] == "failed"
    assert marked.json()["operation"]["retry"]["last_failure_class"] == "permanent"
    assert marked.json()["operation"]["retry"]["last_failure_code"] == "observed_local_failure"
    assert marked.json()["operation"]["retry"]["retry_eligible"] is False

    # --- reconcile/cancel guards ---
    payload4 = _op_payload("203.0.113.143")
    action4 = str(payload4["action_id"])
    _create_op(client, headers, payload4)
    unknown_attempt = _reconcile(
        client,
        headers,
        action4,
        {"attempt_id": str(uuid.uuid4()), "observed_state": "not_executed"},
    )
    assert unknown_attempt.status_code == 404
    assert unknown_attempt.json()["error"]["code"] == "attempt_not_found"
    # Reconciling a terminal succeeded operation with its real attempt fails closed.
    not_reconcilable = _reconcile(
        client,
        headers,
        action2,
        {"attempt_id": attempt2b, "observed_state": "not_executed"},
    )
    assert not_reconcilable.status_code == 409
    assert not_reconcilable.json()["error"]["code"] == "operation_not_reconcilable"
    # Cancel a ready operation; replay is idempotent and terminal.
    cancel = client.post(
        f"/api/v1/operator/mitigation/operations/{action4}/cancel",
        headers=_operator_headers(),
        json={"reason": "operator changed mind"},
    )
    assert cancel.status_code == 200, cancel.text
    assert cancel.json()["duplicate"] is False
    assert cancel.json()["operation"]["state"] == "cancelled"
    cancel_dup = client.post(
        f"/api/v1/operator/mitigation/operations/{action4}/cancel",
        headers=_operator_headers(),
        json={"reason": "again"},
    )
    assert cancel_dup.status_code == 200
    assert cancel_dup.json()["duplicate"] is True
    cancelled_claim = _claim(client, headers, action4, str(uuid.uuid4()))
    assert cancelled_claim.json()["claim_granted"] is False
    assert cancelled_claim.json()["reason_code"] == "operation_cancelled"


def test_report_reconciliation_and_conflict_guards(
    client: TestClient, seeded
) -> None:
    headers = _register(client, seeded, "node-a")
    payload = _op_payload("203.0.113.150")
    action_id = str(payload["action_id"])
    _create_op(client, headers, payload)
    attempt_id = str(uuid.uuid4())
    assert _claim(client, headers, action_id, attempt_id).json()["claim_granted"]

    # A different attempt cannot be reported/reconciled as active.
    other_attempt = str(uuid.uuid4())
    wrong = _report(
        client,
        headers,
        action_id,
        other_attempt,
        {"outcome": "succeeded", "block_id": str(uuid.uuid4())},
    )
    assert wrong.status_code == 404
    assert wrong.json()["error"]["code"] == "attempt_not_found"
    wrong_reconcile = _reconcile(
        client,
        headers,
        action_id,
        {"attempt_id": other_attempt, "observed_state": "not_executed"},
    )
    assert wrong_reconcile.status_code == 404

    block_id = str(uuid.uuid4())
    success = _report(
        client,
        headers,
        action_id,
        attempt_id,
        {"outcome": "succeeded", "block_id": block_id, "details": {"simulated": True}},
    )
    assert success.status_code == 200, success.text
    assert success.json()["duplicate"] is False
    exact_replay = _report(
        client,
        headers,
        action_id,
        attempt_id,
        {"outcome": "succeeded", "block_id": block_id, "details": {"simulated": True}},
    )
    assert exact_replay.status_code == 200
    assert exact_replay.json()["duplicate"] is True
    conflicting = _report(
        client,
        headers,
        action_id,
        attempt_id,
        {"outcome": "succeeded", "block_id": str(uuid.uuid4())},
    )
    assert conflicting.status_code == 409
    assert conflicting.json()["error"]["code"] == "attempt_result_conflict"
    late_report = _report(
        client,
        headers,
        action_id,
        other_attempt,
        {"outcome": "failed", "failure_class": "permanent", "failure_code": "late"},
    )
    assert late_report.status_code == 404


def test_execution_timeout_and_restart_mark_interrupted_attempts_uncertain(
    settings: Settings, seeded, client: TestClient
) -> None:
    headers = _register(client, seeded, "node-a")
    base_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
    factory = client.app.state.session_factory
    node_id = str(seeded["node-a"]["node_id"])

    # Timeout of an EXECUTING operation moves it to recovery_required+uncertain.
    timeout_payload = _op_payload("203.0.113.160")
    timeout_id = uuid.UUID(str(timeout_payload["action_id"]))
    with factory() as session:
        node = _node(session, node_id)
        create_operation(
            session,
            node,
            MitigationOperationCreate.model_validate(timeout_payload),
            settings,
            now=base_time,
        )
        timeout_attempt = uuid.uuid4()
        assert claim_operation(
            session,
            node,
            timeout_id,
            OperationClaimRequest(attempt_id=timeout_attempt, policy_version=1),
            settings,
            now=base_time,
        ).claim_granted
        session.commit()

    with factory() as session:
        expired = expire_stale_executing_operations(
            session,
            settings,
            now=base_time + timedelta(seconds=settings.mitigation_execution_timeout_seconds + 1),
        )
        assert [row.action_id for row in expired] == [timeout_id]
        session.commit()

    detail = client.get(
        f"/api/v1/operator/mitigation/operations/{timeout_id}",
        headers=_operator_headers(),
    ).json()
    assert detail["state"] == "recovery_required"
    assert detail["observed_state"] is None  # agent observation still pending
    assert detail["transitions"][-1]["reason_code"] == "execution_timeout"
    assert detail["attempts"][0]["status"] == "uncertain"
    assert detail["attempts"][0]["failure_class"] == "uncertain"
    assert detail["attempts"][0]["failure_code"] == "execution_timeout"
    assert detail["retry"]["retry_eligible"] is False
    # Re-conciling with a concrete observation is still possible after timeout.
    reconciled = _reconcile(
        client,
        headers,
        str(timeout_id),
        {"attempt_id": str(timeout_attempt), "observed_state": "not_executed"},
    )
    assert reconciled.status_code == 200, reconciled.text
    assert reconciled.json()["operation"]["observed_state"] == "not_executed"

    # Simulate an interrupted process: claim, then stop the app without report.
    restart_payload = _op_payload("203.0.113.161")
    restart_id = str(restart_payload["action_id"])
    _create_op(client, headers, restart_payload)
    restart_attempt = str(uuid.uuid4())
    assert _claim(client, headers, restart_id, restart_attempt).json()["claim_granted"]
    client.__exit__(None, None, None)

    # A fresh application startup on the same database detects the interruption.
    app2 = create_app(settings)
    with TestClient(app2) as client2:
        detail2 = client2.get(
            f"/api/v1/operator/mitigation/operations/{restart_id}",
            headers=_operator_headers(),
        ).json()
        assert detail2["state"] == "recovery_required"
        assert detail2["transitions"][-1]["reason_code"] == "backend_restart"
        assert detail2["attempts"][0]["status"] == "uncertain"
        assert detail2["attempts"][0]["failure_code"] == "backend_restart"
        assert detail2["result_outcome"] is None
        # Never assumed succeeded: permitted actions still require a decision.
        assert detail2["permitted_recovery_actions"] == ["mark_failed", "cancel"]
        # Agent can reconcile after restart; same observation replays idempotently.
        rec = _reconcile(
            client2,
            headers,
            restart_id,
            {"attempt_id": restart_attempt, "observed_state": "not_executed"},
        )
        assert rec.status_code == 200, rec.text
        assert rec.json()["operation"]["observed_state"] == "not_executed"
        replay = _reconcile(
            client2,
            headers,
            restart_id,
            {"attempt_id": restart_attempt, "observed_state": "not_executed"},
        )
        assert replay.status_code == 200
        assert replay.json()["duplicate"] is True

    # A second restart on the same database does not add duplicate transitions.
    app3 = create_app(settings)
    with TestClient(app3) as client3:
        transitions = client3.get(
            f"/api/v1/operator/mitigation/operations/{restart_id}/transitions",
            headers=_operator_headers(),
        ).json()
        assert len(transitions) == 5  # requested, policy_validation, ready, executing, recovery
        assert [t["reason_code"] for t in transitions].count("backend_restart") == 1


def test_operator_operation_authz_and_unconfigured_operator_fail_closed(
    client: TestClient, seeded, tmp_path: Path
) -> None:
    headers = _register(client, seeded, "node-a")
    payload = _op_payload("203.0.113.170")
    action_id = str(payload["action_id"])
    _create_op(client, headers, payload)

    # Agent API keys are not operator credentials.
    agent_key = str(seeded["node-a"]["api_key"])
    for method, path, body in (
        ("get", "/api/v1/operator/mitigation/operations", None),
        ("get", f"/api/v1/operator/mitigation/operations/{action_id}", None),
        ("post", f"/api/v1/operator/mitigation/operations/{action_id}/cancel", {"reason": "x"}),
        ("post", f"/api/v1/operator/mitigation/operations/{action_id}/retry", {}),
        (
            "post",
            f"/api/v1/operator/mitigation/operations/{action_id}/recovery-decision",
            {"decision": "cancel"},
        ),
        ("get", f"/api/v1/operator/mitigation/operations/{action_id}/transitions", None),
    ):
        kwargs = {"headers": _auth(agent_key)}
        if body is not None:
            kwargs["json"] = body
        response = getattr(client, method)(path, **kwargs)
        assert response.status_code == 401, response.text
        assert response.json()["error"]["code"] == "invalid_operator_token"
        assert agent_key not in response.text

    no_token = client.get("/api/v1/operator/mitigation/operations")
    assert no_token.status_code == 401

    # Unconfigured operator token fails closed with 503 on every M7 route.
    unconfigured = Settings(
        _env_file=None,
        database_url=f"sqlite:///{tmp_path / 'unconfigured-m7.db'}",
        runtime_dir=tmp_path / "unconfigured-m7-runtime",
        agent_backend_url="http://testserver",
        log_level="WARNING",
        operator_token=None,
    )
    app = create_app(unconfigured)
    with TestClient(app) as closed:
        for method, path in (
            ("get", "/api/v1/operator/mitigation/operations"),
            ("get", f"/api/v1/operator/mitigation/operations/{action_id}"),
            ("post", f"/api/v1/operator/mitigation/operations/{action_id}/cancel"),
            ("post", f"/api/v1/operator/mitigation/operations/{action_id}/retry"),
            ("post", f"/api/v1/operator/mitigation/operations/{action_id}/recovery-decision"),
            ("get", f"/api/v1/operator/mitigation/operations/{action_id}/transitions"),
        ):
            response = getattr(closed, method)(
                path, headers=_operator_headers()
            )
            assert response.status_code == 503, response.text
            assert response.json()["error"]["code"] == "operator_auth_not_configured"


def test_policy_kill_switch_changes_are_rechecked_before_retry(
    client: TestClient, seeded
) -> None:
    headers = _register(client, seeded, "node-a")
    payload = _op_payload("203.0.113.180")
    action_id = str(payload["action_id"])
    _create_op(client, headers, payload)
    attempt1 = str(uuid.uuid4())
    assert _claim(client, headers, action_id, attempt1).json()["claim_granted"]
    failed = _report(
        client,
        headers,
        action_id,
        attempt1,
        {
            "outcome": "failed",
            "failure_class": "transient",
            "failure_code": "simulated_transient_failure",
        },
    )
    assert failed.status_code == 200
    assert failed.json()["operation"]["state"] == "failed"

    # Kill switch enabled while operation is in retry backoff blocks claim.
    kill = client.post(
        "/api/v1/operator/nodes/node-a/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": 1, "enabled": True},
    )
    assert kill.status_code == 200, kill.text
    with client.app.state.session_factory() as session:
        op = session.get(MitigationOperation, uuid.UUID(action_id))
        assert op is not None
        op.next_retry_at = datetime(2020, 1, 1, tzinfo=timezone.utc)
        session.commit()
    blocked = _claim(client, headers, action_id, str(uuid.uuid4()), policy_version=2)
    assert blocked.status_code == 200
    assert blocked.json()["claim_granted"] is False
    assert blocked.json()["reason_code"] == "kill_switch"
    assert blocked.json()["operation"]["state"] == "failed"

    # Clearing the kill switch does not bypass backoff/limit but restores claim.
    off = client.post(
        "/api/v1/operator/nodes/node-a/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": 2, "enabled": False},
    )
    assert off.status_code == 200, off.text
    attempt2 = str(uuid.uuid4())
    granted = _claim(client, headers, action_id, attempt2, policy_version=3)
    assert granted.status_code == 200, granted.text
    assert granted.json()["claim_granted"] is True
    assert granted.json()["attempt"]["attempt_number"] == 2


def test_m6_schema_upgrade_preserves_data_and_migrations_are_repeatable_and_atomic(
    settings: Settings, seeded, client: TestClient
) -> None:
    headers = _register(client, seeded, "node-a")
    action_id = str(uuid.uuid4())
    payload = _op_payload("203.0.113.190", decision_outcome="approval_required")
    payload["action_id"] = action_id
    approval = client.post(
        "/api/v1/agent/mitigation/approval-requests",
        headers=headers,
        json=_approval_request(action_id, payload),
    )
    assert approval.status_code == 201, approval.text
    audit = client.post(
        "/api/v1/agent/mitigation/events",
        headers=headers,
        json={
            "event_id": str(uuid.uuid4()),
            "action": "action.executed",
            "entity_type": "mitigation_action",
            "entity_id": action_id,
            "details": {"simulated": True, "threat_indicator": "203.0.113.190"},
            "occurred_at": "2026-01-01T00:00:05Z",
        },
    )
    assert audit.status_code == 201, audit.text
    _create_op(client, headers, payload)

    database_path = Path(settings.database_url.removeprefix("sqlite:///"))
    assert database_path.exists()
    client.__exit__(None, None, None)
    engine = create_db_engine(settings.database_url)
    assert applied_migration_versions(engine) == [1, 2]
    engine.dispose()

    # Reconstruct an M6-only database: keep baseline rows, drop M7 tables and
    # the migration ledger so the next startup must upgrade it from scratch.
    connection = sqlite3.connect(database_path)
    try:
        for table in (
            "mitigation_lifecycle_transitions",
            "mitigation_operation_attempts",
            "mitigation_operations",
            "schema_migrations",
        ):
            connection.execute(f"DROP TABLE IF EXISTS {table}")
        connection.commit()
        approval_count = connection.execute(
            "SELECT COUNT(*) FROM mitigation_approvals"
        ).fetchone()[0]
        audit_count = connection.execute(
            "SELECT COUNT(*) FROM mitigation_audit_events"
        ).fetchone()[0]
        event_count = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    finally:
        connection.close()

    # Restart upgrades in order and preserves every M6 row.
    app = create_app(settings)
    with TestClient(app) as upgraded:
        check_engine = create_db_engine(settings.database_url)
        try:
            assert applied_migration_versions(check_engine) == [1, 2]
        finally:
            check_engine.dispose()
        approvals = upgraded.get(
            "/api/v1/operator/mitigation/approvals",
            headers=_operator_headers(),
        )
        assert approvals.status_code == 200
        assert len(approvals.json()) == approval_count
        assert any(item["action_id"] == action_id for item in approvals.json())
        audit_rows = upgraded.get(
            "/api/v1/operator/mitigation/audit",
            headers=_operator_headers(),
        )
        assert audit_rows.status_code == 200
        assert len(audit_rows.json()) == audit_count
        assert event_count >= 3
        # New M7 operation writes work on the upgraded database.
        new_payload = _op_payload("203.0.113.191")
        assert (
            _create_op(upgraded, headers, new_payload)["operation"]["state"] == "ready"
        )

    # Re-opening again is a no-op for applied migration versions.
    engine = create_db_engine(settings.database_url)
    try:
        assert run_migrations(engine) == []
        assert applied_migration_versions(engine) == [1, 2]

        # A migration that fails partway rolls back its marker; retrying with
        # idempotent DDL safely completes and records the marker exactly once.
        probe_calls = {"count": 0}

        def failing(connection) -> None:
            probe_calls["count"] += 1
            connection.exec_driver_sql(
                "CREATE TABLE IF NOT EXISTS migration_probe (id INTEGER PRIMARY KEY)"
            )
            raise RuntimeError("simulated interrupted migration")

        with pytest.raises(RuntimeError):
            run_migrations(engine, (*DEFAULT_MIGRATIONS, Migration(3, "probe", failing)))
        assert applied_migration_versions(engine) == [1, 2]

        completed = {"count": 0}

        def complete(connection) -> None:
            completed["count"] += 1
            connection.exec_driver_sql(
                "CREATE TABLE IF NOT EXISTS migration_probe (id INTEGER PRIMARY KEY)"
            )

        newly = run_migrations(engine, (*DEFAULT_MIGRATIONS, Migration(3, "probe", complete)))
        assert newly == [3]
        assert completed["count"] == 1
        assert applied_migration_versions(engine) == [1, 2, 3]
        assert run_migrations(engine, (*DEFAULT_MIGRATIONS, Migration(3, "probe", complete))) == []
        assert completed["count"] == 1
    finally:
        engine.dispose()


def test_concurrent_claims_and_duplicate_result_reports_are_safe(
    client: TestClient, seeded
) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    headers = _register(client, seeded, "node-a")
    payload = _op_payload("203.0.113.210")
    _create_op(client, headers, payload)

    barrier = threading.Barrier(2)

    def claim(attempt_id: str):
        barrier.wait(timeout=5)
        return _claim(client, headers, payload["action_id"], attempt_id)

    attempt_ids = [str(uuid.uuid4()), str(uuid.uuid4())]
    with ThreadPoolExecutor(max_workers=2) as pool:
        claim_responses = list(pool.map(claim, attempt_ids))

    assert [response.status_code for response in claim_responses] == [200, 200]
    claims = [response.json() for response in claim_responses]
    granted = [item for item in claims if item["claim_granted"] is True]
    denied = [item for item in claims if item["claim_granted"] is False]
    assert len(granted) == 1
    assert len(denied) == 1
    assert denied[0]["reason_code"] == "operation_executing"
    granted_attempt_id = str(granted[0]["attempt"]["attempt_id"])

    detail = client.get(
        f"/api/v1/operator/mitigation/operations/{payload['action_id']}",
        headers=_operator_headers(),
    )
    assert detail.status_code == 200
    attempts = detail.json()["attempts"]
    assert len(attempts) == 1
    assert attempts[0]["attempt_id"] == granted_attempt_id
    assert attempts[0]["status"] == "claimed"

    block_id = str(uuid.uuid4())
    result_body = {"outcome": "succeeded", "block_id": block_id}
    result_barrier = threading.Barrier(2)

    def report_same_result():
        result_barrier.wait(timeout=5)
        return _report(
            client, headers, payload["action_id"], granted_attempt_id, result_body
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        result_responses = list(pool.map(lambda _: report_same_result(), range(2)))

    assert [response.status_code for response in result_responses] == [200, 200]
    assert all(
        response.json()["operation"]["state"] == "succeeded"
        for response in result_responses
    )
    after = client.get(
        f"/api/v1/operator/mitigation/operations/{payload['action_id']}",
        headers=_operator_headers(),
    ).json()
    assert len(after["attempts"]) == 1
    assert after["attempts"][0]["status"] == "succeeded"
    assert after["attempts"][0]["block_id"] == block_id
    assert after["retry"]["attempt_count"] == 1


def test_concurrent_operation_registration_and_cancel_claim_are_safe(
    client: TestClient, seeded
) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    headers = _register(client, seeded, "node-a")

    same_payload = _op_payload("203.0.113.211")
    barrier = threading.Barrier(2)

    def create_same():
        barrier.wait(timeout=5)
        return client.post(
            "/api/v1/agent/mitigation/operations",
            headers=headers,
            json=same_payload,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        same_responses = list(pool.map(lambda _: create_same(), range(2)))
    assert sorted(response.status_code for response in same_responses) == [200, 201]
    assert sorted(
        response.json()["duplicate"] for response in same_responses
    ) == [False, True]
    assert all(
        response.json()["operation"]["state"] == "ready"
        for response in same_responses
    )

    # Concurrent distinct action IDs for the same indicator: exactly one is
    # created, the other gets a structured duplicate conflict, never a 500.
    duplicate_barrier = threading.Barrier(2)

    def create_indicator():
        duplicate_barrier.wait(timeout=5)
        payload = _op_payload("203.0.113.212")
        return client.post(
            "/api/v1/agent/mitigation/operations",
            headers=headers,
            json=payload,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        duplicate_responses = list(pool.map(lambda _: create_indicator(), range(2)))
    assert sorted(response.status_code for response in duplicate_responses) == [201, 409]
    conflict = next(
        response for response in duplicate_responses if response.status_code == 409
    )
    assert conflict.json()["error"]["code"] == "operation_duplicate_indicator"

    # Concurrent claim and operator cancel: one transition wins cleanly.
    race_payload = _op_payload("203.0.113.213")
    _create_op(client, headers, race_payload)
    attempt_id = str(uuid.uuid4())
    race_barrier = threading.Barrier(2)

    def claim_race():
        race_barrier.wait(timeout=5)
        return _claim(client, headers, race_payload["action_id"], attempt_id)

    def cancel_race():
        race_barrier.wait(timeout=5)
        return client.post(
            f"/api/v1/operator/mitigation/operations/{race_payload['action_id']}/cancel",
            headers=_operator_headers(),
            json={"reason": "race cancellation"},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        claim_future = pool.submit(claim_race)
        cancel_future = pool.submit(cancel_race)
        claim_response = claim_future.result(timeout=10)
        cancel_response = cancel_future.result(timeout=10)

    assert claim_response.status_code == 200
    assert cancel_response.status_code in (200, 409)
    detail = client.get(
        f"/api/v1/operator/mitigation/operations/{race_payload['action_id']}",
        headers=_operator_headers(),
    )
    assert detail.status_code == 200
    body = detail.json()
    if cancel_response.status_code == 200:
        assert cancel_response.json()["operation"]["state"] == "cancelled"
        assert claim_response.json()["claim_granted"] is False
        assert claim_response.json()["reason_code"] == "operation_cancelled"
        assert body["state"] == "cancelled"
        assert body["attempts"] == []
    else:
        assert cancel_response.json()["error"]["code"] == "operation_not_cancellable"
        assert claim_response.json()["claim_granted"] is True
        assert body["state"] == "executing"
        assert len(body["attempts"]) == 1
    states = [item["new_state"] for item in body["transitions"]]
    assert len(states) == len(set(states)), states
    assert states[-1] == body["state"]
