"""M7 agent integration tests for central orchestration, retries and recovery."""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from aegis_agent import cli as cli_module
from aegis_agent.client import (
    BackendClient,
    TransientBackendError,
)
from aegis_agent.identity import load_identity, resolve_identity
from aegis_agent.intel import sync_intel
from aegis_agent.local_state import LocalState
from aegis_agent.mitigation import (
    MitigationStore,
    mitigation_db_path,
    run_mitigation_cycle,
    run_local_migrations,
)
from aegis_agent.reports import create_signed_threat_report
from aegis_agent.runtime import AgentRuntime
from aegis_backend.models import MitigationOperation
from aegis_contracts import (
    DetectionReport,
    PolicyMode,
    PolicySnapshot,
)

OPERATOR_TOKEN = "test-operator-token"


def _operator_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {OPERATOR_TOKEN}"}


def _agent_client(backend, identity) -> BackendClient:
    test_client = backend[0]
    return BackendClient(
        identity.backend_url, identity.api_key, http_client=test_client
    )


def _register_agent(backend, state_root: Path, name: str):
    test_client, _settings, seeds = backend
    identity, id_path, _created = resolve_identity(
        state_root, name, seed_file=Path(seeds[name]["seed_file"])
    )
    state = LocalState(id_path.parent / "state.sqlite3")
    client = BackendClient(
        identity.backend_url, identity.api_key, http_client=test_client
    )
    runtime = AgentRuntime(
        identity=identity,
        identity_path=id_path,
        state=state,
        client=client,
        hostname="test-host",
        platform_name="test-os",
    )
    try:
        runtime.step()
    finally:
        state.close()
    return load_identity(id_path)


def _flow(indicator: str) -> dict[str, object]:
    return {
        "flow_id": "a" * 24,
        "source_ip": indicator,
        "destination_ip": "198.51.100.20",
        "source_port": 40000,
        "destination_port": 21,
        "protocol": "tcp",
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T00:00:00.003Z",
        "duration_seconds": 0.003,
        "packet_count": 4,
        "forward_packet_count": 3,
        "reverse_packet_count": 1,
        "byte_count": 160,
        "forward_byte_count": 120,
        "reverse_byte_count": 40,
        "syn_count": 1,
        "syn_ack_count": 1,
        "ack_count": 2,
        "fin_count": 0,
        "rst_count": 1,
        "psh_count": 0,
        "urg_count": 0,
        "packet_rate": 4.0,
        "byte_rate": 160.0,
    }


def _submit_report(backend, origin, indicator: str):
    detection = DetectionReport.model_validate(
        {
            "detection_id": str(uuid.uuid4()),
            "engine": "rule",
            "rule_id": "port_scan",
            "title": "TCP port scan detected",
            "explanation": "Source contacted 20 distinct destination ports in 10 seconds.",
            "severity": "medium",
            "informational": False,
            "source_ip": indicator,
            "destination_ip": "198.51.100.20",
            "detected_at": "2026-01-01T00:00:05Z",
            "evidence": [_flow(indicator)],
            "details": {"observed_distinct_ports": 20},
        }
    )
    client = _agent_client(backend, origin)
    try:
        detection_response = client.submit_detection(detection)
        report = create_signed_threat_report(detection_response.detection, origin)
        report_response = client.submit_threat_report(report)
        return report_response.report
    finally:
        client.close()


def _sync(backend, identity, state_root: Path) -> dict[str, object]:
    client = _agent_client(backend, identity)
    try:
        return sync_intel(identity, client, state_root)
    finally:
        client.close()


def _run_cycle(backend, identity, state_root: Path, client=None) -> dict[str, object]:
    backend_client = client if client is not None else _agent_client(backend, identity)
    try:
        return run_mitigation_cycle(identity, backend_client, state_root)
    finally:
        if client is None:
            backend_client.close()


def _summary(identity, state_root: Path) -> dict[str, object]:
    with MitigationStore(mitigation_db_path(state_root, identity.name)) as store:
        return store.summary(identity.node_id)


def _operator_audit(backend, node_name: str) -> list[dict]:
    response = backend[0].get(
        "/api/v1/operator/mitigation/audit",
        headers=_operator_headers(),
        params={"node": node_name},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _operator_operations(backend, node_name: str) -> list[dict]:
    response = backend[0].get(
        "/api/v1/operator/mitigation/operations",
        headers=_operator_headers(),
        params={"node": node_name},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _operator_operation(backend, action_id: str) -> dict:
    response = backend[0].get(
        f"/api/v1/operator/mitigation/operations/{action_id}",
        headers=_operator_headers(),
    )
    assert response.status_code == 200, response.text
    return response.json()


def _operator_update_policy(backend, node_name: str, payload: dict) -> dict:
    response = backend[0].put(
        f"/api/v1/operator/nodes/{node_name}/policy",
        headers=_operator_headers(),
        json=payload,
    )
    assert response.status_code == 200, response.text
    return response.json()


def _operator_decide(backend, action_id: str, decision: str) -> dict:
    response = backend[0].post(
        f"/api/v1/operator/mitigation/approvals/{action_id}/decision",
        headers=_operator_headers(),
        json={"decision": decision},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _operator_operation_post(
    backend, action_id: str, command: str, body: dict
) -> object:
    return backend[0].post(
        f"/api/v1/operator/mitigation/operations/{action_id}/{command}",
        headers=_operator_headers(),
        json=body,
    )


def _prepare_report(backend, tmp_path: Path, indicator: str):
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    _submit_report(backend, origin, indicator)
    sync = _sync(backend, receiver, state_root)
    assert sync["received"] == 1 and sync["rejected"] == 0
    return state_root, receiver, origin


class _FlakyClient:
    """Wrap a real BackendClient and inject transport loss at chosen steps."""

    def __init__(self, inner: BackendClient) -> None:
        self.inner = inner
        self.fail_list_operations = False
        self.fail_claim_after_send = False
        self.fail_report = False

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def close(self) -> None:
        self.inner.close()

    def list_operations(self, *args, **kwargs):
        if self.fail_list_operations:
            self.fail_list_operations = False
            raise TransientBackendError("backend unavailable during list")
        return self.inner.list_operations(*args, **kwargs)

    def claim_operation(self, action_id, payload):
        response = self.inner.claim_operation(action_id, payload)
        if self.fail_claim_after_send:
            self.fail_claim_after_send = False
            raise TransientBackendError("connection lost after claim was sent")
        return response

    def report_attempt_result(self, action_id, attempt_id, payload):
        if self.fail_report:
            self.fail_report = False
            raise TransientBackendError("connection lost after local execution")
        return self.inner.report_attempt_result(action_id, attempt_id, payload)


def test_auto_cycle_registers_claims_executes_reports_and_audits(
    backend, tmp_path: Path
) -> None:
    state_root, receiver, _origin = _prepare_report(
        backend, tmp_path, "203.0.113.50"
    )
    result = _run_cycle(backend, receiver, state_root)
    operations = result["operations"]
    assert operations["sync_error"] is None
    assert operations["sync_error_type"] is None
    assert operations["operations_registered"] == 1
    assert operations["attempts_claimed"] == 1
    assert operations["results_reported"] == 1
    assert result["approved_execution"] == {
        "executed": 1,
        "simulated_blocks_created": 1,
        "blocked": 0,
    }
    assert result["total_simulated_blocks"] == 1
    assert result["audit_pending"] == 0

    summary = _summary(receiver, state_root)
    assert summary["schema_versions"] == [1, 2]
    assert len(summary["actions"]) == 1
    action = summary["actions"][0]
    assert action["status"] == "executed"
    assert len(summary["simulated_blocks"]) == 1
    block = summary["simulated_blocks"][0]
    assert len(summary["operations"]) == 1
    link = summary["operations"][0]
    assert link["state"] == "succeeded"
    assert link["action_id"] == action["action_id"]
    assert len(summary["attempts"]) == 1
    local_attempt = summary["attempts"][0]
    assert local_attempt["status"] == "succeeded"
    assert local_attempt["report_synced"] == 1
    assert local_attempt["block_id"] == block["block_id"]
    assert summary["transitions"]
    assert all(item["action_id"] == action["action_id"] for item in summary["transitions"])

    backend_ops = _operator_operations(backend, "node-a")
    assert len(backend_ops) == 1
    assert backend_ops[0]["state"] == "succeeded"
    assert backend_ops[0]["result_outcome"] == "succeeded"
    assert backend_ops[0]["retry"]["attempt_count"] == 1
    detail = _operator_operation(backend, backend_ops[0]["action_id"])
    assert len(detail["attempts"]) == 1
    assert detail["attempts"][0]["status"] == "succeeded"
    assert detail["attempts"][0]["block_id"] == block["block_id"]
    assert detail["permitted_recovery_actions"] == []
    states = [item["new_state"] for item in detail["transitions"]]
    assert states == [
        "requested",
        "policy_validation",
        "ready",
        "executing",
        "succeeded",
    ]
    reasons = [item["reason_code"] for item in detail["transitions"]]
    assert reasons == [
        "operation_created",
        "operation_requested",
        "auto_policy_validated",
        "execution_claimed",
        "execution_succeeded",
    ]
    assert all(item["occurred_at"] for item in detail["transitions"])

    mirrored = _operator_audit(backend, "node-a")
    assert {item["event_id"] for item in mirrored} == {
        event["event_id"] for event in summary["events"]
    }
    mirrored_actions = {item["action"] for item in mirrored}
    assert "action.executed" in mirrored_actions
    assert "attempt.result_reported" in mirrored_actions or "action.executed" in mirrored_actions

    # Secrets and credentials never appear in persisted/audited M7 state.
    serialized = json.dumps(
        {"summary": summary, "detail": detail, "audit": mirrored},
        default=str,
    )
    assert OPERATOR_TOKEN not in serialized
    assert str(backend[2]["node-a"]["api_key"]) not in serialized
    assert receiver.api_key not in serialized

    # Repeating the cycle is idempotent: no new attempt, block, transition or audit.
    restarted = load_identity(state_root / "node-a" / "identity.json")
    second = _run_cycle(backend, restarted, state_root)
    assert second["operations"]["operations_registered"] == 0
    assert second["operations"]["attempts_claimed"] == 0
    assert second["operations"]["results_reported"] == 0
    assert second["approved_execution"]["simulated_blocks_created"] == 0
    assert second["audit_uploaded"] == 0
    assert second["total_simulated_blocks"] == 1
    detail_again = _operator_operation(backend, backend_ops[0]["action_id"])
    assert len(detail_again["attempts"]) == 1
    assert len(detail_again["transitions"]) == len(detail["transitions"])
    assert len(_operator_audit(backend, "node-a")) == len(mirrored)
    summary_again = _summary(restarted, state_root)
    assert len(summary_again["attempts"]) == 1


def test_approval_mode_waits_for_operator_then_executes_rejects_and_cancels(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    _operator_update_policy(
        backend, "node-a", {"expected_version": 1, "mode": "approval"}
    )

    # Pending approval: operation registered centrally but never claimed.
    _submit_report(backend, origin, "203.0.113.51")
    _sync(backend, receiver, state_root)
    first = _run_cycle(backend, receiver, state_root)
    assert first["evaluation"]["pending_approvals_created"] == 1
    assert first["evaluation"]["simulated_blocks_created"] == 0
    assert first["approvals"]["submitted"] == 1
    assert first["approved_execution"] == {
        "executed": 0,
        "simulated_blocks_created": 0,
        "blocked": 0,
    }
    assert first["operations"]["attempts_claimed"] == 0
    assert first["total_simulated_blocks"] == 0
    summary = _summary(receiver, state_root)
    action = summary["actions"][0]
    assert action["status"] == "pending_approval"
    assert summary["operations"][0]["state"] == "awaiting_approval"
    assert summary["attempts"] == []
    backend_op = _operator_operation(backend, action["action_id"])
    assert backend_op["state"] == "awaiting_approval"
    assert backend_op["attempts"] == []

    _operator_decide(backend, action["action_id"], "approve")
    second = _run_cycle(backend, receiver, state_root)
    assert second["approvals"]["approved"] == 1
    assert second["approved_execution"]["executed"] == 1
    assert second["approved_execution"]["simulated_blocks_created"] == 1
    summary = _summary(receiver, state_root)
    assert summary["actions"][0]["status"] == "executed"
    assert len(summary["simulated_blocks"]) == 1
    assert summary["operations"][0]["state"] == "succeeded"
    assert summary["attempts"][0]["status"] == "succeeded"
    backend_op = _operator_operation(backend, action["action_id"])
    assert backend_op["state"] == "succeeded"
    assert backend_op["transitions"][-1]["reason_code"] == "execution_succeeded"

    # Rejected approval never executes locally or centrally.
    _submit_report(backend, origin, "203.0.113.52")
    _sync(backend, receiver, state_root)
    rejected_cycle = _run_cycle(backend, receiver, state_root)
    assert rejected_cycle["approvals"]["submitted"] == 1
    summary = _summary(receiver, state_root)
    rejected_action = next(
        item for item in summary["actions"] if item["threat_indicator"] == "203.0.113.52"
    )
    assert rejected_action["status"] == "pending_approval"
    _operator_decide(backend, rejected_action["action_id"], "reject")
    rejected_result = _run_cycle(backend, receiver, state_root)
    assert rejected_result["approvals"]["rejected"] == 1
    assert rejected_result["approved_execution"]["executed"] == 0
    summary = _summary(receiver, state_root)
    rejected_after = next(
        item for item in summary["actions"] if item["threat_indicator"] == "203.0.113.52"
    )
    assert rejected_after["status"] == "rejected"
    assert len(summary["simulated_blocks"]) == 1
    rejected_op = _operator_operation(backend, rejected_after["action_id"])
    assert rejected_op["state"] == "rejected"
    assert rejected_op["attempts"] == []
    assert rejected_op["result_outcome"] is None

    # Operator cancellation is reflected locally and never executes.
    _submit_report(backend, origin, "203.0.113.53")
    _sync(backend, receiver, state_root)
    pending_cycle = _run_cycle(backend, receiver, state_root)
    assert pending_cycle["approvals"]["submitted"] == 1
    summary = _summary(receiver, state_root)
    cancel_action = next(
        item for item in summary["actions"] if item["threat_indicator"] == "203.0.113.53"
    )
    cancel_response = _operator_operation_post(
        backend, cancel_action["action_id"], "cancel", {"reason": "not needed"}
    )
    assert cancel_response.status_code == 200, cancel_response.text
    assert cancel_response.json()["operation"]["state"] == "cancelled"
    cancelled_cycle = _run_cycle(backend, receiver, state_root)
    assert cancelled_cycle["operations"]["cancelled"] == 1
    assert cancelled_cycle["approved_execution"]["executed"] == 0
    summary = _summary(receiver, state_root)
    cancelled_after = next(
        item for item in summary["actions"] if item["threat_indicator"] == "203.0.113.53"
    )
    assert cancelled_after["status"] == "cancelled"
    assert len(summary["simulated_blocks"]) == 1
    cancelled_op = _operator_operation(backend, cancel_action["action_id"])
    assert cancelled_op["state"] == "cancelled"
    assert cancelled_op["attempts"] == []
    assert cancelled_op["transitions"][-1]["reason_code"] == "operator_cancelled"


def test_transient_failure_respects_backoff_persists_and_retries_after_restart(
    backend, tmp_path: Path, monkeypatch
) -> None:
    state_root, receiver, _origin = _prepare_report(
        backend, tmp_path, "203.0.113.60"
    )
    monkeypatch.setenv("AEGIS_SIMULATED_FAILURE_CLASS", "transient")
    monkeypatch.setenv("AEGIS_SIMULATED_FAILURE_CODE", "simulated_transient_failure")
    failed_cycle = _run_cycle(backend, receiver, state_root)
    assert failed_cycle["operations"]["sync_error"] is None
    assert failed_cycle["operations"]["attempts_claimed"] == 1
    assert failed_cycle["operations"]["results_reported"] == 1
    assert failed_cycle["approved_execution"]["executed"] == 0
    assert failed_cycle["approved_execution"]["simulated_blocks_created"] == 0
    assert failed_cycle["total_simulated_blocks"] == 0

    summary = _summary(receiver, state_root)
    action = summary["actions"][0]
    action_id = action["action_id"]
    assert action["status"] == "approved"
    assert summary["simulated_blocks"] == []
    assert len(summary["attempts"]) == 1
    attempt = summary["attempts"][0]
    assert attempt["status"] == "failed"
    assert attempt["failure_class"] == "transient"
    assert attempt["failure_code"] == "simulated_transient_failure"
    assert attempt["report_synced"] == 1
    assert attempt["block_id"] is None
    assert summary["operations"][0]["state"] == "failed"
    assert summary["operations"][0]["retry_eligible"] == 1
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "failed"
    assert backend_op["result_outcome"] == "failed"
    assert backend_op["retry"]["attempt_count"] == 1
    assert backend_op["retry"]["retry_eligible"] is True
    assert backend_op["retry"]["last_failure_class"] == "transient"
    assert backend_op["retry"]["last_failure_code"] == "simulated_transient_failure"
    assert backend_op["retry"]["next_retry_at"] is not None
    assert backend_op["retry"]["backoff_seconds"] == 5
    assert len(backend_op["attempts"]) == 1
    assert backend_op["attempts"][0]["status"] == "failed"

    # Inside backoff the backend claim gate denies without registering an attempt.
    early_cycle = _run_cycle(
        backend, load_identity(state_root / "node-a" / "identity.json"), state_root
    )
    assert early_cycle["operations"]["attempts_claimed"] == 0
    assert early_cycle["operations"]["sync_error"] is None
    assert early_cycle["approved_execution"]["simulated_blocks_created"] == 0
    summary = _summary(receiver, state_root)
    assert len(summary["attempts"]) == 1
    assert len(_operator_operation(backend, action_id)["attempts"]) == 1

    # Simulate restart and elapsed backoff, then retry succeeds exactly once.
    monkeypatch.delenv("AEGIS_SIMULATED_FAILURE_CLASS", raising=False)
    monkeypatch.delenv("AEGIS_SIMULATED_FAILURE_CODE", raising=False)
    with backend[0].app.state.session_factory() as session:
        op_row = session.get(MitigationOperation, uuid.UUID(action_id))
        assert op_row is not None
        op_row.next_retry_at = datetime(2020, 1, 1, tzinfo=timezone.utc)
        session.commit()
    restarted = load_identity(state_root / "node-a" / "identity.json")
    retry_cycle = _run_cycle(backend, restarted, state_root)
    assert retry_cycle["operations"]["attempts_claimed"] == 1
    assert retry_cycle["operations"]["results_reported"] == 1
    assert retry_cycle["approved_execution"]["executed"] == 1
    assert retry_cycle["approved_execution"]["simulated_blocks_created"] == 1
    assert retry_cycle["total_simulated_blocks"] == 1
    summary = _summary(restarted, state_root)
    assert summary["actions"][0]["status"] == "executed"
    assert len(summary["simulated_blocks"]) == 1
    assert [item["status"] for item in summary["attempts"]] == ["failed", "succeeded"]
    assert all(item["report_synced"] == 1 for item in summary["attempts"])
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "succeeded"
    assert backend_op["retry"]["attempt_count"] == 2
    assert [item["status"] for item in backend_op["attempts"]] == ["failed", "succeeded"]
    assert [item["attempt_number"] for item in backend_op["attempts"]] == [1, 2]
    assert backend_op["attempts"][1]["block_id"] == summary["simulated_blocks"][0]["block_id"]


def test_permanent_failure_is_not_retried_and_uncertain_requires_operator_recovery(
    backend, tmp_path: Path, monkeypatch
) -> None:
    state_root, receiver, origin = _prepare_report(
        backend, tmp_path, "203.0.113.70"
    )
    monkeypatch.setenv("AEGIS_SIMULATED_FAILURE_CLASS", "permanent")
    monkeypatch.setenv("AEGIS_SIMULATED_FAILURE_CODE", "simulated_permanent_failure")
    permanent_cycle = _run_cycle(backend, receiver, state_root)
    assert permanent_cycle["operations"]["results_reported"] == 1
    assert permanent_cycle["approved_execution"]["executed"] == 0
    assert permanent_cycle["total_simulated_blocks"] == 0
    summary = _summary(receiver, state_root)
    action_id = summary["actions"][0]["action_id"]
    assert summary["attempts"][0]["status"] == "failed"
    assert summary["attempts"][0]["failure_class"] == "permanent"
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "failed"
    assert backend_op["retry"]["retry_eligible"] is False
    assert backend_op["retry"]["next_retry_at"] is None
    assert backend_op["retry"]["last_failure_class"] == "permanent"

    again = _run_cycle(backend, receiver, state_root)
    assert again["operations"]["attempts_claimed"] == 0
    assert again["approved_execution"]["executed"] == 0
    assert len(_summary(receiver, state_root)["attempts"]) == 1
    assert len(_operator_operation(backend, action_id)["attempts"]) == 1
    retry_response = _operator_operation_post(
        backend, action_id, "retry", {"reason": "should be denied"}
    )
    assert retry_response.status_code == 409
    assert retry_response.json()["error"]["code"] == "retry_not_eligible"

    # Uncertain simulated outcome requires explicit recovery before any retry.
    monkeypatch.delenv("AEGIS_SIMULATED_FAILURE_CLASS", raising=False)
    monkeypatch.delenv("AEGIS_SIMULATED_FAILURE_CODE", raising=False)
    _submit_report(backend, origin, "203.0.113.71")
    _sync(backend, receiver, state_root)
    monkeypatch.setenv("AEGIS_SIMULATED_FAILURE_CLASS", "uncertain")
    monkeypatch.setenv("AEGIS_SIMULATED_FAILURE_CODE", "simulated_uncertain_outcome")
    uncertain_cycle = _run_cycle(backend, receiver, state_root)
    assert uncertain_cycle["operations"]["results_reported"] == 1
    assert uncertain_cycle["approved_execution"]["executed"] == 0
    assert uncertain_cycle["total_simulated_blocks"] == 0
    summary = _summary(receiver, state_root)
    uncertain_action = next(
        item for item in summary["actions"] if item["threat_indicator"] == "203.0.113.71"
    )
    uncertain_id = uncertain_action["action_id"]
    assert uncertain_action["status"] == "approved"
    assert len(summary["simulated_blocks"]) == 0
    uncertain_attempts = [
        item for item in summary["attempts"] if item["action_id"] == uncertain_id
    ]
    assert len(uncertain_attempts) == 1
    assert uncertain_attempts[0]["status"] == "uncertain"
    assert uncertain_attempts[0]["failure_class"] == "uncertain"
    backend_op = _operator_operation(backend, uncertain_id)
    assert backend_op["state"] == "recovery_required"
    assert backend_op["observed_state"] == "uncertain"
    assert backend_op["result_outcome"] is None
    assert backend_op["attempts"][0]["status"] == "uncertain"
    assert backend_op["permitted_recovery_actions"] == ["mark_failed", "cancel"]

    # Once the simulated fault is cleared, the next healthy cycle reconciles the
    # agent's concrete local evidence (no block exists) without executing.
    monkeypatch.delenv("AEGIS_SIMULATED_FAILURE_CLASS", raising=False)
    monkeypatch.delenv("AEGIS_SIMULATED_FAILURE_CODE", raising=False)
    reconcile_cycle = _run_cycle(backend, receiver, state_root)
    assert reconcile_cycle["operations"]["reconciled"] == 1
    assert reconcile_cycle["approved_execution"]["executed"] == 0
    assert reconcile_cycle["total_simulated_blocks"] == 0
    assert len(_operator_operation(backend, uncertain_id)["attempts"]) == 1

    reconciled = _operator_operation(backend, uncertain_id)
    assert reconciled["state"] == "recovery_required"
    assert reconciled["observed_state"] == "not_executed"
    assert reconciled["permitted_recovery_actions"] == ["requeue", "mark_failed", "cancel"]
    requeue = _operator_operation_post(
        backend, uncertain_id, "recovery-decision", {"decision": "requeue", "reason": "safe"}
    )
    assert requeue.status_code == 200, requeue.text
    assert requeue.json()["operation"]["state"] == "ready"

    recovered_cycle = _run_cycle(backend, receiver, state_root)
    assert recovered_cycle["operations"]["attempts_claimed"] == 1
    assert recovered_cycle["approved_execution"]["executed"] == 1
    assert recovered_cycle["approved_execution"]["simulated_blocks_created"] == 1
    assert recovered_cycle["total_simulated_blocks"] == 1
    backend_op = _operator_operation(backend, uncertain_id)
    assert backend_op["state"] == "succeeded"
    assert [item["attempt_number"] for item in backend_op["attempts"]] == [1, 2]
    assert [item["status"] for item in backend_op["attempts"]] == ["uncertain", "succeeded"]
    summary = _summary(receiver, state_root)
    assert len(summary["simulated_blocks"]) == 1
    assert sum(1 for action in summary["actions"] if action["status"] == "executed") == 1


def test_disconnect_after_local_execution_reports_pending_result_on_reconnect(
    backend, tmp_path: Path
) -> None:
    state_root, receiver, _origin = _prepare_report(
        backend, tmp_path, "203.0.113.80"
    )
    real = _agent_client(backend, receiver)
    flaky = _FlakyClient(real)
    flaky.fail_report = True
    try:
        first = _run_cycle(backend, receiver, state_root, client=flaky)
    finally:
        flaky.close()
    assert first["operations"]["sync_error_type"] == "TransientBackendError"
    assert first["approved_execution"]["executed"] == 1
    assert first["approved_execution"]["simulated_blocks_created"] == 1
    summary = _summary(receiver, state_root)
    action_id = summary["actions"][0]["action_id"]
    assert len(summary["simulated_blocks"]) == 1
    assert summary["attempts"][0]["status"] == "succeeded"
    assert summary["attempts"][0]["report_synced"] == 0
    # Backend never assumed success from the granted claim alone.
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "executing"
    assert backend_op["attempts"][0]["status"] == "claimed"
    assert backend_op["result_outcome"] is None

    # Reconnect (after agent restart) reports the persisted local block once.
    restarted = load_identity(state_root / "node-a" / "identity.json")
    second = _run_cycle(backend, restarted, state_root)
    assert second["operations"]["sync_error"] is None
    assert second["operations"]["results_reported"] == 1
    assert second["approved_execution"]["simulated_blocks_created"] == 0
    assert second["total_simulated_blocks"] == 1
    summary = _summary(restarted, state_root)
    assert summary["attempts"][0]["report_synced"] == 1
    assert len(summary["attempts"]) == 1
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "succeeded"
    assert len(backend_op["attempts"]) == 1
    assert backend_op["attempts"][0]["status"] == "succeeded"
    assert backend_op["attempts"][0]["block_id"] == summary["simulated_blocks"][0]["block_id"]


def test_lost_claim_response_reconciles_as_not_executed_then_operator_requeues(
    backend, tmp_path: Path
) -> None:
    state_root, receiver, _origin = _prepare_report(
        backend, tmp_path, "203.0.113.81"
    )
    real = _agent_client(backend, receiver)
    flaky = _FlakyClient(real)
    flaky.fail_claim_after_send = True
    try:
        first = _run_cycle(backend, receiver, state_root, client=flaky)
    finally:
        flaky.close()
    assert first["operations"]["sync_error_type"] == "TransientBackendError"
    assert first["approved_execution"]["executed"] == 0
    assert first["total_simulated_blocks"] == 0
    summary = _summary(receiver, state_root)
    action_id = summary["actions"][0]["action_id"]
    assert summary["actions"][0]["status"] == "approved"
    assert summary["attempts"] == []
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "executing"
    assert len(backend_op["attempts"]) == 1

    # Next cycle observes the EXECUTING operation and reconciles safely.
    reconciled_cycle = _run_cycle(backend, receiver, state_root)
    assert reconciled_cycle["operations"]["sync_error"] is None
    assert reconciled_cycle["operations"]["reconciled"] == 1
    assert reconciled_cycle["approved_execution"]["executed"] == 0
    assert reconciled_cycle["total_simulated_blocks"] == 0
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "recovery_required"
    assert backend_op["observed_state"] == "not_executed"
    assert backend_op["attempts"][0]["status"] == "uncertain"
    summary = _summary(receiver, state_root)
    assert len(summary["attempts"]) == 1
    assert summary["attempts"][0]["status"] == "uncertain"
    assert summary["simulated_blocks"] == []

    requeue = _operator_operation_post(
        backend, action_id, "recovery-decision", {"decision": "requeue"}
    )
    assert requeue.status_code == 200, requeue.text
    final_cycle = _run_cycle(backend, receiver, state_root)
    assert final_cycle["operations"]["attempts_claimed"] == 1
    assert final_cycle["approved_execution"]["executed"] == 1
    assert final_cycle["total_simulated_blocks"] == 1
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "succeeded"
    assert [item["status"] for item in backend_op["attempts"]] == ["uncertain", "succeeded"]


def test_local_migrations_upgrade_m6_store_preserve_rows_and_roll_back_failures(
    tmp_path: Path,
) -> None:
    path = tmp_path / "agent" / "mitigation.sqlite3"
    node_id = uuid.uuid4()
    snapshot = PolicySnapshot(
        mode=PolicyMode.AUTO, allowlist=[], kill_switch=False, version=3
    )
    with MitigationStore(path) as store:
        assert store.save_policy_snapshot(node_id, snapshot, source="test") is True
        assert store.schema_versions() == [1, 2]
        event_count = len(store.summary(node_id)["events"])

    # Simulate an M6 mitigation.sqlite3 file: baseline tables and rows exist,
    # but no local migration ledger or M7 tables have ever been created.
    connection = sqlite3.connect(path)
    try:
        for table in (
            "local_lifecycle_transitions",
            "local_attempts",
            "operation_links",
            "schema_migrations",
        ):
            connection.execute(f"DROP TABLE IF EXISTS {table}")
        connection.commit()
    finally:
        connection.close()

    with MitigationStore(path) as store:
        assert store.schema_versions() == [1, 2]
        assert store.load_policy(node_id) == snapshot
        summary = store.summary(node_id)
        assert len(summary["events"]) == event_count
        assert summary["operations"] == []
        assert summary["attempts"] == []
        assert summary["transitions"] == []
    # Re-opening is a repeatable no-op.
    with MitigationStore(path) as store:
        assert store.schema_versions() == [1, 2]
        assert len(store.summary(node_id)["events"]) == event_count

    # A failing local migration rolls back its DDL and marker, then retries safely.
    memory = sqlite3.connect(":memory:")
    try:
        with pytest.raises(sqlite3.OperationalError):
            run_local_migrations(
                memory,
                [
                    (1, "baseline_probe", ("CREATE TABLE probe (id INTEGER PRIMARY KEY)",)),
                    (
                        2,
                        "failing_probe",
                        (
                            "CREATE TABLE half_created (id INTEGER)",
                            "THIS IS NOT VALID SQL",
                        ),
                    ),
                ],
            )
        versions = [
            row[0]
            for row in memory.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()
        ]
        assert versions == [1]
        tables = {
            row[0]
            for row in memory.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert "probe" in tables
        assert "half_created" not in tables
        newly = run_local_migrations(
            memory,
            [
                (1, "baseline_probe", ("CREATE TABLE probe (id INTEGER PRIMARY KEY)",)),
                (
                    2,
                    "recovered_probe",
                    ("CREATE TABLE half_created (id INTEGER)",),
                ),
            ],
        )
        assert newly == [2]
        versions = [
            row[0]
            for row in memory.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()
        ]
        assert versions == [1, 2]
    finally:
        memory.close()


def test_agent_cli_operations_output_and_deferred_sync_error_exit_codes(
    backend, tmp_path: Path, monkeypatch, capsys
) -> None:
    state_root = tmp_path / "agents"
    test_client, _settings, seeds = backend

    def factory(backend_url, api_key, *, timeout=5.0, **_kwargs):
        return BackendClient(
            backend_url,
            api_key,
            timeout=timeout,
            http_client=test_client,
        )

    monkeypatch.setattr(cli_module, "BackendClient", factory)
    assert (
        cli_module.main(
            [
                "run",
                "--name",
                "node-a",
                "--seed-file",
                str(seeds["node-a"]["seed_file"]),
                "--state-root",
                str(state_root),
                "--once",
                "--log-level",
                "ERROR",
            ]
        )
        == 0
    )
    capsys.readouterr()
    origin = _register_agent(backend, state_root, "node-b")
    _submit_report(backend, origin, "203.0.113.90")
    assert (
        cli_module.main(
            [
                "sync-intel",
                "--name",
                "node-a",
                "--state-root",
                str(state_root),
                "--log-level",
                "ERROR",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Inject a transient failure during operation listing: the local decision
    # is persisted and the deferred error maps to exit code 2.
    failing_wrapper: dict[str, _FlakyClient] = {}

    def failing_factory(backend_url, api_key, *, timeout=5.0, **_kwargs):
        inner = BackendClient(
            backend_url, api_key, timeout=timeout, http_client=test_client
        )
        flaky = _FlakyClient(inner)
        flaky.fail_list_operations = True
        failing_wrapper["client"] = flaky
        return flaky

    monkeypatch.setattr(cli_module, "BackendClient", failing_factory)
    assert (
        cli_module.main(
            [
                "mitigate",
                "--name",
                "node-a",
                "--state-root",
                str(state_root),
                "--log-level",
                "ERROR",
            ]
        )
        == 2
    )
    failed_output = json.loads(capsys.readouterr().out)
    assert failed_output["operations"]["sync_error_type"] == "TransientBackendError"
    assert failed_output["approved_execution"]["executed"] == 0
    assert _summary(load_identity(state_root / "node-a" / "identity.json"), state_root)[
        "simulated_blocks"
    ] == []

    # The next healthy CLI cycle registers/claims/executes and reports success.
    monkeypatch.setattr(cli_module, "BackendClient", factory)
    assert (
        cli_module.main(
            [
                "mitigate",
                "--name",
                "node-a",
                "--state-root",
                str(state_root),
                "--log-level",
                "ERROR",
            ]
        )
        == 0
    )
    healthy_output = json.loads(capsys.readouterr().out)
    assert healthy_output["operations"]["operations_registered"] == 1
    assert healthy_output["operations"]["attempts_claimed"] == 1
    assert healthy_output["approved_execution"]["executed"] == 1
    assert healthy_output["audit_pending"] == 0

    assert (
        cli_module.main(
            [
                "show-mitigations",
                "--name",
                "node-a",
                "--state-root",
                str(state_root),
            ]
        )
        == 0
    )
    shown = json.loads(capsys.readouterr().out)
    assert shown["schema_versions"] == [1, 2]
    assert len(shown["operations"]) == 1
    assert shown["operations"][0]["state"] == "succeeded"
    assert len(shown["attempts"]) == 1
    assert shown["attempts"][0]["status"] == "succeeded"
    assert shown["attempts"][0]["report_synced"] == 1
    assert shown["transitions"]
    assert len(shown["actions"]) == 1
    assert len(shown["simulated_blocks"]) == 1


def _operator_kill_switch(
    backend, node_name: str, expected_version: int, enabled: bool
) -> dict:
    response = backend[0].post(
        f"/api/v1/operator/nodes/{node_name}/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": expected_version, "enabled": enabled},
    )
    assert response.status_code == 200, response.text
    return response.json()


class _PolicyMutatingClient:
    """Bump backend policy version between the agent's fetch and claim."""

    def __init__(self, inner: BackendClient, test_client) -> None:
        self.inner = inner
        self.test_client = test_client
        self.mutate_once = True

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def close(self) -> None:
        self.inner.close()

    def claim_operation(self, action_id, payload):
        if self.mutate_once:
            self.mutate_once = False
            response = self.test_client.put(
                "/api/v1/operator/nodes/node-a/policy",
                headers=_operator_headers(),
                json={
                    "expected_version": 1,
                    "allowlist": ["203.0.113.240/32"],
                },
            )
            assert response.status_code == 200, response.text
        return self.inner.claim_operation(action_id, payload)


def test_kill_switch_enabled_during_approval_orchestration_blocks_until_disabled(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    _operator_update_policy(
        backend, "node-a", {"expected_version": 1, "mode": "approval"}
    )
    _submit_report(backend, origin, "203.0.113.100")
    _sync(backend, receiver, state_root)
    first = _run_cycle(backend, receiver, state_root)
    assert first["operations"]["attempts_claimed"] == 0
    summary = _summary(receiver, state_root)
    action_id = summary["actions"][0]["action_id"]
    assert summary["operations"][0]["state"] == "awaiting_approval"

    _operator_decide(backend, action_id, "approve")
    _operator_kill_switch(backend, "node-a", 2, True)

    # Fresh snapshot has the kill switch: no claim or attempt is sent.
    blocked_cycle = _run_cycle(backend, receiver, state_root)
    assert blocked_cycle["operations"]["sync_error"] is None
    assert blocked_cycle["operations"]["attempts_claimed"] == 0
    assert blocked_cycle["approved_execution"] == {
        "executed": 0,
        "simulated_blocks_created": 0,
        "blocked": 1,
    }
    assert blocked_cycle["total_simulated_blocks"] == 0
    summary = _summary(receiver, state_root)
    assert summary["actions"][0]["status"] == "approved"
    assert summary["attempts"] == []
    assert summary["simulated_blocks"] == []
    assert summary["operations"][0]["state"] == "approved"
    blocked_events = [
        event
        for event in summary["events"]
        if event["action"] == "action.execution_blocked"
    ]
    assert [(e["details"]["reason_code"], e["details"]["policy_version"]) for e in blocked_events] == [
        ("kill_switch", 3)
    ]
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "approved"
    assert backend_op["attempts"] == []
    assert backend_op["result_outcome"] is None

    # Repeating while still blocked does not duplicate the audited block.
    again = _run_cycle(backend, receiver, state_root)
    assert again["operations"]["attempts_claimed"] == 0
    assert again["approved_execution"]["blocked"] == 0
    assert len(_operator_operation(backend, action_id)["attempts"]) == 0

    _operator_kill_switch(backend, "node-a", 3, False)
    resumed = _run_cycle(backend, receiver, state_root)
    assert resumed["operations"]["attempts_claimed"] == 1
    assert resumed["approved_execution"] == {
        "executed": 1,
        "simulated_blocks_created": 1,
        "blocked": 0,
    }
    assert resumed["total_simulated_blocks"] == 1
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "succeeded"
    assert len(backend_op["attempts"]) == 1
    assert "execution_claimed" in [t["reason_code"] for t in backend_op["transitions"]]


def test_stale_policy_claim_denial_does_not_execute_or_leak_attempt(
    backend, tmp_path: Path
) -> None:
    state_root, receiver, _origin = _prepare_report(
        backend, tmp_path, "203.0.113.110"
    )
    real = _agent_client(backend, receiver)
    mutating = _PolicyMutatingClient(real, backend[0])
    try:
        denied_cycle = _run_cycle(backend, receiver, state_root, client=mutating)
    finally:
        mutating.close()
    assert denied_cycle["operations"]["sync_error"] is None
    assert denied_cycle["operations"]["attempts_claimed"] == 0
    assert denied_cycle["operations"]["results_reported"] == 0
    assert denied_cycle["approved_execution"] == {
        "executed": 0,
        "simulated_blocks_created": 0,
        "blocked": 1,
    }
    assert denied_cycle["total_simulated_blocks"] == 0

    summary = _summary(receiver, state_root)
    action = summary["actions"][0]
    action_id = action["action_id"]
    assert action["status"] == "approved"
    assert summary["attempts"] == []
    assert summary["simulated_blocks"] == []
    link = summary["operations"][0]
    assert link["state"] == "ready"
    assert link["current_attempt_id"] is None
    blocked_events = [
        event
        for event in summary["events"]
        if event["action"] == "action.execution_blocked"
    ]
    assert [
        (e["details"]["reason_code"], e["details"]["policy_version"])
        for e in blocked_events
    ] == [("stale_policy", 1)]
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "ready"
    assert backend_op["attempts"] == []

    # The next cycle fetches the fresh policy version and executes exactly once.
    healthy = _run_cycle(backend, receiver, state_root)
    assert healthy["operations"]["sync_error"] is None
    assert healthy["operations"]["attempts_claimed"] == 1
    assert healthy["operations"]["results_reported"] == 1
    assert healthy["approved_execution"] == {
        "executed": 1,
        "simulated_blocks_created": 1,
        "blocked": 0,
    }
    assert healthy["total_simulated_blocks"] == 1
    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "succeeded"
    assert len(backend_op["attempts"]) == 1
    assert backend_op["attempts"][0]["status"] == "succeeded"
    assert len(_summary(receiver, state_root)["simulated_blocks"]) == 1


def test_backend_restart_recovery_requires_explicit_confirm_after_local_success(
    backend, tmp_path: Path
) -> None:
    from aegis_backend.services.orchestration import recover_incomplete_operations

    state_root, receiver, _origin = _prepare_report(
        backend, tmp_path, "203.0.113.120"
    )
    real = _agent_client(backend, receiver)
    flaky = _FlakyClient(real)
    flaky.fail_report = True
    try:
        first = _run_cycle(backend, receiver, state_root, client=flaky)
    finally:
        flaky.close()
    assert first["operations"]["sync_error_type"] == "TransientBackendError"
    assert first["approved_execution"]["executed"] == 1
    summary = _summary(receiver, state_root)
    action_id = summary["actions"][0]["action_id"]
    block_id = summary["simulated_blocks"][0]["block_id"]
    assert summary["attempts"][0]["status"] == "succeeded"
    assert summary["attempts"][0]["report_synced"] == 0
    assert _operator_operation(backend, action_id)["state"] == "executing"

    # Backend restart detects the interrupted EXECUTING operation; it is never
    # assumed successful from the granted claim or the agent's local block.
    with backend[0].app.state.session_factory() as session:
        recovered = recover_incomplete_operations(session)
        assert [str(row.action_id) for row in recovered] == [action_id]
        session.commit()
    restarted_op = _operator_operation(backend, action_id)
    assert restarted_op["state"] == "recovery_required"
    assert restarted_op["result_outcome"] is None
    assert restarted_op["observed_state"] is None
    assert restarted_op["permitted_recovery_actions"] == ["mark_failed", "cancel"]
    assert restarted_op["attempts"][0]["status"] == "uncertain"
    assert restarted_op["attempts"][0]["failure_code"] == "backend_restart"
    assert restarted_op["transitions"][-1]["reason_code"] == "backend_restart"

    # The healthy agent reports its persisted block as recovery evidence only;
    # the attempt remains uncertain until an explicit operator decision.
    evidence_cycle = _run_cycle(backend, receiver, state_root)
    assert evidence_cycle["operations"]["sync_error"] is None
    assert evidence_cycle["operations"]["attempts_claimed"] == 0
    assert evidence_cycle["operations"]["results_reported"] == 1
    assert evidence_cycle["approved_execution"]["simulated_blocks_created"] == 0
    assert evidence_cycle["total_simulated_blocks"] == 1
    observed = _operator_operation(backend, action_id)
    assert observed["state"] == "recovery_required"
    assert observed["observed_state"] == "succeeded"
    assert observed["observed_block_id"] == block_id
    assert observed["attempts"][0]["status"] == "uncertain"
    assert observed["permitted_recovery_actions"] == ["confirm_succeeded", "cancel"]
    summary = _summary(receiver, state_root)
    assert len(summary["simulated_blocks"]) == 1
    assert summary["attempts"][0]["report_synced"] == 1
    assert summary["operations"][0]["state"] == "recovery_required"

    denied = _operator_operation_post(
        backend, action_id, "recovery-decision", {"decision": "mark_failed"}
    )
    assert denied.status_code == 409
    assert denied.json()["error"]["code"] == "recovery_action_not_permitted"

    confirmed = _operator_operation_post(
        backend,
        action_id,
        "recovery-decision",
        {"decision": "confirm_succeeded", "reason": "local block verified"},
    )
    assert confirmed.status_code == 200, confirmed.text
    assert confirmed.json()["operation"]["state"] == "recovered"
    recovered_op = _operator_operation(backend, action_id)
    assert recovered_op["state"] == "recovered"
    assert recovered_op["result_outcome"] == "succeeded"
    assert recovered_op["permitted_recovery_actions"] == []
    assert recovered_op["attempts"][0]["status"] == "succeeded"
    assert recovered_op["attempts"][0]["block_id"] == block_id
    assert recovered_op["transitions"][-1]["reason_code"] == "recovery_confirmed_succeeded"

    final_cycle = _run_cycle(backend, receiver, state_root)
    assert final_cycle["operations"]["attempts_claimed"] == 0
    assert final_cycle["operations"]["results_reported"] == 0
    assert final_cycle["total_simulated_blocks"] == 1
    summary = _summary(receiver, state_root)
    assert summary["actions"][0]["status"] == "executed"
    assert len(summary["attempts"]) == 1
    assert len(summary["simulated_blocks"]) == 1
    assert summary["operations"][0]["state"] == "recovered"
    assert len(_operator_operation(backend, action_id)["attempts"]) == 1


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _ResultReportGateProxy:
    """Test-local HTTP proxy that can hold an agent's result report in flight."""

    def __init__(self, target_url: str) -> None:
        self.target_url = target_url.rstrip("/")
        self.block_result_report = True
        self.report_blocked = threading.Event()
        self.release_report = threading.Event()
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length else b""
                path = self.path.split("?", 1)[0]
                if (
                    self.command == "POST"
                    and proxy.block_result_report
                    and path.startswith("/api/v1/agent/mitigation/operations/")
                    and path.endswith("/result")
                ):
                    proxy.report_blocked.set()
                    proxy.release_report.wait(timeout=60)
                    payload = b'{"error":{"code":"gate_closed","message":"blocked"}}'
                    try:
                        self.send_response(503)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload)))
                        self.end_headers()
                        self.wfile.write(payload)
                    except OSError:
                        pass
                    return

                headers = {
                    key: value
                    for key, value in self.headers.items()
                    if key.lower()
                    not in {
                        "host",
                        "content-length",
                        "connection",
                        "accept-encoding",
                    }
                }
                headers["Accept-Encoding"] = "identity"
                try:
                    upstream = httpx.request(
                        self.command,
                        proxy.target_url + self.path,
                        headers=headers,
                        content=body,
                        timeout=30.0,
                    )
                except httpx.HTTPError:
                    payload = (
                        b'{"error":{"code":"gate_upstream_error",'
                        b'"message":"upstream unavailable"}}'
                    )
                    self.send_response(502)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                payload = upstream.content
                self.send_response(upstream.status_code)
                for key, value in upstream.headers.items():
                    if key.lower() in {
                        "content-length",
                        "connection",
                        "transfer-encoding",
                        "content-encoding",
                        "date",
                        "server",
                    }:
                        continue
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except OSError:
                    pass

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_DELETE = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.release_report.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def test_real_process_crash_recovery_does_not_duplicate_operation(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[2]
    runtime_dir = tmp_path / "crash_runtime"
    database_path = tmp_path / "crash_backend.db"
    agents_root = tmp_path / "crash_agents"
    backend_port = _free_port()
    backend_url = f"http://127.0.0.1:{backend_port}"
    operator_token = "m7-crash-operator-token"
    proxy = _ResultReportGateProxy(backend_url)
    proxy.start()
    agent_backend_url = f"http://127.0.0.1:{proxy.port}"
    env = os.environ.copy()
    env.update(
        {
            "AEGIS_DATABASE_URL": f"sqlite:///{database_path.as_posix()}",
            "AEGIS_RUNTIME_DIR": str(runtime_dir),
            "AEGIS_AGENT_BACKEND_URL": agent_backend_url,
            "AEGIS_OPERATOR_TOKEN": operator_token,
            "AEGIS_OFFLINE_AFTER_SECONDS": "600",
            "AEGIS_LOG_LEVEL": "ERROR",
        }
    )
    seeded = subprocess.run(
        [sys.executable, "-m", "aegis_backend.cli", "seed-nodes"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert seeded.returncode == 0, f"{seeded.stdout}\n{seeded.stderr}"
    seeds_dir = runtime_dir / "seeds"

    backend_handles: list[object] = []
    backend_proc: subprocess.Popen | None = None
    crash_proc: subprocess.Popen | None = None

    def launch_backend(log_name: str) -> subprocess.Popen:
        log_handle = (tmp_path / log_name).open("w", encoding="utf-8")
        backend_handles.append(log_handle)
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "aegis_backend.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(backend_port),
                "--log-level",
                "warning",
            ],
            cwd=repo,
            env=env,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                log_handle.flush()
                raise AssertionError(
                    f"backend exited early ({proc.returncode}): "
                    f"{(tmp_path / log_name).read_text(encoding='utf-8', errors='replace')}"
                )
            try:
                response = httpx.get(f"{backend_url}/health", timeout=1.0)
                if response.status_code == 200:
                    return proc
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        proc.kill()
        raise AssertionError("backend did not become healthy in time")

    def run_agent(args: list[str]) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [sys.executable, "-m", "aegis_agent", *args],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert result.returncode == 0, f"{args}: {result.stdout}\n{result.stderr}"
        return result

    def local_snapshot() -> tuple[list[tuple], list[tuple]]:
        connection = sqlite3.connect(agents_root / "node-a" / "mitigation.sqlite3")
        try:
            blocks = connection.execute(
                "SELECT block_id, action_id FROM simulated_blocks"
            ).fetchall()
            attempts = connection.execute(
                "SELECT attempt_id, status, report_synced, block_id "
                "FROM local_attempts"
            ).fetchall()
        finally:
            connection.close()
        return blocks, attempts

    headers = {"Authorization": f"Bearer {operator_token}"}

    def operation_detail(action_id: str) -> dict:
        response = httpx.get(
            f"{backend_url}/api/v1/operator/mitigation/operations/{action_id}",
            headers=headers,
            timeout=5.0,
        )
        assert response.status_code == 200, response.text
        return response.json()

    try:
        backend_proc = launch_backend("crash_backend_1.log")
        for name in ("node-a", "node-b"):
            run_agent(
                [
                    "run",
                    "--name",
                    name,
                    "--seed-file",
                    str(seeds_dir / f"{name}.json"),
                    "--state-root",
                    str(agents_root),
                    "--once",
                    "--log-level",
                    "ERROR",
                ]
            )
        suspicious = run_agent(
            [
                "replay",
                "--name",
                "node-b",
                "--pcap",
                str(repo / "samples" / "pcap" / "port-scan.pcap"),
                "--skip-ml",
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        )
        assert "rule detections: 1" in suspicious.stdout
        reported = run_agent(
            [
                "report",
                "--name",
                "node-b",
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        )
        assert "1 submitted (0 idempotent duplicate(s))" in reported.stdout
        synced = run_agent(
            [
                "sync-intel",
                "--name",
                "node-a",
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        )
        assert "1 received, 0 rejected" in synced.stdout

        crash_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "aegis_agent",
                "mitigate",
                "--name",
                "node-a",
                "--state-root",
                str(agents_root),
                "--timeout",
                "30",
                "--log-level",
                "ERROR",
            ],
            cwd=repo,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        local_db = agents_root / "node-a" / "mitigation.sqlite3"
        deadline = time.monotonic() + 30
        block_persisted = False
        while time.monotonic() < deadline:
            if crash_proc.poll() is not None:
                stdout, stderr = crash_proc.communicate()
                raise AssertionError(
                    f"agent exited before crash point: {stdout}\n{stderr}"
                )
            if local_db.exists():
                try:
                    connection = sqlite3.connect(local_db, timeout=1.0)
                    try:
                        count = connection.execute(
                            "SELECT COUNT(*) FROM simulated_blocks"
                        ).fetchone()[0]
                    finally:
                        connection.close()
                    if count == 1:
                        block_persisted = True
                        break
                except sqlite3.Error:
                    pass
            time.sleep(0.05)
        assert block_persisted
        assert proxy.report_blocked.wait(timeout=10)
        crash_proc.kill()
        crash_proc.communicate(timeout=10)
        assert crash_proc.returncode != 0
        crash_proc = None
        proxy.block_result_report = False
        proxy.release_report.set()

        blocks, attempts = local_snapshot()
        assert len(blocks) == 1
        assert len(attempts) == 1
        assert attempts[0][1] == "succeeded"
        assert attempts[0][2] == 0
        assert attempts[0][3] == blocks[0][0]

        listing = httpx.get(
            f"{backend_url}/api/v1/operator/mitigation/operations",
            headers=headers,
            params={"node": "node-a"},
            timeout=5.0,
        )
        assert listing.status_code == 200, listing.text
        operations = listing.json()
        assert len(operations) == 1
        assert operations[0]["state"] == "executing"
        action_id = operations[0]["action_id"]

        # Abruptly kill and restart the real backend process on the same DB.
        backend_proc.kill()
        backend_proc.wait(timeout=10)
        assert backend_proc.returncode != 0
        backend_proc = launch_backend("crash_backend_2.log")

        restarted = operation_detail(action_id)
        assert restarted["state"] == "recovery_required"
        assert restarted["attempts"][0]["status"] == "uncertain"
        assert restarted["attempts"][0]["failure_code"] == "backend_restart"
        assert restarted["permitted_recovery_actions"] == ["mark_failed", "cancel"]

        # A fresh agent process reports its persisted local evidence without
        # re-claiming or creating a second simulated block.
        resumed = json.loads(
            run_agent(
                [
                    "mitigate",
                    "--name",
                    "node-a",
                    "--state-root",
                    str(agents_root),
                    "--timeout",
                    "30",
                    "--log-level",
                    "ERROR",
                ]
            ).stdout
        )
        assert resumed["operations"]["sync_error"] is None
        assert resumed["operations"]["attempts_claimed"] == 0
        assert resumed["operations"]["results_reported"] == 1
        assert resumed["approved_execution"]["simulated_blocks_created"] == 0
        assert resumed["total_simulated_blocks"] == 1
        observed = operation_detail(action_id)
        assert observed["state"] == "recovery_required"
        assert observed["observed_state"] == "succeeded"
        assert observed["observed_block_id"] == blocks[0][0]
        assert observed["permitted_recovery_actions"] == [
            "confirm_succeeded",
            "cancel",
        ]
        blocks, attempts = local_snapshot()
        assert len(blocks) == 1
        assert len(attempts) == 1
        assert attempts[0][2] == 1

        confirmed = httpx.post(
            f"{backend_url}/api/v1/operator/mitigation/operations/{action_id}/recovery-decision",
            headers=headers,
            json={
                "decision": "confirm_succeeded",
                "reason": "verified local simulated block after real process crash",
            },
            timeout=5.0,
        )
        assert confirmed.status_code == 200, confirmed.text
        assert confirmed.json()["operation"]["state"] == "recovered"

        final = json.loads(
            run_agent(
                [
                    "mitigate",
                    "--name",
                    "node-a",
                    "--state-root",
                    str(agents_root),
                    "--timeout",
                    "30",
                    "--log-level",
                    "ERROR",
                ]
            ).stdout
        )
        assert final["operations"]["attempts_claimed"] == 0
        assert final["operations"]["results_reported"] == 0
        assert final["total_simulated_blocks"] == 1
        blocks, attempts = local_snapshot()
        assert len(blocks) == 1
        assert len(attempts) == 1
        final_detail = operation_detail(action_id)
        assert final_detail["state"] == "recovered"
        assert final_detail["result_outcome"] == "succeeded"
        assert final_detail["attempts"][0]["block_id"] == blocks[0][0]
    finally:
        if crash_proc is not None and crash_proc.poll() is None:
            crash_proc.kill()
            crash_proc.communicate(timeout=10)
        if backend_proc is not None and backend_proc.poll() is None:
            backend_proc.kill()
            backend_proc.wait(timeout=10)
        proxy.stop()
        for handle in backend_handles:
            handle.close()


def test_isolated_multi_agent_process_integration(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[2]
    runtime_dir = tmp_path / "live_runtime"
    database_path = tmp_path / "live_backend.db"
    agents_root = tmp_path / "agents"
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    operator_token = "m7-process-operator-token"
    env = os.environ.copy()
    env.update(
        {
            "AEGIS_DATABASE_URL": f"sqlite:///{database_path.as_posix()}",
            "AEGIS_RUNTIME_DIR": str(runtime_dir),
            "AEGIS_AGENT_BACKEND_URL": base_url,
            "AEGIS_OPERATOR_TOKEN": operator_token,
            "AEGIS_OFFLINE_AFTER_SECONDS": "600",
            "AEGIS_LOG_LEVEL": "ERROR",
        }
    )
    seeded = subprocess.run(
        [sys.executable, "-m", "aegis_backend.cli", "seed-nodes"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert seeded.returncode == 0, f"{seeded.stdout}\n{seeded.stderr}"
    seeds_dir = runtime_dir / "seeds"
    seed_keys = {
        name: json.loads((seeds_dir / f"{name}.json").read_text(encoding="utf-8"))[
            "api_key"
        ]
        for name in ("node-a", "node-b", "node-c")
    }

    def run_agent(args: list[str]) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [sys.executable, "-m", "aegis_agent", *args],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert result.returncode == 0, f"{args}: {result.stdout}\n{result.stderr}"
        return result

    log_path = tmp_path / "backend_process.log"
    log_handle = log_path.open("w", encoding="utf-8")
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "aegis_backend.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--log-level",
            "warning",
        ],
        cwd=repo,
        env=env,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.monotonic() + 30
        ready = False
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise AssertionError(
                    f"backend exited early ({process.returncode}): {log_path.read_text(encoding='utf-8', errors='replace')}"
                )
            try:
                response = httpx.get(f"{base_url}/health", timeout=1.0)
                if response.status_code == 200:
                    ready = True
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        assert ready, "backend did not become healthy in time"

        headers = {"Authorization": f"Bearer {operator_token}"}

        def dashboard_get(path: str, **params) -> dict:
            response = httpx.get(
                f"{base_url}/api/v1/operator/dashboard{path}",
                headers=headers,
                params=params,
                timeout=5.0,
            )
            assert response.status_code == 200, response.text
            assert response.headers["Cache-Control"] == "no-store"
            assert response.headers["X-Content-Type-Options"] == "nosniff"
            return response.json()

        # Dashboard auth fails closed and malformed non-ASCII tokens are 401.
        unauthorized = httpx.get(
            f"{base_url}/api/v1/operator/dashboard/overview", timeout=5.0
        )
        assert unauthorized.status_code == 401
        assert unauthorized.json()["error"]["code"] == "invalid_operator_token"
        assert unauthorized.headers["Cache-Control"] == "no-store"
        non_ascii = httpx.get(
            f"{base_url}/api/v1/operator/dashboard/overview",
            headers={"Authorization": "Bearer t\u00f6ken".encode("latin-1")},
            timeout=5.0,
        )
        assert non_ascii.status_code == 401, non_ascii.text
        assert non_ascii.json()["error"]["code"] == "invalid_operator_token"

        # Start three independent agent processes concurrently.
        agent_procs = [
            (
                name,
                subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "aegis_agent",
                        "run",
                        "--name",
                        name,
                        "--seed-file",
                        str(seeds_dir / f"{name}.json"),
                        "--state-root",
                        str(agents_root),
                        "--once",
                        "--log-level",
                        "ERROR",
                    ],
                    cwd=repo,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                ),
            )
            for name in ("node-a", "node-b", "node-c")
        ]
        for name, proc in agent_procs:
            stdout, stderr = proc.communicate(timeout=90)
            assert proc.returncode == 0, f"{name}: {stdout}\n{stderr}"

        overview = dashboard_get("/overview")
        assert overview["summary"]["agents_total"] == 3
        assert overview["summary"]["agents_online"] == 3
        assert overview["summary"]["detections_total"] == 0
        assert overview["summary"]["threat_reports_total"] == 0

        # Benign replay must not create an actionable detection.
        benign = run_agent(
            [
                "replay",
                "--name",
                "node-c",
                "--pcap",
                str(repo / "samples" / "pcap" / "benign-holdout.pcap"),
                "--skip-ml",
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        )
        assert "rule detections: 0" in benign.stdout
        assert "Submitted under node-c: 0 accepted" in benign.stdout
        assert dashboard_get("/overview")["summary"]["detections_total"] == 0

        suspicious = run_agent(
            [
                "replay",
                "--name",
                "node-a",
                "--pcap",
                str(repo / "samples" / "pcap" / "port-scan.pcap"),
                "--skip-ml",
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        )
        assert "rule detections: 1" in suspicious.stdout
        assert "Submitted under node-a: 1 accepted" in suspicious.stdout
        detection_id = next(
            line.split("id=", 1)[1].strip()
            for line in suspicious.stdout.splitlines()
            if line.strip().startswith("id=")
        )

        report_out = run_agent(
            [
                "report",
                "--name",
                "node-a",
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        ).stdout
        assert "1 submitted (0 idempotent duplicate(s))" in report_out
        report_id = next(
            line.split("report_id=", 1)[1].split()[0]
            for line in report_out.splitlines()
            if "report_id=" in line
        )
        duplicate_report = run_agent(
            [
                "report",
                "--name",
                "node-a",
                "--detection-id",
                detection_id,
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        ).stdout
        assert "1 submitted (1 idempotent duplicate(s))" in duplicate_report

        reports = dashboard_get("/threat-reports")
        assert reports["page"]["total"] == 1
        assert reports["trusted_count"] == 1
        report_item = reports["items"][0]
        assert str(report_item["report_id"]) == report_id
        assert report_item["origin_node_name"] == "node-a"
        assert report_item["threat_indicator"] == "203.0.113.50"
        assert report_item["signature_verified"] is True
        assert report_item["trusted"] is True
        assert report_item["verification_basis"] == "ed25519_verified_at_ingest"

        for name in ("node-b", "node-c"):
            sync_out = run_agent(
                [
                    "sync-intel",
                    "--name",
                    name,
                    "--state-root",
                    str(agents_root),
                    "--log-level",
                    "ERROR",
                ]
            ).stdout
            assert "1 received, 0 rejected" in sync_out
            intel_db = agents_root / name / "intel.sqlite3"
            connection = sqlite3.connect(intel_db)
            try:
                rows = connection.execute(
                    "SELECT report_id, threat_indicator FROM received_intelligence"
                ).fetchall()
            finally:
                connection.close()
            assert rows == [(report_id, "203.0.113.50")]
        repeated_sync = run_agent(
            [
                "sync-intel",
                "--name",
                "node-b",
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        ).stdout
        assert "0 received, 0 rejected" in repeated_sync

        # A second node reports a separate detection so node-a receives trusted
        # intelligence from another origin (own reports are never redistributed).
        second_suspicious = run_agent(
            [
                "replay",
                "--name",
                "node-b",
                "--pcap",
                str(repo / "samples" / "pcap" / "port-scan.pcap"),
                "--skip-ml",
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        )
        assert "rule detections: 1" in second_suspicious.stdout
        assert "Submitted under node-b: 1 accepted" in second_suspicious.stdout
        second_report = run_agent(
            [
                "report",
                "--name",
                "node-b",
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        ).stdout
        assert "1 submitted (0 idempotent duplicate(s))" in second_report
        sync_a = run_agent(
            [
                "sync-intel",
                "--name",
                "node-a",
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        ).stdout
        assert "1 received, 0 rejected" in sync_a

        # node-b: add the demo indicator to its seeded allowlist; no action.
        allowlist_update = httpx.put(
            f"{base_url}/api/v1/operator/nodes/node-b/policy",
            headers=headers,
            json={
                "expected_version": 1,
                "mode": "auto",
                "allowlist": ["203.0.113.10/32", "203.0.113.50/32"],
            },
            timeout=5.0,
        )
        assert allowlist_update.status_code == 200, allowlist_update.text
        node_b_cycle = json.loads(
            run_agent(
                [
                    "mitigate",
                    "--name",
                    "node-b",
                    "--state-root",
                    str(agents_root),
                    "--log-level",
                    "ERROR",
                ]
            ).stdout
        )
        assert node_b_cycle["evaluation"]["no_action"] == 1
        assert node_b_cycle["evaluation"]["actions_created"] == 0
        assert node_b_cycle["total_simulated_blocks"] == 0

        # node-a: kill switch blocks evaluation; disabling lets auto execution run.
        enable_switch = httpx.post(
            f"{base_url}/api/v1/operator/nodes/node-a/kill-switch",
            headers=headers,
            json={"expected_version": 1, "enabled": True},
            timeout=5.0,
        )
        assert enable_switch.status_code == 200, enable_switch.text
        killed_cycle = json.loads(
            run_agent(
                [
                    "mitigate",
                    "--name",
                    "node-a",
                    "--state-root",
                    str(agents_root),
                    "--log-level",
                    "ERROR",
                ]
            ).stdout
        )
        assert killed_cycle["evaluation"]["actions_created"] == 0
        assert killed_cycle["total_simulated_blocks"] == 0
        killed_summary = json.loads(
            run_agent(
                [
                    "show-mitigations",
                    "--name",
                    "node-a",
                    "--state-root",
                    str(agents_root),
                ]
            ).stdout
        )
        assert killed_summary["actions"] == []
        assert killed_summary["simulated_blocks"] == []
        assert any(
            decision["reason_code"] == "kill_switch"
            for decision in killed_summary["decisions"]
        )
        disable_switch = httpx.post(
            f"{base_url}/api/v1/operator/nodes/node-a/kill-switch",
            headers=headers,
            json={"expected_version": 2, "enabled": False},
            timeout=5.0,
        )
        assert disable_switch.status_code == 200, disable_switch.text
        node_a_cycle = json.loads(
            run_agent(
                [
                    "mitigate",
                    "--name",
                    "node-a",
                    "--state-root",
                    str(agents_root),
                    "--log-level",
                    "ERROR",
                ]
            ).stdout
        )
        assert node_a_cycle["operations"]["operations_registered"] == 1
        assert node_a_cycle["operations"]["attempts_claimed"] == 1
        assert node_a_cycle["operations"]["results_reported"] == 1
        assert node_a_cycle["approved_execution"] == {
            "executed": 1,
            "simulated_blocks_created": 1,
            "blocked": 0,
        }
        assert node_a_cycle["audit_pending"] == 0
        assert node_a_cycle["total_simulated_blocks"] == 1

        # node-c: approval mode registers the operation awaiting approval.
        node_c_cycle = json.loads(
            run_agent(
                [
                    "mitigate",
                    "--name",
                    "node-c",
                    "--state-root",
                    str(agents_root),
                    "--log-level",
                    "ERROR",
                ]
            ).stdout
        )
        assert node_c_cycle["operations"]["attempts_claimed"] == 0
        assert node_c_cycle["total_simulated_blocks"] == 0

        node_c_summary = json.loads(
            run_agent(
                [
                    "show-mitigations",
                    "--name",
                    "node-c",
                    "--state-root",
                    str(agents_root),
                ]
            ).stdout
        )
        action_c = node_c_summary["actions"][0]
        assert action_c["status"] == "pending_approval"
        assert node_c_summary["simulated_blocks"] == []
        headers = {"Authorization": f"Bearer {operator_token}"}
        approved = httpx.post(
            f"{base_url}/api/v1/operator/mitigation/approvals/{action_c['action_id']}/decision",
            headers=headers,
            json={"decision": "approve", "reason": "isolated process test"},
            timeout=5.0,
        )
        assert approved.status_code == 200, approved.text
        run_agent(
            [
                "mitigate",
                "--name",
                "node-c",
                "--state-root",
                str(agents_root),
                "--log-level",
                "ERROR",
            ]
        )
        # Repeating both completed node cycles is idempotent.
        for name in ("node-a", "node-c"):
            repeated_cycle = json.loads(
                run_agent(
                    [
                        "mitigate",
                        "--name",
                        name,
                        "--state-root",
                        str(agents_root),
                        "--log-level",
                        "ERROR",
                    ]
                ).stdout
            )
            assert repeated_cycle["operations"]["attempts_claimed"] == 0
            assert repeated_cycle["operations"]["results_reported"] == 0
            assert repeated_cycle["approved_execution"]["simulated_blocks_created"] == 0
            assert repeated_cycle["audit_uploaded"] == 0
        node_a_summary = json.loads(
            run_agent(
                [
                    "show-mitigations",
                    "--name",
                    "node-a",
                    "--state-root",
                    str(agents_root),
                ]
            ).stdout
        )
        assert len(node_a_summary["simulated_blocks"]) == 1
        assert len(node_a_summary["attempts"]) == 1
        assert len(node_a_summary["operations"]) == 1
        assert node_a_summary["operations"][0]["state"] == "succeeded"
        node_c_summary = json.loads(
            run_agent(
                [
                    "show-mitigations",
                    "--name",
                    "node-c",
                    "--state-root",
                    str(agents_root),
                ]
            ).stdout
        )
        assert len(node_c_summary["simulated_blocks"]) == 1
        assert len(node_c_summary["attempts"]) == 1
        assert len(node_c_summary["operations"]) == 1
        assert node_c_summary["operations"][0]["state"] == "succeeded"

        for name, expected_states, expected_policy_version in (
            (
                "node-a",
                ["requested", "policy_validation", "ready", "executing", "succeeded"],
                3,
            ),
            (
                "node-c",
                [
                    "requested",
                    "policy_validation",
                    "awaiting_approval",
                    "approved",
                    "ready",
                    "executing",
                    "succeeded",
                ],
                1,
            ),
        ):
            listing = httpx.get(
                f"{base_url}/api/v1/operator/mitigation/operations",
                headers=headers,
                params={"node": name},
                timeout=5.0,
            )
            assert listing.status_code == 200, listing.text
            operations = listing.json()
            assert len(operations) == 1
            operation = operations[0]
            assert operation["state"] == "succeeded"
            assert operation["policy_version"] == expected_policy_version
            assert operation["retry"]["attempt_count"] == 1
            detail = httpx.get(
                f"{base_url}/api/v1/operator/mitigation/operations/{operation['action_id']}",
                headers=headers,
                timeout=5.0,
            )
            assert detail.status_code == 200, detail.text
            payload = detail.json()
            assert [t["new_state"] for t in payload["transitions"]] == expected_states
            assert [t["reason_code"] for t in payload["transitions"]][-1] == "execution_succeeded"
            assert len(payload["attempts"]) == 1
            assert payload["attempts"][0]["status"] == "succeeded"
            assert payload["attempts"][0]["block_id"] is not None

        audit_a = httpx.get(
            f"{base_url}/api/v1/operator/mitigation/audit",
            headers=headers,
            params={"node": "node-a"},
            timeout=5.0,
        )
        assert audit_a.status_code == 200, audit_a.text
        assert any(item["action"] == "action.executed" for item in audit_a.json())
        audit_c = httpx.get(
            f"{base_url}/api/v1/operator/mitigation/audit",
            headers=headers,
            params={"node": "node-c"},
            timeout=5.0,
        )
        assert audit_c.status_code == 200, audit_c.text
        assert any(item["action"] == "action.executed" for item in audit_c.json())
        audit_b = httpx.get(
            f"{base_url}/api/v1/operator/mitigation/audit",
            headers=headers,
            params={"node": "node-b"},
            timeout=5.0,
        )
        assert audit_b.status_code == 200, audit_b.text
        assert not any(
            item["action"] in ("action.executed", "block.simulated")
            for item in audit_b.json()
        )

        node_b_summary = json.loads(
            run_agent(
                [
                    "show-mitigations",
                    "--name",
                    "node-b",
                    "--state-root",
                    str(agents_root),
                ]
            ).stdout
        )
        assert node_b_summary["actions"] == []
        assert node_b_summary["simulated_blocks"] == []
        assert node_b_summary["operations"] == []
        assert any(
            decision["reason_code"] == "allowlisted"
            for decision in node_b_summary["decisions"]
        )

        # M8 dashboard mirrors the real end-to-end state.
        overview = dashboard_get("/overview")
        summary = overview["summary"]
        assert summary["agents_total"] == 3
        assert summary["agents_online"] == 3
        assert summary["detections_total"] == 2
        assert summary["threat_reports_total"] == 2
        assert summary["threat_reports_verified"] == 2
        assert summary["operations_total"] == 2
        assert summary["operations_succeeded"] == 2
        assert summary["operations_recovery_required"] == 0
        assert summary["approvals_approved"] == 1
        assert summary["kill_switches_enabled"] == 0
        assert overview["alerts"] == []

        agents = dashboard_get("/agents")
        assert agents["page"]["total"] == 3
        assert agents["status_counts"]["online"] == 3
        by_agent = {item["name"]: item for item in agents["items"]}
        assert by_agent["node-a"]["kill_switch"] is False
        assert by_agent["node-a"]["policy_version"] == 3
        assert by_agent["node-b"]["allowlist"] == [
            "203.0.113.10/32",
            "203.0.113.50/32",
        ]
        assert by_agent["node-c"]["policy_mode"] == "approval"

        reports = dashboard_get("/threat-reports")
        assert reports["page"]["total"] == 2
        assert reports["trusted_count"] == 2
        assert all(item["trusted"] is True for item in reports["items"])

        policy = dashboard_get("/policy")
        policy_nodes = {node["name"]: node for node in policy["nodes"]}
        assert policy_nodes["node-a"]["policy_version"] == 3
        assert policy_nodes["node-b"]["allowlist"] == [
            "203.0.113.10/32",
            "203.0.113.50/32",
        ]
        assert policy_nodes["node-c"]["mode"] == "approval"
        assert policy["kill_switch_enabled_count"] == 0

        approvals = dashboard_get("/approvals", status="approved")
        assert approvals["page"]["total"] == 1
        assert approvals["items"][0]["threat_indicator"] == "203.0.113.50"

        operations = dashboard_get("/operations")
        assert operations["page"]["total"] == 2
        assert {item["state"] for item in operations["items"]} == {"succeeded"}
        assert {item["node_name"] for item in operations["items"]} == {
            "node-a",
            "node-c",
        }
        assert all(
            item["retry"]["attempt_count"] == 1 for item in operations["items"]
        )

        activity = dashboard_get("/activity")
        assert activity["items"]
        activity_nodes = {item["node_name"] for item in activity["items"] if item["node_name"]}
        assert {"node-a", "node-b", "node-c"} <= activity_nodes

        analytics = dashboard_get("/analytics", window_hours=24)
        assert analytics["mitigation"]["attempts_total"] == 2
        assert analytics["mitigation"]["attempts_by_status"]["succeeded"] == 2
        assert analytics["recovery"]["current_recovery_required"] == 0

        # Isolated destructive tampering: backend report and local intel rows
        # must flip to untrusted and never become actionable.
        connection = sqlite3.connect(database_path)
        try:
            connection.execute(
                "UPDATE threat_reports SET payload_sha256 = ?", ("0" * 64,)
            )
            connection.commit()
        finally:
            connection.close()
        tampered_report = dashboard_get(f"/threat-reports/{report_id}")
        assert tampered_report["signature_verified"] is False
        assert tampered_report["trusted"] is False
        tampered_reports = dashboard_get("/threat-reports")
        assert tampered_reports["page"]["total"] == 2
        assert tampered_reports["trusted_count"] == 0
        assert all(item["trusted"] is False for item in tampered_reports["items"])
        assert dashboard_get("/overview")["summary"]["threat_reports_total"] == 2
        assert dashboard_get("/overview")["summary"]["threat_reports_verified"] == 0

        connection = sqlite3.connect(agents_root / "node-b" / "intel.sqlite3")
        try:
            connection.execute(
                "UPDATE received_intelligence SET payload_sha256 = ?", ("0" * 64,)
            )
            connection.commit()
        finally:
            connection.close()
        remove_allowlist = httpx.put(
            f"{base_url}/api/v1/operator/nodes/node-b/policy",
            headers=headers,
            json={"expected_version": 2, "mode": "auto", "allowlist": []},
            timeout=5.0,
        )
        assert remove_allowlist.status_code == 200, remove_allowlist.text
        tampered_cycle = json.loads(
            run_agent(
                [
                    "mitigate",
                    "--name",
                    "node-b",
                    "--state-root",
                    str(agents_root),
                    "--log-level",
                    "ERROR",
                ]
            ).stdout
        )
        assert tampered_cycle["evaluation"]["actions_created"] == 0
        assert tampered_cycle["approved_execution"]["simulated_blocks_created"] == 0
        assert tampered_cycle["total_simulated_blocks"] == 0
        tampered_intel_summary = json.loads(
            run_agent(
                [
                    "show-mitigations",
                    "--name",
                    "node-b",
                    "--state-root",
                    str(agents_root),
                ]
            ).stdout
        )
        assert tampered_intel_summary["actions"] == []
        assert tampered_intel_summary["simulated_blocks"] == []
        assert tampered_intel_summary["operations"] == []
        assert any(
            decision["reason_code"] == "report_not_actionable_or_unverified"
            for decision in tampered_intel_summary["decisions"]
        )
        assert dashboard_get("/overview")["summary"]["operations_total"] == 2
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
        log_handle.close()

    backend_log = log_path.read_text(encoding="utf-8", errors="replace")
    assert operator_token not in backend_log
    for secret in seed_keys.values():
        assert secret not in backend_log
    for name in ("node-a", "node-b", "node-c"):
        local_db = mitigation_db_path(agents_root, name)
        raw = local_db.read_bytes()
        assert operator_token.encode() not in raw
        for secret in seed_keys.values():
            assert secret.encode() not in raw
