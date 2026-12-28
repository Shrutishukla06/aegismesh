"""M6 agent tests for local policy evaluation and simulated mitigation."""

from __future__ import annotations

import ast
import json
import os
import sqlite3
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

from aegis_agent import cli as cli_module
from aegis_agent import mitigation as mitigation_module
from aegis_agent.client import (
    BackendClient,
    BackendHTTPError,
    BackendProtocolError,
    TransientBackendError,
)
from aegis_agent.identity import load_identity, resolve_identity
from aegis_agent.intel import (
    IntelStore,
    intel_db_path,
    sync_intel,
    verify_report,
)
from aegis_agent.local_state import LocalState
from aegis_agent.mitigation import (
    ACTION_TYPE,
    MitigationError,
    MitigationStore,
    evaluate_policy_with_backend,
    mitigation_db_path,
    run_mitigation_cycle,
    upload_pending_audit_only,
    verify_stored_intel_row,
)
from aegis_agent.policy import (
    PolicyConflictError,
    PolicyError,
    PolicyStaleError,
    evaluate_policy,
    is_allowlisted,
)
from aegis_agent.reports import create_signed_threat_report
from aegis_agent.runtime import AgentFatalError, AgentRuntime
from aegis_contracts import (
    ML_ANOMALY_RULE_ID,
    ApprovalRecord,
    ApprovalRequestCreate,
    ApprovalStatus,
    DetectionReport,
    MitigationDecisionOutcome,
    MitigationDecisionReason,
    PolicyMode,
    PolicySnapshot,
)

OPERATOR_TOKEN = "test-operator-token"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _operator_headers(token: str = OPERATOR_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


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
        report = create_signed_threat_report(
            detection_response.detection, origin
        )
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


def _operator_update_policy(backend, node_name: str, payload: dict[str, object]) -> dict:
    test_client, _settings, _seeds = backend
    response = test_client.put(
        f"/api/v1/operator/nodes/{node_name}/policy",
        headers=_operator_headers(),
        json=payload,
    )
    assert response.status_code == 200, response.text
    return response.json()


def _operator_kill_switch(backend, node_name: str, payload: dict[str, object]) -> dict:
    test_client, _settings, _seeds = backend
    response = test_client.post(
        f"/api/v1/operator/nodes/{node_name}/kill-switch",
        headers=_operator_headers(),
        json=payload,
    )
    assert response.status_code == 200, response.text
    return response.json()


def _operator_decide(
    backend,
    action_id: str,
    decision: str,
    *,
    reason: str | None = None,
) -> dict:
    test_client, _settings, _seeds = backend
    body: dict[str, object] = {"decision": decision}
    if reason is not None:
        body["reason"] = reason
    response = test_client.post(
        f"/api/v1/operator/mitigation/approvals/{action_id}/decision",
        headers=_operator_headers(),
        json=body,
    )
    assert response.status_code == 200, response.text
    return response.json()


def _backend_audit(backend, node_name: str) -> list[dict]:
    test_client, _settings, _seeds = backend
    response = test_client.get(
        "/api/v1/operator/mitigation/audit",
        headers=_operator_headers(),
        params={"node": node_name},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _backend_approvals(backend, node_name: str) -> list[dict]:
    test_client, _settings, _seeds = backend
    response = test_client.get(
        "/api/v1/operator/mitigation/approvals",
        headers=_operator_headers(),
        params={"node": node_name},
    )
    assert response.status_code == 200, response.text
    return response.json()


class _InjectedClient:
    """Delegate to a real BackendClient while injecting controlled failures."""

    def __init__(self, inner: BackendClient) -> None:
        self.inner = inner
        self.get_policy_errors: list[BaseException] = []
        self.get_policy_override = None
        self.create_approval_errors: list[BaseException] = []
        self.create_approval_override = None
        self.list_approvals_errors: list[BaseException] = []
        self.list_approvals_override = None
        self.submit_event_errors: list[BaseException] = []
        self.submit_event_override = None
        self.calls: list[str] = []

    def get_policy(self):
        self.calls.append("get_policy")
        if self.get_policy_errors:
            raise self.get_policy_errors.pop(0)
        if self.get_policy_override is not None:
            return self.get_policy_override()
        return self.inner.get_policy()

    def create_approval_request(self, payload):
        self.calls.append("create_approval_request")
        if self.create_approval_errors:
            raise self.create_approval_errors.pop(0)
        if self.create_approval_override is not None:
            return self.create_approval_override(payload)
        return self.inner.create_approval_request(payload)

    def list_approvals(self, *args, **kwargs):
        self.calls.append("list_approvals")
        if self.list_approvals_errors:
            raise self.list_approvals_errors.pop(0)
        if self.list_approvals_override is not None:
            return self.list_approvals_override(*args, **kwargs)
        return self.inner.list_approvals(*args, **kwargs)

    def submit_mitigation_event(self, payload):
        self.calls.append("submit_mitigation_event")
        if self.submit_event_errors:
            raise self.submit_event_errors.pop(0)
        if self.submit_event_override is not None:
            return self.submit_event_override(payload)
        return self.inner.submit_mitigation_event(payload)

    def close(self) -> None:
        self.inner.close()

    def __getattr__(self, name):
        return getattr(self.inner, name)


def _injected(backend, identity) -> tuple[BackendClient, _InjectedClient]:
    real = _agent_client(backend, identity)
    return real, _InjectedClient(real)


def _open_mitigation_sqlite(identity, state_root: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(mitigation_db_path(state_root, identity.name))
    connection.row_factory = sqlite3.Row
    return connection


def _insert_raw_intel_row(
    state_root: Path,
    name: str,
    *,
    report_id: str,
    raw_record_json: str,
    indicator: str,
    engine: str = "rule",
    rule_id: str = "port_scan",
    severity: str = "medium",
) -> None:
    connection = sqlite3.connect(intel_db_path(state_root, name))
    try:
        with connection:
            connection.execute(
                """
                INSERT INTO received_intelligence (
                    report_id, origin_node_id, origin_node_name, origin_public_key,
                    key_fingerprint, payload_sha256, signature, schema_version, engine,
                    rule_id, severity, threat_indicator, detected_at, report_created_at,
                    backend_received_at, verified_at, raw_record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    str(uuid.uuid4()),
                    "node-b",
                    "fake-public-key",
                    "0" * 64,
                    "0" * 64,
                    "fake-signature",
                    1,
                    engine,
                    rule_id,
                    severity,
                    indicator,
                    "2026-01-01T00:00:05+00:00",
                    "2026-01-01T00:00:06+00:00",
                    "2026-01-01T00:00:07+00:00",
                    "2026-01-01T00:00:08+00:00",
                    raw_record_json,
                ),
            )
    finally:
        connection.close()


@pytest.fixture
def restore_logging():
    import logging

    root = logging.getLogger()
    handlers = list(root.handlers)
    level = root.level
    httpx_level = logging.getLogger("httpx").level
    httpcore_level = logging.getLogger("httpcore").level
    try:
        yield
    finally:
        root.handlers = handlers
        root.setLevel(level)
        logging.getLogger("httpx").setLevel(httpx_level)
        logging.getLogger("httpcore").setLevel(httpcore_level)


# ---------------------------------------------------------------------------
# Pure policy rules and durable policy cache
# ---------------------------------------------------------------------------


def test_policy_evaluation_precedence_and_allowlist_fail_closed() -> None:
    auto = PolicySnapshot(mode=PolicyMode.AUTO, allowlist=[], kill_switch=False, version=1)
    approval = PolicySnapshot(
        mode=PolicyMode.APPROVAL, allowlist=[], kill_switch=False, version=1
    )
    off = PolicySnapshot(mode=PolicyMode.OFF, allowlist=[], kill_switch=False, version=1)
    killed = PolicySnapshot(
        mode=PolicyMode.AUTO, allowlist=[], kill_switch=True, version=1
    )
    allowlisted = PolicySnapshot(
        mode=PolicyMode.AUTO,
        allowlist=["203.0.113.0/24", "2001:db8::/32"],
        kill_switch=False,
        version=1,
    )
    everything = PolicySnapshot(
        mode=PolicyMode.OFF,
        allowlist=["203.0.113.0/24"],
        kill_switch=True,
        version=1,
    )

    unverified = evaluate_policy(
        everything,
        "203.0.113.50",
        verified_actionable=False,
        existing_action=True,
    )
    assert unverified.outcome == MitigationDecisionOutcome.NO_ACTION
    assert unverified.reason == MitigationDecisionReason.REPORT_NOT_ACTIONABLE_OR_UNVERIFIED

    killed_eval = evaluate_policy(
        killed,
        "203.0.113.50",
        verified_actionable=True,
        existing_action=True,
    )
    assert killed_eval.reason == MitigationDecisionReason.KILL_SWITCH

    off_eval = evaluate_policy(
        off,
        "203.0.113.50",
        verified_actionable=True,
        existing_action=True,
    )
    assert off_eval.reason == MitigationDecisionReason.MODE_OFF

    for indicator in ("203.0.113.50", "203.0.113.10", "2001:db8::1"):
        result = evaluate_policy(
            allowlisted,
            indicator,
            verified_actionable=True,
            existing_action=True,
        )
        assert result.outcome == MitigationDecisionOutcome.NO_ACTION
        assert result.reason == MitigationDecisionReason.ALLOWLISTED

    # An unparseable indicator fails closed as allowlisted/never blocked.
    assert is_allowlisted("not-an-ip", []) is True
    invalid_indicator = evaluate_policy(
        auto,
        "not-an-ip",
        verified_actionable=True,
        existing_action=False,
    )
    assert invalid_indicator.outcome == MitigationDecisionOutcome.NO_ACTION
    assert invalid_indicator.reason == MitigationDecisionReason.ALLOWLISTED

    # IPv4 and IPv6 networks never falsely match the other family.
    assert is_allowlisted("198.51.100.8", ["203.0.113.0/24", "2001:db8::/32"]) is False
    with pytest.raises(PolicyError):
        is_allowlisted("203.0.113.50", ["definitely-not-a-cidr"])

    duplicate = evaluate_policy(
        auto,
        "203.0.113.50",
        verified_actionable=True,
        existing_action=True,
    )
    assert duplicate.outcome == MitigationDecisionOutcome.NO_ACTION
    assert duplicate.reason == MitigationDecisionReason.DUPLICATE_ACTION

    execute = evaluate_policy(
        auto,
        "203.0.113.50",
        verified_actionable=True,
        existing_action=False,
    )
    assert execute.outcome == MitigationDecisionOutcome.EXECUTE
    assert execute.reason == MitigationDecisionReason.AUTO_MODE

    needs_approval = evaluate_policy(
        approval,
        "203.0.113.50",
        verified_actionable=True,
        existing_action=False,
    )
    assert needs_approval.outcome == MitigationDecisionOutcome.APPROVAL_REQUIRED
    assert needs_approval.reason == MitigationDecisionReason.APPROVAL_MODE


def test_policy_cache_is_monotonic_node_bound_and_corruption_fails_closed(
    tmp_path: Path,
) -> None:
    node_id = uuid.uuid4()
    path = tmp_path / "agent" / "mitigation.sqlite3"
    with MitigationStore(path) as store:
        assert store.load_policy(node_id) is None
        first = PolicySnapshot(
            mode=PolicyMode.APPROVAL,
            allowlist=["203.0.113.10", "203.0.113.10/32"],
            kill_switch=False,
            version=2,
        )
        assert store.save_policy_snapshot(node_id, first, source="test") is True
        loaded = store.load_policy(node_id)
        assert loaded == PolicySnapshot(
            mode=PolicyMode.APPROVAL,
            allowlist=["203.0.113.10/32"],
            kill_switch=False,
            version=2,
        )
        # Replaying identical current version is idempotent and audited once.
        assert store.save_policy_snapshot(node_id, first, source="test") is False
        assert len(store.list_pending_events()) == 1

        # Older versions and conflicting same-version content fail closed.
        older = PolicySnapshot(
            mode=PolicyMode.OFF, allowlist=[], kill_switch=True, version=1
        )
        with pytest.raises(PolicyStaleError):
            store.save_policy_snapshot(node_id, older, source="test")
        conflict = PolicySnapshot(
            mode=PolicyMode.AUTO,
            allowlist=["203.0.113.10/32"],
            kill_switch=False,
            version=2,
        )
        with pytest.raises(PolicyConflictError):
            store.save_policy_snapshot(node_id, conflict, source="test")
        assert store.load_policy(node_id) == loaded

        newer = PolicySnapshot(
            mode=PolicyMode.AUTO, allowlist=["203.0.113.0/24"], version=3
        )
        assert store.save_policy_snapshot(node_id, newer, source="test") is True
        assert store.load_policy(node_id).version == 3

        with pytest.raises(PolicyError):
            store.load_policy(uuid.uuid4())

    # Corrupt persisted policy fails closed instead of defaulting permissively.
    for corrupt_sql in (
        "UPDATE policy_state SET mode = 'bogus'",
        "UPDATE policy_state SET allowlist_json = 'not-json'",
        "UPDATE policy_state SET allowlist_json = '[\"bad-cidr\"]'",
    ):
        with sqlite3.connect(path) as connection:
            connection.execute(corrupt_sql)
        with MitigationStore(path) as store:
            with pytest.raises(PolicyError):
                store.load_policy(node_id)


# ---------------------------------------------------------------------------
# Auto execution, deduplication, restart persistence and audit mirror
# ---------------------------------------------------------------------------


def test_auto_mode_executes_simulated_block_audits_persists_and_deduplicates(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")

    # Registration/heartbeat cached policy v1 and produced one pending audit event.
    initial = _summary(receiver, state_root)
    assert initial["cached_policy"]["version"] == 1
    assert initial["pending_audit_events"] == 1
    assert initial["decisions"] == []
    assert initial["actions"] == []

    report = _submit_report(backend, origin, "203.0.113.50")
    sync = _sync(backend, receiver, state_root)
    assert sync["received"] == 1 and sync["rejected"] == 0

    result = _run_cycle(backend, receiver, state_root)
    assert result["policy_cached_changed"] is False
    assert result["evaluation"]["decisions_created"] == 1
    assert result["evaluation"]["execute_decisions"] == 1
    assert result["evaluation"]["actions_created"] == 1
    assert result["evaluation"]["simulated_blocks_created"] == 1
    assert result["approvals"]["submitted"] == 0
    assert result["audit_error"] is None
    assert result["audit_pending"] == 0
    assert result["total_simulated_blocks"] == 1

    summary = _summary(receiver, state_root)
    assert len(summary["decisions"]) == 1
    decision = summary["decisions"][0]
    assert decision["report_id"] == str(report.report_id)
    assert decision["threat_indicator"] == "203.0.113.50"
    assert decision["outcome"] == "execute"
    assert decision["reason_code"] == "auto_mode"
    assert decision["applied"] is True
    assert len(summary["actions"]) == 1
    action = summary["actions"][0]
    assert action["status"] == "executed"
    assert action["action_type"] == ACTION_TYPE
    assert action["threat_indicator"] == "203.0.113.50"
    assert action["decision_id"] == decision["decision_id"]
    assert len(summary["simulated_blocks"]) == 1
    block = summary["simulated_blocks"][0]
    assert block["simulated"] is True
    assert block["action_id"] == action["action_id"]
    assert block["threat_indicator"] == "203.0.113.50"
    assert block["policy_version"] == 1
    assert summary["pending_audit_events"] == 0

    event_actions = [event["action"] for event in summary["events"]]
    for expected in (
        "policy.updated",
        "decision.recorded",
        "action.created",
        "action.executed",
        "block.simulated",
        "decision.applied",
    ):
        assert expected in event_actions
    assert all(event["uploaded_at"] is not None for event in summary["events"])

    mirrored = _backend_audit(backend, "node-a")
    assert {item["event_id"] for item in mirrored} == {
        event["event_id"] for event in summary["events"]
    }
    executed_events = [item for item in mirrored if item["action"] == "action.executed"]
    assert len(executed_events) == 1
    assert executed_events[0]["details"]["simulated"] is True
    assert executed_events[0]["details"]["threat_indicator"] == "203.0.113.50"

    # Simulate a process restart: new connections, same local store.
    restarted = load_identity(
        state_root / "node-a" / "identity.json"
    )
    second = _run_cycle(backend, restarted, state_root)
    assert second["evaluation"]["decisions_skipped"] == 1
    assert second["evaluation"]["actions_created"] == 0
    assert second["evaluation"]["simulated_blocks_created"] == 0
    assert second["audit_uploaded"] == 0
    assert second["total_simulated_blocks"] == 1
    assert len(_backend_audit(backend, "node-a")) == len(mirrored)

    # A repeated new report for the same indicator is permanently deduplicated.
    _submit_report(backend, origin, "203.0.113.50")
    assert _sync(backend, restarted, state_root)["received"] == 1
    third = _run_cycle(backend, restarted, state_root)
    assert third["evaluation"]["decisions_created"] == 1
    assert third["evaluation"]["no_action"] == 1
    assert third["evaluation"]["actions_created"] == 0
    assert third["evaluation"]["duplicate_suppressed"] == 1
    assert third["total_simulated_blocks"] == 1
    final = _summary(restarted, state_root)
    assert len(final["actions"]) == 1
    assert len(final["simulated_blocks"]) == 1
    duplicate_decision = [
        item
        for item in final["decisions"]
        if item["report_id"] != str(report.report_id)
    ]
    assert len(duplicate_decision) == 1
    assert duplicate_decision[0]["outcome"] == "no_action"
    assert duplicate_decision[0]["reason_code"] == "duplicate_action"


# ---------------------------------------------------------------------------
# Approval lifecycle, kill switch, allowlist and fresh policy failures
# ---------------------------------------------------------------------------


def test_approval_mode_waits_for_explicit_operator_approval(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-c")
    origin = _register_agent(backend, state_root, "node-b")
    report = _submit_report(backend, origin, "198.51.100.30")
    assert _sync(backend, receiver, state_root)["received"] == 1

    first = _run_cycle(backend, receiver, state_root)
    assert first["evaluation"]["approval_required_decisions"] == 1
    assert first["evaluation"]["pending_approvals_created"] == 1
    assert first["evaluation"]["simulated_blocks_created"] == 0
    assert first["approvals"]["submitted"] == 1
    assert first["approvals"]["sync_error"] is None
    assert first["total_simulated_blocks"] == 0

    summary = _summary(receiver, state_root)
    assert len(summary["actions"]) == 1
    action = summary["actions"][0]
    assert action["status"] == "pending_approval"
    assert action["approval_synced"] is True
    assert summary["simulated_blocks"] == []
    backend_approvals = _backend_approvals(backend, "node-c")
    assert len(backend_approvals) == 1
    assert backend_approvals[0]["action_id"] == action["action_id"]
    assert backend_approvals[0]["status"] == "pending"
    assert backend_approvals[0]["report_id"] == str(report.report_id)

    # A cycle before operator decision stays pending and creates no duplicates.
    waiting = _run_cycle(backend, receiver, state_root)
    assert waiting["approvals"]["submitted"] == 0
    assert waiting["approved_execution"]["executed"] == 0
    assert waiting["total_simulated_blocks"] == 0
    assert len(_backend_approvals(backend, "node-c")) == 1
    assert len(_summary(receiver, state_root)["actions"]) == 1

    decision = _operator_decide(
        backend, action["action_id"], "approve", reason="verified by operator"
    )
    assert decision["approval"]["status"] == "approved"
    assert decision["approval"]["decided_by"] == "operator"

    executed = _run_cycle(backend, receiver, state_root)
    assert executed["approvals"]["approved"] == 1
    assert executed["approved_execution"]["executed"] == 1
    assert executed["approved_execution"]["simulated_blocks_created"] == 1
    assert executed["total_simulated_blocks"] == 1
    assert executed["audit_pending"] == 0
    final = _summary(receiver, state_root)
    assert final["actions"][0]["status"] == "executed"
    assert final["actions"][0]["decided_by"] == "operator"
    assert final["actions"][0]["decision_reason"] == "verified by operator"
    assert len(final["simulated_blocks"]) == 1
    assert final["simulated_blocks"][0]["threat_indicator"] == "198.51.100.30"
    backend_events = _backend_audit(backend, "node-c")
    actions = [item["action"] for item in backend_events]
    assert "approval.submitted" in actions
    assert "approval.approved" in actions
    assert "action.executed" in actions
    assert "block.simulated" in actions

    again = _run_cycle(backend, receiver, state_root)
    assert again["approved_execution"]["executed"] == 0
    assert again["total_simulated_blocks"] == 1


def test_rejected_approval_never_executes_and_deduplicates_permanently(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-c")
    origin = _register_agent(backend, state_root, "node-b")
    _submit_report(backend, origin, "198.51.100.32")
    assert _sync(backend, receiver, state_root)["received"] == 1
    first = _run_cycle(backend, receiver, state_root)
    assert first["approvals"]["submitted"] == 1
    action_id = _summary(receiver, state_root)["actions"][0]["action_id"]

    rejected = _operator_decide(
        backend, action_id, "reject", reason="not actionable enough"
    )
    assert rejected["approval"]["status"] == "rejected"

    after_reject = _run_cycle(backend, receiver, state_root)
    assert after_reject["approvals"]["rejected"] == 1
    assert after_reject["approved_execution"]["executed"] == 0
    assert after_reject["total_simulated_blocks"] == 0
    summary = _summary(receiver, state_root)
    assert summary["actions"][0]["status"] == "rejected"
    assert summary["actions"][0]["decision_reason"] == "not actionable enough"
    assert summary["simulated_blocks"] == []

    # Repeating the report cannot bypass the rejection with a new pending action.
    _submit_report(backend, origin, "198.51.100.32")
    assert _sync(backend, receiver, state_root)["received"] == 1
    repeat = _run_cycle(backend, receiver, state_root)
    assert repeat["evaluation"]["no_action"] == 1
    assert repeat["evaluation"]["actions_created"] == 0
    assert repeat["evaluation"]["duplicate_suppressed"] == 1
    assert repeat["total_simulated_blocks"] == 0
    assert len(_summary(receiver, state_root)["actions"]) == 1
    assert len(_backend_approvals(backend, "node-c")) == 1


def test_approved_execution_respects_fresh_kill_switch_allowlist_and_failures(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-c")
    origin = _register_agent(backend, state_root, "node-b")
    _submit_report(backend, origin, "198.51.100.31")
    assert _sync(backend, receiver, state_root)["received"] == 1
    first = _run_cycle(backend, receiver, state_root)
    assert first["approvals"]["submitted"] == 1
    action_id = _summary(receiver, state_root)["actions"][0]["action_id"]
    _operator_decide(backend, action_id, "approve", reason="ok")

    # Kill switch enabled before the agent executes: no block is created.
    killed = _operator_kill_switch(
        backend, "node-c", {"expected_version": 1, "enabled": True}
    )
    assert killed["version"] == 2
    cycle_killed = _run_cycle(backend, receiver, state_root)
    assert cycle_killed["approvals"]["approved"] == 1
    assert cycle_killed["approved_execution"]["executed"] == 0
    assert cycle_killed["approved_execution"]["blocked"] == 1
    assert cycle_killed["total_simulated_blocks"] == 0
    assert _summary(receiver, state_root)["actions"][0]["status"] == "approved"

    # Repeating under the same kill switch does not spam blocked events.
    repeated = _run_cycle(backend, receiver, state_root)
    assert repeated["approved_execution"]["blocked"] == 0
    assert repeated["total_simulated_blocks"] == 0

    # Add the indicator to the allowlist (and clear kill switch): still blocked.
    updated = _operator_update_policy(
        backend,
        "node-c",
        {
            "expected_version": 2,
            "mode": "approval",
            "allowlist": ["198.51.100.31/32"],
            "kill_switch": False,
        },
    )
    assert updated["version"] == 3
    cycle_allowlisted = _run_cycle(backend, receiver, state_root)
    assert cycle_allowlisted["approved_execution"]["executed"] == 0
    assert cycle_allowlisted["approved_execution"]["blocked"] == 1
    assert cycle_allowlisted["total_simulated_blocks"] == 0

    # Stale/conflicting/unauthorized/transient policy fetches all fail closed.
    real, faulty = _injected(backend, receiver)
    try:
        faulty.get_policy_override = lambda: PolicySnapshot(
            mode=PolicyMode.APPROVAL, allowlist=[], kill_switch=False, version=2
        )
        with pytest.raises(PolicyStaleError):
            run_mitigation_cycle(receiver, faulty, state_root)

        faulty.get_policy_override = lambda: PolicySnapshot(
            mode=PolicyMode.OFF,
            allowlist=["198.51.100.32/32"],
            kill_switch=False,
            version=3,
        )
        with pytest.raises(PolicyConflictError):
            run_mitigation_cycle(receiver, faulty, state_root)

        faulty.get_policy_override = None
        faulty.get_policy_errors = [
            BackendHTTPError(401, "invalid_api_key", "bad key"),
            TransientBackendError("backend offline"),
        ]
        with pytest.raises(BackendHTTPError):
            run_mitigation_cycle(receiver, faulty, state_root)
        with pytest.raises(TransientBackendError):
            run_mitigation_cycle(receiver, faulty, state_root)
    finally:
        real.close()

    summary = _summary(receiver, state_root)
    assert summary["actions"][0]["status"] == "approved"
    assert summary["simulated_blocks"] == []
    assert [item["policy_version"] for item in summary["decisions"]] == [1, 2, 3]
    blocked_reasons = [
        (event["details"]["reason_code"], event["details"]["policy_version"])
        for event in summary["events"]
        if event["action"] == "action.execution_blocked"
    ]
    assert blocked_reasons == [("kill_switch", 2), ("allowlisted", 3)]

    # Once policy permits execution, the already-approved action executes once.
    cleared = _operator_update_policy(
        backend,
        "node-c",
        {
            "expected_version": 3,
            "mode": "auto",
            "allowlist": [],
            "kill_switch": False,
        },
    )
    assert cleared["version"] == 4
    finally_cycle = _run_cycle(backend, receiver, state_root)
    assert finally_cycle["approved_execution"]["executed"] == 1
    assert finally_cycle["total_simulated_blocks"] == 1
    final = _summary(receiver, state_root)
    assert final["actions"][0]["status"] == "executed"
    assert final["simulated_blocks"][0]["threat_indicator"] == "198.51.100.31"
    assert [item["reason_code"] for item in final["decisions"]] == [
        "approval_mode",
        "kill_switch",
        "allowlisted",
        "duplicate_action",
    ]


def test_policy_fetch_failure_blocks_auto_execution_until_policy_established(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    _submit_report(backend, origin, "203.0.113.71")
    assert _sync(backend, receiver, state_root)["received"] == 1

    updated = _operator_update_policy(
        backend,
        "node-a",
        {
            "expected_version": 1,
            "mode": "auto",
            "allowlist": ["198.51.100.0/24"],
        },
    )
    assert updated["version"] == 2

    # Dry-run caches v2 and persists an unapplied EXECUTE decision.
    real, faulty = _injected(backend, receiver)
    try:
        dry = evaluate_policy_with_backend(receiver, faulty, state_root)
        assert dry["policy_cached_changed"] is True
        assert dry["decisions_created"] == 1
        assert dry["execute_decisions"] == 1
        assert _summary(receiver, state_root)["actions"] == []

        faulty.get_policy_override = lambda: PolicySnapshot(
            mode=PolicyMode.AUTO, allowlist=[], kill_switch=False, version=1
        )
        with pytest.raises(PolicyStaleError):
            run_mitigation_cycle(receiver, faulty, state_root)

        faulty.get_policy_override = lambda: PolicySnapshot(
            mode=PolicyMode.OFF,
            allowlist=["198.51.100.0/24"],
            kill_switch=False,
            version=2,
        )
        with pytest.raises(PolicyConflictError):
            run_mitigation_cycle(receiver, faulty, state_root)

        faulty.get_policy_override = None
        faulty.get_policy_errors = [
            BackendHTTPError(403, "node_revoked", "revoked"),
            TransientBackendError("offline"),
        ]
        with pytest.raises(BackendHTTPError):
            run_mitigation_cycle(receiver, faulty, state_root)
        with pytest.raises(TransientBackendError):
            run_mitigation_cycle(receiver, faulty, state_root)
    finally:
        real.close()

    blocked = _summary(receiver, state_root)
    assert blocked["actions"] == []
    assert blocked["simulated_blocks"] == []
    assert blocked["decisions"][0]["applied"] is False

    applied = _run_cycle(backend, receiver, state_root)
    assert applied["evaluation"]["decisions_skipped"] == 0
    assert applied["evaluation"]["actions_created"] == 1
    assert applied["evaluation"]["simulated_blocks_created"] == 1
    final = _summary(receiver, state_root)
    assert final["decisions"][0]["applied"] is True
    assert len(final["actions"]) == 1
    assert len(final["simulated_blocks"]) == 1


def test_mode_off_and_allowlist_never_create_actions_and_policy_changes_reevaluate(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-b")
    origin = _register_agent(backend, state_root, "node-a")

    # node-b seeded allowlist is 203.0.113.10/32.
    _submit_report(backend, origin, "203.0.113.10")
    assert _sync(backend, receiver, state_root)["received"] == 1
    allow_cycle = _run_cycle(backend, receiver, state_root)
    assert allow_cycle["evaluation"]["no_action"] == 1
    assert allow_cycle["evaluation"]["actions_created"] == 0
    assert allow_cycle["total_simulated_blocks"] == 0

    _operator_update_policy(
        backend,
        "node-b",
        {"expected_version": 1, "mode": "off"},
    )
    _submit_report(backend, origin, "203.0.113.50")
    assert _sync(backend, receiver, state_root)["received"] == 1
    off_cycle = _run_cycle(backend, receiver, state_root)
    assert off_cycle["evaluation"]["no_action"] == 2
    assert off_cycle["evaluation"]["actions_created"] == 0
    assert off_cycle["total_simulated_blocks"] == 0
    summary = _summary(receiver, state_root)
    assert {item["reason_code"] for item in summary["decisions"]} == {
        "allowlisted",
        "mode_off",
    }

    _operator_update_policy(
        backend,
        "node-b",
        {"expected_version": 2, "mode": "auto"},
    )
    auto_cycle = _run_cycle(backend, receiver, state_root)
    assert auto_cycle["evaluation"]["actions_created"] == 1
    assert auto_cycle["evaluation"]["simulated_blocks_created"] == 1
    assert auto_cycle["total_simulated_blocks"] == 1
    summary = _summary(receiver, state_root)
    assert len(summary["actions"]) == 1
    assert summary["actions"][0]["threat_indicator"] == "203.0.113.50"
    assert summary["simulated_blocks"][0]["threat_indicator"] == "203.0.113.50"


# ---------------------------------------------------------------------------
# Untrusted / tampered / non-actionable intelligence
# ---------------------------------------------------------------------------


def test_unverified_tampered_ml_and_informational_rows_never_trigger_mitigation(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    real_report = _submit_report(backend, origin, "203.0.113.60")
    assert _sync(backend, receiver, state_root)["received"] == 1

    # Tamper the stored raw report after verification: re-verification must fail.
    intel_path = intel_db_path(state_root, "node-a")
    with sqlite3.connect(intel_path) as connection:
        row = connection.execute(
            "SELECT raw_record_json FROM received_intelligence WHERE report_id = ?",
            (str(real_report.report_id),),
        ).fetchone()
        assert row is not None
        tampered = json.loads(row[0])
        tampered["title"] = "Tampered after verification"
        connection.execute(
            "UPDATE received_intelligence SET raw_record_json = ? WHERE report_id = ?",
            (json.dumps(tampered), str(real_report.report_id)),
        )
    intel_store = IntelStore(intel_path)
    try:
        stored_row = intel_store.get_verified(real_report.report_id)
    finally:
        intel_store.close()
    assert stored_row is not None
    record, detail = verify_stored_intel_row(stored_row)
    assert record is None
    assert "payload_hash_mismatch" in detail

    # Directly inject ML/informational and malformed rows into the trusted table.
    _insert_raw_intel_row(
        state_root,
        "node-a",
        report_id=str(uuid.uuid4()),
        raw_record_json=json.dumps(
            {
                "engine": "ml",
                "rule_id": ML_ANOMALY_RULE_ID,
                "severity": "info",
                "threat_indicator": "203.0.113.61",
            }
        ),
        indicator="203.0.113.61",
        engine="ml",
        rule_id=ML_ANOMALY_RULE_ID,
        severity="info",
    )
    _insert_raw_intel_row(
        state_root,
        "node-a",
        report_id=str(uuid.uuid4()),
        raw_record_json="{not valid json",
        indicator="203.0.113.62",
    )
    # Rejected reports are not read by mitigation at all.
    intel_store = IntelStore(intel_path)
    try:
        intel_store.record_rejection(uuid.uuid4(), "invalid_signature", "bad signature")
    finally:
        intel_store.close()

    cycle = _run_cycle(backend, receiver, state_root)
    assert cycle["evaluation"]["decisions_created"] == 3
    assert cycle["evaluation"]["no_action"] == 3
    assert cycle["evaluation"]["actions_created"] == 0
    assert cycle["evaluation"]["simulated_blocks_created"] == 0
    assert cycle["total_simulated_blocks"] == 0

    summary = _summary(receiver, state_root)
    assert summary["actions"] == []
    assert summary["simulated_blocks"] == []
    assert len(summary["decisions"]) == 3
    by_report = {item["report_id"]: item for item in summary["decisions"]}
    assert by_report[str(real_report.report_id)]["outcome"] == "no_action"
    assert (
        by_report[str(real_report.report_id)]["reason_code"]
        == "report_not_actionable_or_unverified"
    )
    assert "payload_hash_mismatch" in by_report[str(real_report.report_id)][
        "details"
    ]["verification"]
    reasons = {
        item["threat_indicator"]: item["details"].get("verification", "")
        for item in summary["decisions"]
    }
    assert "not_actionable" in reasons["203.0.113.61"]
    assert reasons["203.0.113.62"] == "stored_report_json_invalid"
    assert all(
        event["details"].get("outcome") != "execute"
        for event in summary["events"]
        if event["action"] == "decision.recorded"
    )

    # A later valid, independently verified report still executes normally.
    _submit_report(backend, origin, "203.0.113.64")
    assert _sync(backend, receiver, state_root)["received"] == 1
    later = _run_cycle(backend, receiver, state_root)
    assert later["evaluation"]["actions_created"] == 1
    assert later["evaluation"]["simulated_blocks_created"] == 1
    assert later["total_simulated_blocks"] == 1
    final = _summary(receiver, state_root)
    assert final["simulated_blocks"][0]["threat_indicator"] == "203.0.113.64"


# ---------------------------------------------------------------------------
# Outbox retry and backend approval binding verification
# ---------------------------------------------------------------------------


def test_audit_outbox_retries_after_backend_failure_restart_and_idempotent_replay(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    _submit_report(backend, origin, "203.0.113.70")
    assert _sync(backend, receiver, state_root)["received"] == 1

    real, faulty = _injected(backend, receiver)
    try:
        faulty.submit_event_errors = [TransientBackendError("audit endpoint down")]
        first = run_mitigation_cycle(receiver, faulty, state_root)
    finally:
        real.close()
    assert first["audit_error_type"] == "TransientBackendError"
    assert first["audit_uploaded"] == 0
    assert first["audit_pending"] > 0
    assert first["total_simulated_blocks"] == 1
    assert _backend_audit(backend, "node-a") == []
    local = _summary(receiver, state_root)
    assert local["pending_audit_events"] == first["audit_pending"]
    assert len(local["simulated_blocks"]) == 1
    pending_count = local["pending_audit_events"]

    # Restart with a healthy backend: pending events upload once.
    second = _run_cycle(backend, receiver, state_root)
    assert second["audit_error"] is None
    assert second["audit_uploaded"] == pending_count
    assert second["audit_pending"] == 0
    assert second["total_simulated_blocks"] == 1
    local = _summary(receiver, state_root)
    assert local["pending_audit_events"] == 0
    mirrored = _backend_audit(backend, "node-a")
    assert len(mirrored) == len(local["events"])

    # Simulate a crash after backend ack but before local uploaded mark: replaying
    # the same event is idempotent on the backend and creates no duplicate row.
    event_id = local["events"][0]["event_id"]
    with _open_mitigation_sqlite(receiver, state_root) as connection:
        connection.execute(
            "UPDATE mitigation_events SET uploaded_at = NULL WHERE event_id = ?",
            (event_id,),
        )
    assert _summary(receiver, state_root)["pending_audit_events"] == 1
    replay = _run_cycle(backend, receiver, state_root)
    assert replay["audit_uploaded"] == 1
    assert replay["audit_pending"] == 0
    assert len(_backend_audit(backend, "node-a")) == len(mirrored)

    # Audit-only retry helper is also idempotent once drained.
    real = _agent_client(backend, receiver)
    try:
        drained = upload_pending_audit_only(receiver, real, state_root)
    finally:
        real.close()
    assert drained == {"uploaded": 0, "pending": 0}


def test_pending_approval_sync_and_binding_verification_fail_closed(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-c")
    origin = _register_agent(backend, state_root, "node-b")
    _submit_report(backend, origin, "198.51.100.33")
    assert _sync(backend, receiver, state_root)["received"] == 1

    # After-evaluation approval sync failure retains local outbox and retries.
    real, faulty = _injected(backend, receiver)
    try:
        faulty.create_approval_errors = [
            TransientBackendError("approval endpoint unavailable")
        ]
        first = run_mitigation_cycle(receiver, faulty, state_root)
    finally:
        real.close()
    assert first["approvals"]["sync_error_type"] == "TransientBackendError"
    assert first["approvals"]["submitted"] == 0
    assert first["audit_error"] is None
    action = _summary(receiver, state_root)["actions"][0]
    assert action["status"] == "pending_approval"
    assert action["approval_synced"] is False
    assert _backend_approvals(backend, "node-c") == []
    event_actions = [
        event["action"] for event in _summary(receiver, state_root)["events"]
    ]
    assert "approval.submitted" not in event_actions

    # Next cycle retries the pending request before evaluating anything else.
    retry = _run_cycle(backend, receiver, state_root)
    assert retry["approvals"]["submitted"] == 1
    assert retry["approvals"]["sync_error"] is None
    assert retry["audit_pending"] == 0
    action = _summary(receiver, state_root)["actions"][0]
    assert action["approval_synced"] is True
    assert len(_backend_approvals(backend, "node-c")) == 1
    assert "approval.submitted" in [
        event["action"] for event in _summary(receiver, state_root)["events"]
    ]

    # Mismatched backend approval binding on refresh is never trusted/executed.
    _operator_decide(backend, action["action_id"], "approve", reason="ok")
    real, faulty = _injected(backend, receiver)
    try:
        backend_approval = ApprovalRecord.model_validate(
            _backend_approvals(backend, "node-c")[0]
        )
        mismatched = ApprovalRecord.model_validate(
            {
                **backend_approval.model_dump(mode="json"),
                "threat_indicator": "203.0.113.99",
            }
        )
        faulty.list_approvals_override = lambda *args, **kwargs: [mismatched]
        mismatch_cycle = run_mitigation_cycle(receiver, faulty, state_root)
    finally:
        real.close()
    assert mismatch_cycle["approvals"]["approved"] == 0
    assert mismatch_cycle["approved_execution"]["executed"] == 0
    assert mismatch_cycle["total_simulated_blocks"] == 0
    summary = _summary(receiver, state_root)
    assert summary["actions"][0]["status"] == "pending_approval"
    verification_events = [
        event
        for event in summary["events"]
        if event["action"] == "approval.verification_failed"
    ]
    assert len(verification_events) == 1
    assert (
        verification_events[0]["details"]["details"]["reason"]
        == "backend_approval_binding_mismatch"
    )
    # Repeating the mismatch still refuses execution and does not spam audit events.
    real, faulty = _injected(backend, receiver)
    try:
        faulty.list_approvals_override = lambda *args, **kwargs: [mismatched]
        repeat_mismatch = run_mitigation_cycle(receiver, faulty, state_root)
    finally:
        real.close()
    assert repeat_mismatch["approved_execution"]["executed"] == 0
    assert (
        len(
            [
                event
                for event in _summary(receiver, state_root)["events"]
                if event["action"] == "approval.verification_failed"
            ]
        )
        == 1
    )

    # Mismatched response to an approval submit leaves local action unsynced.
    _submit_report(backend, origin, "198.51.100.34")
    assert _sync(backend, receiver, state_root)["received"] == 1
    real, faulty = _injected(backend, receiver)
    try:

        def altered_response(payload):
            response = real.create_approval_request(payload)
            return response.model_copy(
                update={
                    "approval": ApprovalRecord.model_validate(
                        {
                            **response.approval.model_dump(mode="json"),
                            "threat_indicator": "203.0.113.99",
                        }
                    )
                }
            )

        faulty.create_approval_override = altered_response
        mismatch_submit = run_mitigation_cycle(receiver, faulty, state_root)
    finally:
        real.close()
    assert mismatch_submit["approvals"]["sync_error_type"] == "BackendProtocolError"
    actions_by_indicator = {
        item["threat_indicator"]: item
        for item in _summary(receiver, state_root)["actions"]
    }
    second_action = actions_by_indicator["198.51.100.34"]
    assert second_action["approval_synced"] is False
    assert second_action["status"] == "pending_approval"

    # A later healthy cycle idempotently replays and syncs the same request.
    # The first action executes after the operator approval is now fetched, while
    # the second remains pending after its approval is registered.
    repaired = _run_cycle(backend, receiver, state_root)
    assert repaired["approvals"]["submitted"] == 1
    assert repaired["audit_pending"] == 0
    actions_by_indicator = {
        item["threat_indicator"]: item
        for item in _summary(receiver, state_root)["actions"]
    }
    assert actions_by_indicator["198.51.100.33"]["status"] == "executed"
    assert actions_by_indicator["198.51.100.34"]["approval_synced"] is True
    assert len(_backend_approvals(backend, "node-c")) == 2


# ---------------------------------------------------------------------------
# Three independent agents against the real backend
# ---------------------------------------------------------------------------


def test_three_agents_enforce_independent_policies_and_isolated_surfaces(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    node_a = _register_agent(backend, state_root, "node-a")
    node_b = _register_agent(backend, state_root, "node-b")
    node_c = _register_agent(backend, state_root, "node-c")

    # A reports allowlisted-on-B indicator; B reports a non-allowlisted indicator.
    _submit_report(backend, node_a, "203.0.113.10")
    _submit_report(backend, node_b, "203.0.113.50")

    # Each receiver only sees reports from other nodes.
    assert _sync(backend, node_a, state_root)["received"] == 1
    assert _sync(backend, node_b, state_root)["received"] == 1
    assert _sync(backend, node_c, state_root)["received"] == 2

    cycle_a = _run_cycle(backend, node_a, state_root)
    cycle_b = _run_cycle(backend, node_b, state_root)
    cycle_c = _run_cycle(backend, node_c, state_root)

    # node-a: auto with empty allowlist -> executes simulated block.
    assert cycle_a["evaluation"]["simulated_blocks_created"] == 1
    assert cycle_a["total_simulated_blocks"] == 1
    # node-b: auto but seeded allowlist covers 203.0.113.10 -> no action.
    assert cycle_b["evaluation"]["no_action"] == 1
    assert cycle_b["evaluation"]["actions_created"] == 0
    assert cycle_b["total_simulated_blocks"] == 0
    # node-c: approval mode with two reports -> two pending approvals, no blocks.
    assert cycle_c["evaluation"]["pending_approvals_created"] == 2
    assert cycle_c["approvals"]["submitted"] == 2
    assert cycle_c["total_simulated_blocks"] == 0

    summary_a = _summary(node_a, state_root)
    summary_b = _summary(node_b, state_root)
    summary_c = _summary(node_c, state_root)
    assert summary_a["simulated_blocks"][0]["threat_indicator"] == "203.0.113.50"
    assert summary_b["simulated_blocks"] == []
    assert len(summary_b["decisions"]) == 1
    assert summary_b["decisions"][0]["reason_code"] == "allowlisted"
    assert len(summary_c["actions"]) == 2
    assert all(
        item["status"] == "pending_approval" for item in summary_c["actions"]
    )
    assert _backend_approvals(backend, "node-a") == []
    assert _backend_approvals(backend, "node-b") == []
    backend_c_approvals = _backend_approvals(backend, "node-c")
    assert len(backend_c_approvals) == 2
    by_indicator = {item["threat_indicator"]: item for item in backend_c_approvals}
    assert set(by_indicator) == {"203.0.113.10", "203.0.113.50"}

    # Operator approves only the .10 action for node-c and rejects the .50 action.
    _operator_decide(
        backend,
        by_indicator["203.0.113.10"]["action_id"],
        "approve",
        reason="approved .10",
    )
    _operator_decide(
        backend,
        by_indicator["203.0.113.50"]["action_id"],
        "reject",
        reason="rejected .50",
    )
    resolved_c = _run_cycle(backend, node_c, state_root)
    assert resolved_c["approvals"]["approved"] == 1
    assert resolved_c["approvals"]["rejected"] == 1
    assert resolved_c["approved_execution"]["executed"] == 1
    assert resolved_c["total_simulated_blocks"] == 1
    summary_c = _summary(node_c, state_root)
    assert summary_c["simulated_blocks"][0]["threat_indicator"] == "203.0.113.10"
    status_by_indicator = {
        item["threat_indicator"]: item["status"]
        for item in summary_c["actions"]
    }
    assert status_by_indicator == {
        "203.0.113.10": "executed",
        "203.0.113.50": "rejected",
    }

    # Repeated cycles and a simulated restart change nothing and duplicate nothing.
    for identity in (node_a, node_b, node_c):
        before = _summary(identity, state_root)
        _run_cycle(backend, identity, state_root)
        after = _summary(identity, state_root)
        assert len(after["actions"]) == len(before["actions"])
        assert len(after["simulated_blocks"]) == len(before["simulated_blocks"])
        assert len(after["decisions"]) == len(before["decisions"])
    assert len(_summary(node_a, state_root)["simulated_blocks"]) == 1
    assert len(_summary(node_b, state_root)["simulated_blocks"]) == 0
    assert len(_summary(node_c, state_root)["simulated_blocks"]) == 1

    # Backend audit mirror is per-node and reflects each agent's own policy.
    audit_a = _backend_audit(backend, "node-a")
    audit_b = _backend_audit(backend, "node-b")
    audit_c = _backend_audit(backend, "node-c")
    assert [item["details"]["threat_indicator"] for item in audit_a if item["action"] == "action.executed"] == [
        "203.0.113.50"
    ]
    assert [item for item in audit_b if item["action"] in ("action.executed", "block.simulated")] == []
    assert [item["details"]["threat_indicator"] for item in audit_c if item["action"] == "action.executed"] == [
        "203.0.113.10"
    ]
    assert all(item["node_name"] == "node-a" for item in audit_a)
    assert all(item["node_name"] == "node-b" for item in audit_b)
    assert all(item["node_name"] == "node-c" for item in audit_c)


# ---------------------------------------------------------------------------
# Runtime policy cache and CLI wiring
# ---------------------------------------------------------------------------


def test_runtime_refuses_stale_or_conflicting_policy_and_keeps_cached_policy(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    identity = _register_agent(backend, state_root, "node-a")
    _operator_update_policy(
        backend,
        "node-a",
        {"expected_version": 1, "mode": "approval", "allowlist": ["203.0.113.10/32"]},
    )
    state = LocalState(state_root / "node-a" / "state.sqlite3")
    real, faulty = _injected(backend, identity)
    runtime = AgentRuntime(
        identity=identity,
        identity_path=state_root / "node-a" / "identity.json",
        state=state,
        client=faulty,
    )
    try:
        heartbeat = runtime.heartbeat_once()
        assert heartbeat.policy.version == 2
        with MitigationStore(mitigation_db_path(state_root, "node-a")) as store:
            cached = store.load_policy(identity.node_id)
        assert cached == PolicySnapshot(
            mode=PolicyMode.APPROVAL,
            allowlist=["203.0.113.10/32"],
            version=2,
        )

        # Simulate a backend regression/conflict in the heartbeat policy.
        original_heartbeat = real.heartbeat

        def stale_heartbeat(payload):
            response = original_heartbeat(payload)
            return response.model_copy(
                update={
                    "policy": PolicySnapshot(
                        mode=PolicyMode.AUTO, allowlist=[], version=1
                    )
                }
            )

        real.heartbeat = stale_heartbeat  # type: ignore[method-assign]
        with pytest.raises(AgentFatalError, match="Policy cache rejected"):
            runtime.heartbeat_once()

        def conflicting_heartbeat(payload):
            response = original_heartbeat(payload)
            return response.model_copy(
                update={"policy": PolicySnapshot(mode=PolicyMode.OFF, version=2)}
            )

        real.heartbeat = conflicting_heartbeat  # type: ignore[method-assign]
        with pytest.raises(AgentFatalError, match="Policy cache rejected"):
            runtime.heartbeat_once()
    finally:
        state.close()
        real.close()

    with MitigationStore(mitigation_db_path(state_root, "node-a")) as store:
        cached = store.load_policy(identity.node_id)
    assert cached == PolicySnapshot(
        mode=PolicyMode.APPROVAL,
        allowlist=["203.0.113.10/32"],
        version=2,
    )


def test_agent_cli_mitigate_show_cleanup_and_exit_codes(
    backend, tmp_path: Path, monkeypatch, capsys, restore_logging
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

    _submit_report(backend, origin, "203.0.113.50")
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
    output = capsys.readouterr().out
    payload = json.loads(output)
    assert payload["evaluation"]["simulated_blocks_created"] == 1
    assert payload["audit_pending"] == 0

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
    assert len(shown["actions"]) == 1
    assert len(shown["simulated_blocks"]) == 1
    assert shown["pending_audit_events"] == 0

    # Dry-run persists decisions without creating actions, then normal run applies.
    _submit_report(backend, origin, "203.0.113.51")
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
    assert (
        cli_module.main(
            [
                "mitigate",
                "--name",
                "node-a",
                "--state-root",
                str(state_root),
                "--dry-run",
                "--log-level",
                "ERROR",
            ]
        )
        == 0
    )
    dry = json.loads(capsys.readouterr().out)
    assert dry["execute_decisions"] == 1
    assert len(_summary(load_identity(state_root / "node-a" / "identity.json"), state_root)["actions"]) == 1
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
    dry_shown = json.loads(capsys.readouterr().out)
    assert len(dry_shown["actions"]) == 1
    assert len(dry_shown["simulated_blocks"]) == 1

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
    capsys.readouterr()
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
    applied_shown = json.loads(capsys.readouterr().out)
    assert len(applied_shown["actions"]) == 2
    assert len(applied_shown["simulated_blocks"]) == 2

    # Missing identity is a transport/setup failure (exit 2).
    assert (
        cli_module.main(
            [
                "show-mitigations",
                "--name",
                "node-missing",
                "--state-root",
                str(state_root),
            ]
        )
        == 2
    )
    capsys.readouterr()

    # Deferred transient sync failure maps to exit code 2.
    real = _agent_client(backend, load_identity(state_root / "node-a" / "identity.json"))
    faulty = _InjectedClient(real)
    faulty.get_policy_errors = [TransientBackendError("offline")]
    monkeypatch.setattr(cli_module, "BackendClient", lambda *a, **k: faulty)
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
    capsys.readouterr()

    # Policy conflict/auth failures are fatal (exit code 1).
    faulty.get_policy_errors = [
        BackendHTTPError(401, "invalid_api_key", "bad key")
    ]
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
        == 1
    )
    capsys.readouterr()
    faulty.get_policy_override = lambda: PolicySnapshot(
        mode=PolicyMode.OFF, allowlist=[], kill_switch=False, version=1
    )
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
        == 1
    )
    capsys.readouterr()
    faulty.get_policy_override = None
    real.close()
    monkeypatch.setattr(cli_module, "BackendClient", factory)

    # A new identity clears stale local caches for that name before running.
    stale_dir = state_root / "node-c"
    stale_dir.mkdir(parents=True, exist_ok=True)
    for filename in ("state.sqlite3", "intel.sqlite3", "mitigation.sqlite3"):
        (stale_dir / filename).write_bytes(b"not a sqlite database")
    assert (
        cli_module.main(
            [
                "mitigate",
                "--name",
                "node-c",
                "--seed-file",
                str(seeds["node-c"]["seed_file"]),
                "--state-root",
                str(state_root),
                "--dry-run",
                "--log-level",
                "ERROR",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        cli_module.main(
            [
                "show-mitigations",
                "--name",
                "node-c",
                "--state-root",
                str(state_root),
            ]
        )
        == 0
    )
    cleaned = json.loads(capsys.readouterr().out)
    assert cleaned["cached_policy"]["version"] == 1
    assert cleaned["decisions"] == []


# ---------------------------------------------------------------------------
# Simulated-only safety boundary
# ---------------------------------------------------------------------------


def test_mitigation_execution_never_invokes_os_or_firewall_commands(
    backend, tmp_path: Path, monkeypatch
) -> None:
    def _forbidden(*args, **kwargs):
        raise AssertionError("mitigation attempted to invoke an OS/process primitive")

    monkeypatch.setattr(subprocess, "run", _forbidden)
    monkeypatch.setattr(subprocess, "Popen", _forbidden)
    monkeypatch.setattr(os, "system", _forbidden)
    monkeypatch.setattr(os, "popen", _forbidden)

    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    _submit_report(backend, origin, "203.0.113.80")
    assert _sync(backend, receiver, state_root)["received"] == 1
    cycle = _run_cycle(backend, receiver, state_root)
    assert cycle["evaluation"]["simulated_blocks_created"] == 1
    block = _summary(receiver, state_root)["simulated_blocks"][0]
    assert block["simulated"] is True

    # Static check: the mitigation module imports no process/network/firewall API.
    tree = ast.parse(Path(mitigation_module.__file__).read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    for forbidden_module in ("subprocess", "socket", "ctypes", "shutil", "winreg"):
        assert forbidden_module not in imported
    source = Path(mitigation_module.__file__).read_text(encoding="utf-8").lower()
    for firewall_tool in ("iptables", "ip6tables", "nft ", "netsh", "pfctl", "ufw "):
        assert firewall_tool not in source
