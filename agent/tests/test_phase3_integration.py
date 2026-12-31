"""Phase 3 end-to-end integration scenarios A-I across agents, backend and dashboard.

Each scenario uses the real FastAPI backend (through ``TestClient``) and the real
agent runtime/intel/mitigation/reporting/orchestration modules, then verifies
state in the local agent stores, backend persistence, operator APIs and the M8
dashboard APIs. Nothing is mocked except transport faults injected on purpose.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import timedelta
from pathlib import Path

from aegis_agent.client import BackendClient, TransientBackendError
from aegis_agent.identity import load_identity, resolve_identity
from aegis_agent.intel import intel_db_path, sync_intel
from aegis_agent.local_state import LocalState
from aegis_agent.mitigation import MitigationStore, mitigation_db_path, run_mitigation_cycle
from aegis_agent.reports import create_signed_threat_report
from aegis_agent.runtime import AgentRuntime
from aegis_backend.main import create_app
from aegis_backend.models import Node, ThreatReport
from aegis_backend.time_utils import utcnow
from aegis_contracts import (
    DetectionReport,
    SignedThreatReport,
    ThreatReportPayload,
    generate_ed25519_private_key,
    sign_threat_payload,
)
from fastapi.testclient import TestClient
from sqlalchemy import select

OPERATOR_TOKEN = "test-operator-token"
DASHBOARD_PATHS = (
    "/overview",
    "/agents",
    "/threat-reports",
    "/policy",
    "/approvals",
    "/operations",
    "/activity",
    "/analytics",
)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _operator_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {OPERATOR_TOKEN}"}


def _backend_client(backend, identity, *, http_client=None) -> BackendClient:
    return BackendClient(
        identity.backend_url,
        identity.api_key,
        http_client=http_client if http_client is not None else backend[0],
    )


def _register_agent(backend, state_root: Path, name: str):
    test_client, _settings, seeds = backend
    identity, id_path, _created = resolve_identity(
        state_root, name, seed_file=Path(seeds[name]["seed_file"])
    )
    state = LocalState(id_path.parent / "state.sqlite3")
    client = _backend_client(backend, identity, http_client=test_client)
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
        client.close()
        state.close()
    return load_identity(id_path)


def _heartbeat(backend, identity, state_root: Path, *, http_client=None):
    id_path = state_root / identity.name / "identity.json"
    state = LocalState(id_path.parent / "state.sqlite3")
    client = _backend_client(backend, identity, http_client=http_client)
    runtime = AgentRuntime(
        identity=load_identity(id_path),
        identity_path=id_path,
        state=state,
        client=client,
        hostname="test-host",
        platform_name="test-os",
    )
    try:
        return runtime.step()
    finally:
        client.close()
        state.close()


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


def _detection_payload(indicator: str) -> DetectionReport:
    return DetectionReport.model_validate(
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


def _create_signed_report(backend, origin, indicator: str):
    client = _backend_client(backend, origin)
    try:
        response = client.submit_detection(_detection_payload(indicator))
        return create_signed_threat_report(response.detection, origin)
    finally:
        client.close()


def _submit_report(backend, origin, indicator: str):
    signed = _create_signed_report(backend, origin, indicator)
    client = _backend_client(backend, origin)
    try:
        return client.submit_threat_report(signed).report
    finally:
        client.close()


def _sync(backend, identity, state_root: Path, *, page_size: int = 100):
    client = _backend_client(backend, identity)
    try:
        return sync_intel(identity, client, state_root, page_size=page_size)
    finally:
        client.close()


def _run_cycle(backend, identity, state_root: Path, *, client=None):
    backend_client = client if client is not None else _backend_client(backend, identity)
    try:
        return run_mitigation_cycle(identity, backend_client, state_root)
    finally:
        if client is None:
            backend_client.close()


def _summary(identity, state_root: Path) -> dict[str, object]:
    with MitigationStore(mitigation_db_path(state_root, identity.name)) as store:
        return store.summary(identity.node_id)


def _intel_state(identity, state_root: Path) -> dict[str, list[dict]]:
    connection = sqlite3.connect(intel_db_path(state_root, identity.name))
    connection.row_factory = sqlite3.Row
    try:
        received = [
            dict(row)
            for row in connection.execute(
                "SELECT report_id, origin_node_name, threat_indicator "
                "FROM received_intelligence ORDER BY report_id"
            )
        ]
        rejected = [
            dict(row)
            for row in connection.execute(
                "SELECT report_id, reason_code FROM rejected_reports ORDER BY report_id"
            )
        ]
        rejected_count = connection.execute(
            "SELECT COUNT(*) FROM rejected_reports"
        ).fetchone()[0]
    finally:
        connection.close()
    return {"received": received, "rejected": rejected, "rejected_count": rejected_count}


def _operator_update_policy(backend, node_name: str, payload: dict) -> dict:
    response = backend[0].put(
        f"/api/v1/operator/nodes/{node_name}/policy",
        headers=_operator_headers(),
        json=payload,
    )
    assert response.status_code == 200, response.text
    return response.json()


def _operator_kill_switch(backend, node_name: str, expected_version: int, enabled: bool) -> dict:
    response = backend[0].post(
        f"/api/v1/operator/nodes/{node_name}/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": expected_version, "enabled": enabled},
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


def _operator_operation(backend, action_id: str) -> dict:
    response = backend[0].get(
        f"/api/v1/operator/mitigation/operations/{action_id}",
        headers=_operator_headers(),
    )
    assert response.status_code == 200, response.text
    return response.json()


def _operator_operation_post(backend, action_id: str, command: str, body: dict):
    return backend[0].post(
        f"/api/v1/operator/mitigation/operations/{action_id}/{command}",
        headers=_operator_headers(),
        json=body,
    )


def _dashboard(backend, path: str, **params) -> dict:
    response = backend[0].get(
        f"/api/v1/operator/dashboard{path}",
        headers=_operator_headers(),
        params=params,
    )
    assert response.status_code == 200, response.text
    return response.json()


def _assert_dashboard_surface_clean(backend, identities=()) -> dict[str, dict]:
    """Load every dashboard endpoint and ensure no credentials leak into them."""

    payloads = {path: _dashboard(backend, path) for path in DASHBOARD_PATHS}
    if identities:
        agent = identities[0]
        payloads["/agents/node-a"] = _dashboard(backend, f"/agents/{agent.name}")
    serialized = json.dumps(payloads, default=str)
    assert OPERATOR_TOKEN not in serialized
    for seed in backend[2].values():
        assert str(seed["api_key"]) not in serialized
    for identity in identities:
        assert identity.api_key not in serialized
        assert identity.private_key_pem not in serialized
    return payloads


class _FlakyClient:
    """Wrap a real BackendClient and inject one transport fault when armed."""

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


# ---------------------------------------------------------------------------
# Scenario A - automatic simulated mitigation
# ---------------------------------------------------------------------------


def test_scenario_a_auto_mode_executes_simulated_mitigation_end_to_end(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    indicator = "203.0.113.50"

    report = _submit_report(backend, origin, indicator)
    assert _sync(backend, receiver, state_root) == {
        "pages": 1,
        "received": 1,
        "rejected": 0,
        "complete": True,
    }

    cycle = _run_cycle(backend, receiver, state_root)
    assert cycle["policy"]["mode"] == "auto"
    assert cycle["evaluation"]["execute_decisions"] == 1
    assert cycle["operations"]["operations_registered"] == 1
    assert cycle["operations"]["attempts_claimed"] == 1
    assert cycle["operations"]["results_reported"] == 1
    assert cycle["approved_execution"] == {
        "executed": 1,
        "simulated_blocks_created": 1,
        "blocked": 0,
    }
    assert cycle["total_simulated_blocks"] == 1
    assert cycle["audit_pending"] == 0

    summary = _summary(receiver, state_root)
    assert summary["schema_versions"] == [1, 2]
    assert len(summary["actions"]) == 1
    action = summary["actions"][0]
    action_id = action["action_id"]
    assert action["status"] == "executed"
    assert action["threat_indicator"] == indicator
    assert action["action_type"] == "simulated_block_ip"
    assert len(summary["simulated_blocks"]) == 1
    block = summary["simulated_blocks"][0]
    assert block["simulated"] is True
    assert block["action_type"] == "simulated_block_ip"
    assert block["threat_indicator"] == indicator
    assert summary["attempts"][0]["status"] == "succeeded"
    assert summary["attempts"][0]["report_synced"] == 1
    assert summary["attempts"][0]["block_id"] == block["block_id"]
    assert summary["pending_audit_events"] == 0

    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "succeeded"
    assert backend_op["result_outcome"] == "succeeded"
    assert backend_op["action_type"] == "simulated_block_ip"
    assert len(backend_op["attempts"]) == 1
    assert backend_op["attempts"][0]["status"] == "succeeded"
    assert backend_op["attempts"][0]["block_id"] == block["block_id"]
    assert [t["new_state"] for t in backend_op["transitions"]] == [
        "requested",
        "policy_validation",
        "ready",
        "executing",
        "succeeded",
    ]

    payloads = _assert_dashboard_surface_clean(backend, (receiver, origin))
    overview = payloads["/overview"]
    assert overview["summary"]["threat_reports_total"] == 1
    assert overview["summary"]["threat_reports_verified"] == 1
    assert overview["summary"]["detections_total"] == 1
    assert overview["summary"]["operations_total"] == 1
    assert overview["summary"]["operations_succeeded"] == 1
    assert overview["summary"]["agents_online"] == 2

    reports = payloads["/threat-reports"]
    assert reports["page"]["total"] == 1
    assert reports["trusted_count"] == 1
    assert reports["items"][0]["report_id"] == str(report.report_id)
    assert reports["items"][0]["signature_verified"] is True
    assert reports["items"][0]["trusted"] is True

    operations = payloads["/operations"]
    assert operations["page"]["total"] == 1
    assert operations["items"][0]["state"] == "succeeded"
    assert operations["state_counts"]["succeeded"] == 1

    analytics = payloads["/analytics"]
    assert analytics["mitigation"]["terminal_outcomes"]["succeeded"] == 1
    assert analytics["mitigation"]["attempts_total"] == 1
    assert analytics["mitigation"]["success_rate_percent"] == 100.0
    assert analytics["recovery"]["current_recovery_required"] == 0

    # A second cycle is fully idempotent across local and central state.
    second = _run_cycle(backend, receiver, state_root)
    assert second["operations"]["operations_registered"] == 0
    assert second["operations"]["attempts_claimed"] == 0
    assert second["total_simulated_blocks"] == 1
    assert len(_operator_operation(backend, action_id)["attempts"]) == 1
    assert _dashboard(backend, "/operations")["page"]["total"] == 1


# ---------------------------------------------------------------------------
# Scenario B - approval-required flow with operator authorization
# ---------------------------------------------------------------------------


def test_scenario_b_approval_required_waits_for_operator_then_executes_once(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-c")
    origin = _register_agent(backend, state_root, "node-b")
    indicator = "203.0.113.51"

    _submit_report(backend, origin, indicator)
    assert _sync(backend, receiver, state_root)["received"] == 1

    pending = _run_cycle(backend, receiver, state_root)
    assert pending["policy"]["mode"] == "approval"
    assert pending["evaluation"]["approval_required_decisions"] == 1
    assert pending["evaluation"]["pending_approvals_created"] == 1
    assert pending["approvals"]["submitted"] == 1
    assert pending["operations"]["attempts_claimed"] == 0
    assert pending["approved_execution"] == {
        "executed": 0,
        "simulated_blocks_created": 0,
        "blocked": 0,
    }
    assert pending["total_simulated_blocks"] == 0

    summary = _summary(receiver, state_root)
    assert summary["actions"][0]["status"] == "pending_approval"
    assert summary["simulated_blocks"] == []
    action_id = summary["actions"][0]["action_id"]
    assert _operator_operation(backend, action_id)["state"] == "awaiting_approval"

    approvals = _dashboard(backend, "/approvals")
    assert approvals["page"]["total"] == 1
    assert approvals["status_counts"]["pending"] == 1
    assert approvals["items"][0]["action_id"] == action_id
    assert approvals["items"][0]["node_name"] == "node-c"
    assert approvals["items"][0]["threat_indicator"] == indicator
    assert _dashboard(backend, "/operations", state="awaiting_approval")["page"]["total"] == 1
    assert _dashboard(backend, "/overview")["summary"]["approvals_pending"] == 1

    decision = _operator_decide(backend, action_id, "approve")
    assert decision["approval"]["status"] == "approved"
    assert decision["approval"]["decided_by"] == "operator"

    executed = _run_cycle(backend, receiver, state_root)
    assert executed["approvals"]["approved"] == 1
    assert executed["operations"]["attempts_claimed"] == 1
    assert executed["approved_execution"] == {
        "executed": 1,
        "simulated_blocks_created": 1,
        "blocked": 0,
    }
    summary = _summary(receiver, state_root)
    assert summary["actions"][0]["status"] == "executed"
    assert len(summary["simulated_blocks"]) == 1
    assert summary["attempts"][0]["status"] == "succeeded"
    assert _operator_operation(backend, action_id)["state"] == "succeeded"

    approvals_after = _dashboard(backend, "/approvals")
    assert approvals_after["status_counts"]["pending"] == 0
    assert approvals_after["status_counts"]["approved"] == 1
    operations_after = _dashboard(backend, "/operations")
    assert operations_after["page"]["total"] == 1
    assert operations_after["items"][0]["state"] == "succeeded"
    assert _dashboard(backend, "/overview")["summary"]["operations_succeeded"] == 1

    # Re-running after approval never creates a second block or approval.
    repeat = _run_cycle(backend, receiver, state_root)
    assert repeat["approved_execution"]["executed"] == 0
    assert repeat["total_simulated_blocks"] == 1
    assert _dashboard(backend, "/approvals")["page"]["total"] == 1


# ---------------------------------------------------------------------------
# Scenario C - multi-agent intelligence sharing and pagination
# ---------------------------------------------------------------------------


def test_scenario_c_multi_agent_sharing_self_exclusion_and_pagination(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    node_a = _register_agent(backend, state_root, "node-a")
    node_b = _register_agent(backend, state_root, "node-b")
    node_c = _register_agent(backend, state_root, "node-c")

    report_b = _submit_report(backend, node_b, "203.0.113.60")
    report_c = _submit_report(backend, node_c, "203.0.113.61")

    # node-a pages through both reports one at a time and independently verifies each.
    synced_a = _sync(backend, node_a, state_root, page_size=1)
    assert synced_a == {"pages": 2, "received": 2, "rejected": 0, "complete": True}
    intel_a = _intel_state(node_a, state_root)
    assert {row["threat_indicator"] for row in intel_a["received"]} == {
        "203.0.113.60",
        "203.0.113.61",
    }
    assert intel_a["rejected"] == []

    # Self-exclusion is server-side: each origin receives only the other's report.
    synced_b = _sync(backend, node_b, state_root, page_size=1)
    assert synced_b["received"] == 1
    intel_b = _intel_state(node_b, state_root)
    assert [row["report_id"] for row in intel_b["received"]] == [str(report_c.report_id)]

    synced_c = _sync(backend, node_c, state_root, page_size=1)
    assert synced_c["received"] == 1
    intel_c = _intel_state(node_c, state_root)
    assert [row["report_id"] for row in intel_c["received"]] == [str(report_b.report_id)]

    # Re-syncing after cursor persistence is idempotent for every agent.
    for identity in (node_a, node_b, node_c):
        again = _sync(backend, identity, state_root, page_size=1)
        assert again == {"pages": 0, "received": 0, "rejected": 0, "complete": True}
    assert len(_intel_state(node_a, state_root)["received"]) == 2

    payloads = _assert_dashboard_surface_clean(backend, (node_a, node_b, node_c))
    reports = payloads["/threat-reports"]
    assert reports["page"]["total"] == 2
    assert {item["origin_node_name"] for item in reports["items"]} == {"node-b", "node-c"}
    assert {item["threat_indicator"] for item in reports["items"]} == {
        "203.0.113.60",
        "203.0.113.61",
    }
    assert all(item["signature_verified"] for item in reports["items"])
    assert all(item["trusted"] for item in reports["items"])
    by_node = _dashboard(backend, "/threat-reports", node="node-b")
    assert by_node["page"]["total"] == 1
    assert by_node["items"][0]["report_id"] == str(report_b.report_id)
    searched = _dashboard(backend, "/threat-reports", search="203.0.113.61")
    assert searched["page"]["total"] == 1
    assert searched["items"][0]["origin_node_name"] == "node-c"
    assert payloads["/overview"]["summary"]["agents_online"] == 3


# ---------------------------------------------------------------------------
# Scenario D - invalid signature rejection and tampered report quarantine
# ---------------------------------------------------------------------------


def test_scenario_d_invalid_signatures_rejected_and_tampered_reports_quarantined(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin_b = _register_agent(backend, state_root, "node-b")
    origin_c = _register_agent(backend, state_root, "node-c")

    # 1. A valid signed report whose signature was signed by the wrong key is
    # rejected at ingest and never persisted.
    signed = _create_signed_report(backend, origin_b, "203.0.113.70")
    wrong_private = generate_ed25519_private_key()
    payload = ThreatReportPayload.model_validate(
        {name: getattr(signed, name) for name in ThreatReportPayload.model_fields}
    )
    forged = signed.model_dump(mode="json")
    forged["signature"] = sign_threat_payload(wrong_private, payload).signature
    forged_report = SignedThreatReport.model_validate(forged)
    client_b = _backend_client(backend, origin_b)
    try:
        rejected = client_b.submit_threat_report(forged_report)
    except Exception as exc:  # BackendHTTPError expected
        assert getattr(exc, "status_code", None) == 422, exc
        assert getattr(exc, "code", None) == "invalid_signature", exc
    else:  # pragma: no cover - defensive
        raise AssertionError(f"forged report unexpectedly accepted: {rejected}")
    finally:
        client_b.close()

    # A valid report can be stored after the forged attempt was rejected.
    assert _dashboard(backend, "/threat-reports")["page"]["total"] == 0
    valid_b = _create_signed_report(backend, origin_b, "203.0.113.71")
    client_b = _backend_client(backend, origin_b)
    try:
        stored_b = client_b.submit_threat_report(valid_b).report
    finally:
        client_b.close()

    # 2. A stored report whose signature bytes are altered after ingest fails
    # independent verification on the receiving agent and is quarantined.
    with backend[0].app.state.session_factory() as session:
        row_b = session.get(ThreatReport, valid_b.report_id)
        assert row_b is not None
        altered = "A" if row_b.signature[-1] != "A" else "B"
        row_b.signature = row_b.signature[:-1] + altered
        session.commit()

    # 3. A stored report whose signed content is altered must fail the canonical
    # payload hash check and is quarantined with a distinct reason.
    valid_c = _create_signed_report(backend, origin_c, "203.0.113.72")
    client_c = _backend_client(backend, origin_c)
    try:
        stored_c = client_c.submit_threat_report(valid_c).report
    finally:
        client_c.close()
    with backend[0].app.state.session_factory() as session:
        row_c = session.get(ThreatReport, valid_c.report_id)
        assert row_c is not None
        row_c.title = "Tampered title"
        session.commit()

    synced = _sync(backend, receiver, state_root)
    assert synced["received"] == 0
    assert synced["rejected"] == 2
    intel = _intel_state(receiver, state_root)
    assert intel["received"] == []
    reasons = {row["report_id"]: row["reason_code"] for row in intel["rejected"]}
    assert reasons == {
        str(stored_b.report_id): "invalid_signature",
        str(stored_c.report_id): "payload_hash_mismatch",
    }

    # Dashboard live verification also flags both stored rows as untrusted.
    detail_b = _dashboard(backend, f"/threat-reports/{stored_b.report_id}")
    assert detail_b["signature_verified"] is False
    assert detail_b["trusted"] is False
    detail_c = _dashboard(backend, f"/threat-reports/{stored_c.report_id}")
    assert detail_c["signature_verified"] is False
    assert detail_c["trusted"] is False
    listing = _dashboard(backend, "/threat-reports")
    assert listing["page"]["total"] == 2
    assert listing["trusted_count"] == 0

    # No locally trusted intelligence exists, so mitigation cannot execute.
    cycle = _run_cycle(backend, receiver, state_root)
    assert cycle["total_simulated_blocks"] == 0
    assert cycle["operations"]["operations_registered"] == 0
    assert _dashboard(backend, "/operations")["page"]["total"] == 0


# ---------------------------------------------------------------------------
# Scenario E - kill-switch blocks execution until disabled
# ---------------------------------------------------------------------------


def test_scenario_e_kill_switch_blocks_and_disable_resumes_execution(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    indicator = "203.0.113.80"
    _submit_report(backend, origin, indicator)
    assert _sync(backend, receiver, state_root)["received"] == 1

    enabled = _operator_kill_switch(backend, "node-a", 1, True)
    assert enabled["kill_switch"] is True
    assert enabled["version"] == 2

    blocked = _run_cycle(backend, receiver, state_root)
    assert blocked["policy"]["kill_switch"] is True
    assert blocked["evaluation"]["no_action"] == 1
    assert blocked["evaluation"]["execute_decisions"] == 0
    assert blocked["evaluation"]["actions_created"] == 0
    assert blocked["operations"]["operations_registered"] == 0
    assert blocked["operations"]["attempts_claimed"] == 0
    assert blocked["approved_execution"] == {
        "executed": 0,
        "simulated_blocks_created": 0,
        "blocked": 0,
    }
    assert blocked["total_simulated_blocks"] == 0

    summary = _summary(receiver, state_root)
    assert summary["actions"] == []
    assert summary["simulated_blocks"] == []
    assert summary["decisions"][0]["outcome"] == "no_action"
    assert summary["decisions"][0]["reason_code"] == "kill_switch"
    assert summary["decisions"][0]["policy_version"] == 2

    policy = _dashboard(backend, "/policy")
    assert policy["kill_switch_enabled_count"] == 1
    nodes = {node["name"]: node for node in policy["nodes"]}
    assert nodes["node-a"]["kill_switch"] is True
    assert nodes["node-a"]["policy_version"] == 2
    assert _dashboard(backend, "/operations")["page"]["total"] == 0
    assert _dashboard(backend, "/overview")["summary"]["kill_switches_enabled"] == 1

    disabled = _operator_kill_switch(backend, "node-a", 2, False)
    assert disabled["kill_switch"] is False
    assert disabled["version"] == 3

    resumed = _run_cycle(backend, receiver, state_root)
    assert resumed["policy"]["kill_switch"] is False
    assert resumed["operations"]["attempts_claimed"] == 1
    assert resumed["approved_execution"] == {
        "executed": 1,
        "simulated_blocks_created": 1,
        "blocked": 0,
    }
    assert resumed["total_simulated_blocks"] == 1
    summary = _summary(receiver, state_root)
    assert len(summary["actions"]) == 1
    assert summary["actions"][0]["status"] == "executed"
    assert _dashboard(backend, "/policy")["kill_switch_enabled_count"] == 0
    assert _dashboard(backend, "/operations")["items"][0]["state"] == "succeeded"


# ---------------------------------------------------------------------------
# Scenario F - duplicate intelligence and mitigation are suppressed
# ---------------------------------------------------------------------------


def test_scenario_f_duplicate_intelligence_and_mitigation_are_suppressed_once(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin_b = _register_agent(backend, state_root, "node-b")
    origin_c = _register_agent(backend, state_root, "node-c")
    indicator = "203.0.113.90"

    # Exact replay of the same signed report returns duplicate=True and stores once.
    client_b = _backend_client(backend, origin_b)
    try:
        response = client_b.submit_detection(_detection_payload(indicator))
        signed = create_signed_threat_report(response.detection, origin_b)
        first = client_b.submit_threat_report(signed)
        replay = client_b.submit_threat_report(signed)
        assert first.duplicate is False
        assert replay.duplicate is True
        assert replay.report.report_id == first.report.report_id
    finally:
        client_b.close()

    # A second origin reporting the same indicator creates duplicate intelligence.
    _submit_report(backend, origin_c, indicator)
    synced = _sync(backend, receiver, state_root)
    assert synced["received"] == 2
    assert synced["rejected"] == 0

    cycle = _run_cycle(backend, receiver, state_root)
    assert cycle["evaluation"]["execute_decisions"] == 1
    assert cycle["evaluation"]["duplicate_suppressed"] == 1
    assert cycle["evaluation"]["actions_created"] == 1
    assert cycle["operations"]["operations_registered"] == 1
    assert cycle["operations"]["attempts_claimed"] == 1
    assert cycle["approved_execution"] == {
        "executed": 1,
        "simulated_blocks_created": 1,
        "blocked": 0,
    }
    assert cycle["total_simulated_blocks"] == 1

    summary = _summary(receiver, state_root)
    assert len(summary["actions"]) == 1
    assert len(summary["simulated_blocks"]) == 1
    assert len(summary["attempts"]) == 1
    outcomes = sorted(decision["outcome"] for decision in summary["decisions"])
    assert outcomes == ["execute", "no_action"]
    assert any(
        decision["reason_code"] == "duplicate_action"
        for decision in summary["decisions"]
    )

    # Repeating the cycle and re-syncing never duplicate central or local state.
    again = _run_cycle(backend, receiver, state_root)
    assert again["operations"]["operations_registered"] == 0
    assert again["operations"]["attempts_claimed"] == 0
    assert again["approved_execution"]["executed"] == 0
    assert again["total_simulated_blocks"] == 1
    assert _sync(backend, receiver, state_root)["received"] == 0

    operations = _dashboard(backend, "/operations")
    assert operations["page"]["total"] == 1
    assert operations["state_counts"]["succeeded"] == 1
    assert _dashboard(backend, "/threat-reports")["page"]["total"] == 2
    assert _dashboard(backend, "/analytics")["mitigation"]["attempts_total"] == 1


# ---------------------------------------------------------------------------
# Scenario G - agent disconnection during an operation and stale heartbeat
# ---------------------------------------------------------------------------


def test_scenario_g_agent_disconnect_reports_pending_result_and_stale_heartbeat(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    indicator = "203.0.113.100"
    _submit_report(backend, origin, indicator)
    assert _sync(backend, receiver, state_root)["received"] == 1

    real = _backend_client(backend, receiver)
    flaky = _FlakyClient(real)
    flaky.fail_report = True
    try:
        first = _run_cycle(backend, receiver, state_root, client=flaky)
    finally:
        flaky.close()

    # The local simulated block exists, but the backend never saw the result.
    assert first["operations"]["sync_error_type"] == "TransientBackendError"
    assert first["approved_execution"]["executed"] == 1
    assert first["total_simulated_blocks"] == 1
    summary = _summary(receiver, state_root)
    action_id = summary["actions"][0]["action_id"]
    block_id = summary["simulated_blocks"][0]["block_id"]
    assert summary["attempts"][0]["status"] == "succeeded"
    assert summary["attempts"][0]["report_synced"] == 0

    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "executing"
    assert backend_op["attempts"][0]["status"] == "claimed"
    overview = _dashboard(backend, "/overview")
    assert overview["summary"]["operations_executing"] == 1
    assert overview["summary"]["operations_succeeded"] == 0

    # Simulate a stale heartbeat: dashboard reports the agent offline/disconnected.
    with backend[0].app.state.session_factory() as session:
        node = session.scalar(select(Node).where(Node.name == "node-a"))
        assert node is not None
        node.last_heartbeat_at = utcnow() - timedelta(
            seconds=backend[1].offline_after_seconds + 10
        )
        session.commit()
    agents = _dashboard(backend, "/agents", status="offline")
    offline_names = {item["name"] for item in agents["items"]}
    assert "node-a" in offline_names
    node_a_record = next(
        item for item in _dashboard(backend, "/agents")["items"] if item["name"] == "node-a"
    )
    assert node_a_record["status"] == "offline"
    assert node_a_record["communication_status"] == "disconnected"
    disconnected = _dashboard(
        backend, "/activity", category="agents", action="node.disconnected"
    )
    assert any(
        item["node_name"] == "node-a" and item["derived"] is True
        for item in disconnected["items"]
    )

    # Reconnect (fresh heartbeat after restart) and run a healthy cycle: the
    # persisted local block is reported once and never re-executed.
    _heartbeat(backend, receiver, state_root)
    online = _dashboard(backend, "/agents", status="online")
    assert "node-a" in {item["name"] for item in online["items"]}

    second = _run_cycle(backend, receiver, state_root)
    assert second["operations"]["sync_error"] is None
    assert second["operations"]["results_reported"] == 1
    assert second["approved_execution"]["executed"] == 0
    assert second["total_simulated_blocks"] == 1
    summary = _summary(receiver, state_root)
    assert len(summary["attempts"]) == 1
    assert len(summary["simulated_blocks"]) == 1
    assert summary["attempts"][0]["report_synced"] == 1

    backend_op = _operator_operation(backend, action_id)
    assert backend_op["state"] == "succeeded"
    assert len(backend_op["attempts"]) == 1
    assert backend_op["attempts"][0]["status"] == "succeeded"
    assert backend_op["attempts"][0]["block_id"] == block_id
    overview = _dashboard(backend, "/overview")
    assert overview["summary"]["operations_executing"] == 0
    assert overview["summary"]["operations_succeeded"] == 1
    assert _dashboard(backend, "/analytics")["mitigation"]["attempts_total"] == 1

    third = _run_cycle(backend, receiver, state_root)
    assert third["operations"]["results_reported"] == 0
    assert third["total_simulated_blocks"] == 1


# ---------------------------------------------------------------------------
# Scenario H - backend restart and explicit operator reconciliation
# ---------------------------------------------------------------------------


def test_scenario_h_backend_restart_recovers_interrupted_operation_via_reconciliation(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    indicator = "203.0.113.110"
    _submit_report(backend, origin, indicator)
    assert _sync(backend, receiver, state_root)["received"] == 1

    real = _backend_client(backend, receiver)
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
    assert _operator_operation(backend, action_id)["state"] == "executing"

    # Restart the backend process over the same persistent SQLite database.
    settings = backend[1]
    restarted_app = create_app(settings)
    with TestClient(restarted_app) as restarted_client:
        restarted_backend = (restarted_client, settings, backend[2])

        recovered = _operator_operation(restarted_backend, action_id)
        assert recovered["state"] == "recovery_required"
        assert recovered["result_outcome"] is None
        assert recovered["observed_state"] is None
        assert recovered["permitted_recovery_actions"] == ["mark_failed", "cancel"]
        assert recovered["attempts"][0]["status"] == "uncertain"
        assert recovered["attempts"][0]["failure_code"] == "backend_restart"
        assert recovered["transitions"][-1]["reason_code"] == "backend_restart"
        assert _dashboard(restarted_backend, "/overview")["summary"][
            "operations_recovery_required"
        ] == 1

        # Restarted agent reports its persisted local block as evidence only.
        restarted_identity = load_identity(state_root / "node-a" / "identity.json")
        client = _backend_client(restarted_backend, restarted_identity)
        try:
            evidence = _run_cycle(
                restarted_backend, restarted_identity, state_root, client=client
            )
        finally:
            client.close()
        assert evidence["operations"]["sync_error"] is None
        assert evidence["operations"]["attempts_claimed"] == 0
        assert evidence["operations"]["results_reported"] == 1
        assert evidence["approved_execution"]["simulated_blocks_created"] == 0
        assert evidence["total_simulated_blocks"] == 1

        observed = _operator_operation(restarted_backend, action_id)
        assert observed["state"] == "recovery_required"
        assert observed["observed_state"] == "succeeded"
        assert observed["observed_block_id"] == block_id
        assert observed["permitted_recovery_actions"] == [
            "confirm_succeeded",
            "cancel",
        ]
        dashboard_detail = _dashboard(
            restarted_backend, f"/operations/{action_id}"
        )
        assert dashboard_detail["state"] == "recovery_required"
        assert dashboard_detail["observed_state"] == "succeeded"
        assert dashboard_detail["permitted_recovery_actions"] == [
            "confirm_succeeded",
            "cancel",
        ]

        # mark_failed is correctly refused once evidence proves local success.
        denied = _operator_operation_post(
            restarted_backend,
            action_id,
            "recovery-decision",
            {"decision": "mark_failed"},
        )
        assert denied.status_code == 409
        assert denied.json()["error"]["code"] == "recovery_action_not_permitted"

        confirmed = _operator_operation_post(
            restarted_backend,
            action_id,
            "recovery-decision",
            {"decision": "confirm_succeeded", "reason": "local simulated block verified"},
        )
        assert confirmed.status_code == 200, confirmed.text
        assert confirmed.json()["operation"]["state"] == "recovered"

        final_op = _operator_operation(restarted_backend, action_id)
        assert final_op["state"] == "recovered"
        assert final_op["result_outcome"] == "succeeded"
        assert final_op["attempts"][0]["status"] == "succeeded"
        assert final_op["attempts"][0]["block_id"] == block_id
        analytics = _dashboard(restarted_backend, "/analytics")
        assert analytics["mitigation"]["terminal_outcomes"]["recovered"] == 1
        assert analytics["mitigation"]["terminal_outcomes"]["succeeded"] == 0
        assert analytics["recovery"]["recovered_total"] == 1
        assert analytics["recovery"]["current_recovery_required"] == 0

        # Another healthy cycle cannot re-execute or duplicate the recovered op.
        restarted_identity = load_identity(state_root / "node-a" / "identity.json")
        client = _backend_client(restarted_backend, restarted_identity)
        try:
            final_cycle = _run_cycle(
                restarted_backend, restarted_identity, state_root, client=client
            )
        finally:
            client.close()
        assert final_cycle["operations"]["attempts_claimed"] == 0
        assert final_cycle["total_simulated_blocks"] == 1
        summary = _summary(restarted_identity, state_root)
        assert len(summary["simulated_blocks"]) == 1
        assert len(summary["attempts"]) == 1
        assert summary["operations"][0]["state"] == "recovered"


# ---------------------------------------------------------------------------
# Scenario I - uncertain execution and operator reconciliation (requeue / mark_failed)
# ---------------------------------------------------------------------------


def test_scenario_i_uncertain_attempt_reconcile_requeue_and_mark_failed(
    backend, tmp_path: Path, monkeypatch
) -> None:
    state_root = tmp_path / "agents"
    receiver = _register_agent(backend, state_root, "node-a")
    origin = _register_agent(backend, state_root, "node-b")
    first_indicator = "203.0.113.120"
    second_indicator = "203.0.113.121"

    _submit_report(backend, origin, first_indicator)
    assert _sync(backend, receiver, state_root)["received"] == 1

    # 1) Simulated uncertain outcome -> recovery_required, no local block.
    monkeypatch.setenv("AEGIS_SIMULATED_FAILURE_CLASS", "uncertain")
    monkeypatch.setenv("AEGIS_SIMULATED_FAILURE_CODE", "simulated_uncertain_outcome")
    uncertain = _run_cycle(backend, receiver, state_root)
    assert uncertain["operations"]["results_reported"] == 1
    assert uncertain["approved_execution"]["executed"] == 0
    assert uncertain["total_simulated_blocks"] == 0

    summary = _summary(receiver, state_root)
    first_action_id = summary["actions"][0]["action_id"]
    assert summary["attempts"][0]["status"] == "uncertain"
    assert summary["simulated_blocks"] == []
    backend_op = _operator_operation(backend, first_action_id)
    assert backend_op["state"] == "recovery_required"
    assert backend_op["observed_state"] == "uncertain"
    assert backend_op["permitted_recovery_actions"] == ["mark_failed", "cancel"]

    overview = _dashboard(backend, "/overview")
    assert overview["summary"]["operations_recovery_required"] == 1
    assert any(alert["kind"] == "recovery_required" for alert in overview["alerts"])
    operations = _dashboard(backend, "/operations", state="recovery_required")
    assert operations["page"]["total"] == 1
    assert operations["items"][0]["action_id"] == first_action_id
    assert operations["items"][0]["permitted_recovery_actions"] == ["mark_failed", "cancel"]

    # 2) Fault cleared: healthy cycle reports concrete local evidence (no block).
    monkeypatch.delenv("AEGIS_SIMULATED_FAILURE_CLASS", raising=False)
    monkeypatch.delenv("AEGIS_SIMULATED_FAILURE_CODE", raising=False)
    reconcile = _run_cycle(backend, receiver, state_root)
    assert reconcile["operations"]["reconciled"] == 1
    assert reconcile["approved_execution"]["executed"] == 0
    assert reconcile["total_simulated_blocks"] == 0

    backend_op = _operator_operation(backend, first_action_id)
    assert backend_op["state"] == "recovery_required"
    assert backend_op["observed_state"] == "not_executed"
    assert backend_op["permitted_recovery_actions"] == [
        "requeue",
        "mark_failed",
        "cancel",
    ]
    dashboard_op = _dashboard(backend, f"/operations/{first_action_id}")
    assert dashboard_op["observed_state"] == "not_executed"
    assert dashboard_op["permitted_recovery_actions"] == [
        "requeue",
        "mark_failed",
        "cancel",
    ]

    # 3) Operator explicitly requeues -> next cycle executes exactly once.
    requeue = _operator_operation_post(
        backend,
        first_action_id,
        "recovery-decision",
        {"decision": "requeue", "reason": "safe to retry"},
    )
    assert requeue.status_code == 200, requeue.text
    assert requeue.json()["operation"]["state"] == "ready"

    recovered_cycle = _run_cycle(backend, receiver, state_root)
    assert recovered_cycle["operations"]["attempts_claimed"] == 1
    assert recovered_cycle["approved_execution"]["executed"] == 1
    assert recovered_cycle["total_simulated_blocks"] == 1

    final_op = _operator_operation(backend, first_action_id)
    assert final_op["state"] == "succeeded"
    assert [attempt["status"] for attempt in final_op["attempts"]] == [
        "uncertain",
        "succeeded",
    ]
    assert [attempt["attempt_number"] for attempt in final_op["attempts"]] == [1, 2]
    assert _dashboard(backend, "/analytics")["recovery"][
        "current_recovery_required"
    ] == 0

    # 4) Second indicator: uncertain -> reconcile -> operator mark_failed settles
    # without ever executing or creating a simulated block.
    _submit_report(backend, origin, second_indicator)
    assert _sync(backend, receiver, state_root)["received"] == 1
    monkeypatch.setenv("AEGIS_SIMULATED_FAILURE_CLASS", "uncertain")
    monkeypatch.setenv("AEGIS_SIMULATED_FAILURE_CODE", "simulated_uncertain_outcome")
    second_uncertain = _run_cycle(backend, receiver, state_root)
    assert second_uncertain["total_simulated_blocks"] == 1
    summary = _summary(receiver, state_root)
    second_action = next(
        item for item in summary["actions"] if item["threat_indicator"] == second_indicator
    )
    second_action_id = second_action["action_id"]
    assert _operator_operation(backend, second_action_id)["state"] == "recovery_required"

    monkeypatch.delenv("AEGIS_SIMULATED_FAILURE_CLASS", raising=False)
    monkeypatch.delenv("AEGIS_SIMULATED_FAILURE_CODE", raising=False)
    second_reconcile = _run_cycle(backend, receiver, state_root)
    assert second_reconcile["operations"]["reconciled"] == 1
    assert second_reconcile["total_simulated_blocks"] == 1
    assert _operator_operation(backend, second_action_id)["observed_state"] == "not_executed"

    mark_failed = _operator_operation_post(
        backend,
        second_action_id,
        "recovery-decision",
        {"decision": "mark_failed", "reason": "operator confirmed no execution"},
    )
    assert mark_failed.status_code == 200, mark_failed.text
    assert mark_failed.json()["operation"]["state"] == "failed"
    assert mark_failed.json()["operation"]["result_outcome"] == "failed"

    settled = _operator_operation(backend, second_action_id)
    assert settled["state"] == "failed"
    assert settled["permitted_recovery_actions"] == []
    assert len(settled["attempts"]) == 1
    assert _dashboard(backend, "/operations", state="failed")["page"]["total"] == 1

    after = _run_cycle(backend, receiver, state_root)
    assert after["operations"]["attempts_claimed"] == 0
    assert after["total_simulated_blocks"] == 1
    analytics = _dashboard(backend, "/analytics")
    terminal = analytics["mitigation"]["terminal_outcomes"]
    assert terminal["succeeded"] == 1
    assert terminal["failed"] == 1
    assert terminal["recovered"] == 0
    assert terminal["cancelled"] == 0
    assert terminal["rejected"] == 0
    assert analytics["recovery"]["current_recovery_required"] == 0
    payloads = _assert_dashboard_surface_clean(backend, (receiver, origin))
    assert payloads["/overview"]["summary"]["operations_total"] == 2
    assert payloads["/overview"]["summary"]["operations_succeeded"] == 1
    assert payloads["/overview"]["summary"]["operations_failed"] == 1
