"""M8 backend tests for authenticated read-only dashboard APIs."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from aegis_backend.main import create_app
from aegis_backend.models import Event, MitigationOperation, Node
from aegis_backend.time_utils import utcnow
from aegis_contracts import (
    ThreatReportPayload,
    encode_public_key,
    generate_ed25519_private_key,
    sign_threat_payload,
)

OPERATOR_TOKEN = "test-operator-token"
DASHBOARD_PATHS = (
    "/api/v1/operator/dashboard/overview",
    "/api/v1/operator/dashboard/agents",
    "/api/v1/operator/dashboard/agents/node-a",
    "/api/v1/operator/dashboard/threat-reports",
    "/api/v1/operator/dashboard/policy",
    "/api/v1/operator/dashboard/approvals",
    "/api/v1/operator/dashboard/operations",
    "/api/v1/operator/dashboard/activity",
    "/api/v1/operator/dashboard/analytics",
)


def _operator_headers(token: str = OPERATOR_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _auth(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}


def _register(
    client: TestClient, seeded: dict, name: str
) -> tuple[object, dict[str, str], str, str]:
    private_key = generate_ed25519_private_key()
    public_key = encode_public_key(private_key.public_key())
    headers = _auth(str(seeded[name]["api_key"]))
    response = client.post(
        "/api/v1/agent/register",
        headers=headers,
        json={
            "public_key": public_key,
            "hostname": f"{name}-host",
            "platform": "test-os",
            "agent_version": "0.1.0",
        },
    )
    assert response.status_code == 200, response.text
    return private_key, headers, response.json()["node_id"], public_key


def _heartbeat(client: TestClient, headers: dict[str, str]) -> None:
    response = client.post(
        "/api/v1/agent/heartbeat",
        headers=headers,
        json={
            "agent_version": "0.1.0",
            "hostname": "heartbeat-host",
            "platform": "test-os",
            "uptime_seconds": 12.5,
            "sent_at": utcnow().isoformat(),
        },
    )
    assert response.status_code == 200, response.text


def _flow() -> dict:
    return {
        "flow_id": "a" * 24,
        "source_ip": "203.0.113.50",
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


def _detection_payload(severity: str = "medium") -> dict:
    return {
        "detection_id": str(uuid.uuid4()),
        "engine": "rule",
        "rule_id": "port_scan",
        "title": "TCP port scan detected",
        "explanation": "Source contacted 20 distinct destination ports in 10 seconds.",
        "severity": severity,
        "informational": False,
        "source_ip": "203.0.113.50",
        "destination_ip": "198.51.100.20",
        "detected_at": "2026-01-01T00:00:05Z",
        "evidence": [_flow()],
        "details": {"observed_distinct_ports": 20},
    }


def _submit_detection(
    client: TestClient, headers: dict[str, str], payload: dict
) -> dict:
    response = client.post(
        "/api/v1/agent/detections", headers=headers, json=payload
    )
    assert response.status_code in (200, 201), response.text
    return response.json()["detection"]


def _submit_signed_report(
    client: TestClient,
    private_key,
    headers: dict[str, str],
    node_id: str,
    node_name: str,
    detection: dict,
) -> dict:
    payload = ThreatReportPayload.model_validate(
        {
            "schema_version": 1,
            "report_id": str(uuid.uuid4()),
            "detection_id": detection["detection_id"],
            "origin_node_id": node_id,
            "origin_node_name": node_name,
            "engine": "rule",
            "threat_indicator": detection["source_ip"],
            "rule_id": detection["rule_id"],
            "title": detection["title"],
            "explanation": detection["explanation"],
            "severity": detection["severity"],
            "detected_at": detection["detected_at"],
            "evidence": detection["evidence"],
            "report_created_at": "2026-01-01T00:00:06Z",
        }
    )
    signed = sign_threat_payload(private_key, payload).model_dump(mode="json")
    response = client.post(
        "/api/v1/agent/threat-reports", headers=headers, json=signed
    )
    assert response.status_code == 201, response.text
    return response.json()["report"]


def _operation_payload(
    indicator: str = "203.0.113.88", *, decision_outcome: str = "execute"
) -> dict:
    return {
        "action_id": str(uuid.uuid4()),
        "decision_id": str(uuid.uuid4()),
        "report_id": str(uuid.uuid4()),
        "threat_indicator": indicator,
        "action_type": "simulated_block_ip",
        "policy_version": 1,
        "decision_outcome": decision_outcome,
    }


def _create_operation(
    client: TestClient, headers: dict[str, str], payload: dict
) -> dict:
    response = client.post(
        "/api/v1/agent/mitigation/operations", headers=headers, json=payload
    )
    assert response.status_code in (200, 201), response.text
    return response.json()["operation"]


def _claim(
    client: TestClient,
    headers: dict[str, str],
    action_id: str,
    attempt_id: str,
    policy_version: int = 1,
):
    return client.post(
        f"/api/v1/agent/mitigation/operations/{action_id}/claim",
        headers=headers,
        json={"attempt_id": attempt_id, "policy_version": policy_version},
    )


def _report_result(
    client: TestClient,
    headers: dict[str, str],
    action_id: str,
    attempt_id: str,
    body: dict,
):
    return client.post(
        f"/api/v1/agent/mitigation/operations/{action_id}/attempts/{attempt_id}/result",
        headers=headers,
        json=body,
    )


def _dashboard_get(client: TestClient, path: str, **params):
    response = client.get(
        f"/api/v1/operator/dashboard{path}",
        headers=_operator_headers(),
        params=params,
    )
    return response


def test_dashboard_endpoints_require_operator_auth_and_fail_closed(
    client: TestClient, settings
) -> None:
    for path in DASHBOARD_PATHS:
        missing = client.get(path)
        assert missing.status_code == 401, path
        wrong = client.get(path, headers=_operator_headers("wrong"))
        assert wrong.status_code == 401, path
        api_key_like = client.get(
            path, headers={"Authorization": "Basic abc"}
        )
        assert api_key_like.status_code == 401, path

    unconfigured = settings.model_copy(update={"operator_token": None})
    app = create_app(unconfigured)
    with TestClient(app) as fail_closed_client:
        for path in DASHBOARD_PATHS:
            response = fail_closed_client.get(
                path, headers=_operator_headers()
            )
            assert response.status_code == 503, path
            assert response.json()["error"]["code"] == "operator_auth_not_configured"


def test_overview_and_agent_monitoring_reflect_real_heartbeat_status(
    client: TestClient, seeded, settings
) -> None:
    initial = _dashboard_get(client, "/overview")
    assert initial.status_code == 200, initial.text
    body = initial.json()
    assert body["summary"]["agents_total"] == 3
    assert body["summary"]["agents_pending"] == 3
    assert body["summary"]["agents_online"] == 0
    assert body["agent_statuses"] == {
        "online": 0,
        "offline": 0,
        "pending": 3,
        "revoked": 0,
    }
    assert body["availability"]
    assert all(item["available"] is False for item in body["availability"])
    assert "api_key" not in initial.text
    assert settings.operator_token not in initial.text

    _private, headers_a, _node_id_a, _public_a = _register(
        client, seeded, "node-a"
    )
    _heartbeat(client, headers_a)
    _register(client, seeded, "node-b")

    agents = _dashboard_get(client, "/agents")
    assert agents.status_code == 200, agents.text
    listed = agents.json()
    assert listed["status_counts"]["online"] == 1
    assert listed["status_counts"]["offline"] == 1
    assert listed["status_counts"]["pending"] == 1
    by_name = {item["name"]: item for item in listed["items"]}
    assert by_name["node-a"]["status"] == "online"
    assert by_name["node-a"]["health"] == "healthy"
    assert by_name["node-a"]["communication_status"] == "connected"
    assert by_name["node-a"]["registered"] is True
    assert by_name["node-a"]["hostname"] == "heartbeat-host"
    assert by_name["node-a"]["heartbeat_age_seconds"] is not None
    assert by_name["node-b"]["status"] == "offline"
    assert by_name["node-b"]["health"] == "stale"
    assert by_name["node-b"]["communication_status"] == "disconnected"
    assert by_name["node-c"]["status"] == "pending"
    assert by_name["node-c"]["communication_status"] == "never_connected"

    online_only = _dashboard_get(client, "/agents", status="online")
    assert [item["name"] for item in online_only.json()["items"]] == ["node-a"]
    searched = _dashboard_get(client, "/agents", search="node-b-host")
    assert [item["name"] for item in searched.json()["items"]] == ["node-b"]
    paged = _dashboard_get(client, "/agents", sort="name", limit=1, offset=1)
    assert paged.json()["items"][0]["name"] == "node-b"
    assert paged.json()["page"] == {
        "total": 3,
        "limit": 1,
        "offset": 1,
        "has_more": True,
    }

    detail = _dashboard_get(client, "/agents/node-a")
    assert detail.status_code == 200, detail.text
    detail_body = detail.json()
    assert detail_body["agent"]["name"] == "node-a"
    assert detail_body["policy"]["mode"] == "auto"
    assert detail_body["recent_activity"]
    assert any(
        item["action"] == "node.registered"
        for item in detail_body["recent_activity"]
    )
    missing = _dashboard_get(client, "/agents/does-not-exist")
    assert missing.status_code == 404

    # Simulate a stale heartbeat to prove online/offline is computed from the
    # configured offline window, not stored as a frontend assumption.
    with client.app.state.session_factory() as session:
        node = session.scalar(select(Node).where(Node.name == "node-a"))
        assert node is not None
        node.last_heartbeat_at = utcnow() - timedelta(
            seconds=settings.offline_after_seconds + 5
        )
        session.commit()

    offline_agents = _dashboard_get(client, "/agents", status="offline")
    names = {item["name"] for item in offline_agents.json()["items"]}
    assert names == {"node-a", "node-b"}
    activity = _dashboard_get(
        client, "/activity", category="agents", action="node.disconnected"
    )
    assert activity.status_code == 200, activity.text
    derived = activity.json()["items"]
    assert {item["node_name"] for item in derived} == {"node-a", "node-b"}
    assert all(item["derived"] is True for item in derived)
    assert all(item["action"] == "node.disconnected" for item in derived)


def test_threat_monitoring_preserves_ed25519_verification_and_reports_unavailable_data(
    client: TestClient, seeded
) -> None:
    private_key, headers, node_id, _public_key = _register(
        client, seeded, "node-a"
    )
    detection = _submit_detection(client, headers, _detection_payload("high"))
    report = _submit_signed_report(
        client, private_key, headers, node_id, "node-a", detection
    )

    listing = _dashboard_get(
        client, "/threat-reports", node="node-a", severity="high"
    )
    assert listing.status_code == 200, listing.text
    body = listing.json()
    assert body["page"]["total"] == 1
    item = body["items"][0]
    assert item["report_id"] == report["report_id"]
    assert item["origin_node_name"] == "node-a"
    assert item["severity"] == "high"
    assert item["signature_verified"] is True
    assert item["trusted"] is True
    assert item["verification_basis"] == "ed25519_verified_at_ingest"
    assert item["payload_sha256"] == report["payload_sha256"]
    assert item["evidence_count"] == 1
    assert body["severity_counts"]["high"] == 1
    assert body["severity_counts"]["critical"] == 0
    assert body["trusted_count"] == 1
    # Rejected submissions are not persisted, so this is explicitly
    # unavailable rather than reported as a real zero.
    assert body["rejected"]["available"] is False
    assert body["rejected"]["value"] is None
    assert "rejected report submissions are not persisted" in body["rejected"]["reason"].lower()

    filtered_out = _dashboard_get(client, "/threat-reports", severity="low")
    assert filtered_out.json()["page"]["total"] == 0
    searched = _dashboard_get(client, "/threat-reports", search="port scan")
    assert searched.json()["page"]["total"] == 1
    searched_miss = _dashboard_get(client, "/threat-reports", search="no-such")
    assert searched_miss.json()["page"]["total"] == 0

    detail = _dashboard_get(client, f"/threat-reports/{report['report_id']}")
    assert detail.status_code == 200
    assert detail.json()["signature_verified"] is True
    assert _dashboard_get(client, f"/threat-reports/{uuid.uuid4()}").status_code == 404

    # A tampered stored payload must fail live signature verification.
    with client.app.state.session_factory() as session:
        from aegis_backend.models import ThreatReport

        row = session.get(ThreatReport, uuid.UUID(report["report_id"]))
        assert row is not None
        row.payload_sha256 = "0" * 64
        session.commit()
    tampered = _dashboard_get(client, f"/threat-reports/{report['report_id']}")
    assert tampered.json()["signature_verified"] is False
    assert tampered.json()["trusted"] is False

    # Aggregate verification counts must agree with live detail verification.
    tampered_list = _dashboard_get(client, "/threat-reports")
    assert tampered_list.status_code == 200
    assert tampered_list.json()["page"]["total"] == 1
    assert tampered_list.json()["items"][0]["signature_verified"] is False
    assert tampered_list.json()["items"][0]["trusted"] is False
    assert tampered_list.json()["trusted_count"] == 0

    overview = _dashboard_get(client, "/overview")
    assert overview.json()["summary"]["threat_reports_total"] == 1
    assert overview.json()["summary"]["threat_reports_verified"] == 0
    assert overview.json()["summary"]["detections_total"] == 1


def test_policy_approvals_mitigation_lifecycle_and_detail_views(
    client: TestClient, seeded
) -> None:
    _pk, headers_a, _node_a, _pub = _register(client, seeded, "node-a")
    _pk_b, headers_b, _node_b, _pub_b = _register(client, seeded, "node-b")

    # Operator policy update and kill switch are reflected without duplicating
    # evaluation logic in the dashboard.
    policy_before = _dashboard_get(client, "/policy")
    assert policy_before.status_code == 200, policy_before.text
    assert policy_before.json()["kill_switch_enabled_count"] == 0
    update = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={"expected_version": 1, "mode": "auto", "allowlist": ["198.51.100.20"]},
    )
    assert update.status_code == 200, update.text
    switch = client.post(
        "/api/v1/operator/nodes/node-c/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": 1, "enabled": True},
    )
    assert switch.status_code == 200, switch.text

    policy = _dashboard_get(client, "/policy").json()
    nodes = {node["name"]: node for node in policy["nodes"]}
    assert nodes["node-a"]["mode"] == "auto"
    assert nodes["node-a"]["allowlist"] == ["198.51.100.20/32"]
    assert nodes["node-c"]["kill_switch"] is True
    assert policy["kill_switch_enabled_count"] == 1

    # Approval-required operation -> pending approval, then operator approves.
    approval_payload = _operation_payload(
        "203.0.113.90", decision_outcome="approval_required"
    )
    approval_op = _create_operation(client, headers_a, approval_payload)
    approval_request = client.post(
        "/api/v1/agent/mitigation/approval-requests",
        headers=headers_a,
        json={
            "action_id": approval_payload["action_id"],
            "decision_id": approval_payload["decision_id"],
            "report_id": approval_payload["report_id"],
            "threat_indicator": approval_payload["threat_indicator"],
            "action_type": "simulated_block_ip",
            "policy_version": 1,
        },
    )
    assert approval_request.status_code == 201, approval_request.text
    assert approval_op["state"] == "awaiting_approval"

    approvals = _dashboard_get(client, "/approvals", status="pending").json()
    assert approvals["page"]["total"] == 1
    assert approvals["status_counts"]["pending"] == 1
    assert approvals["items"][0]["node_name"] == "node-a"
    searched_approvals = _dashboard_get(
        client, "/approvals", search="203.0.113.90"
    ).json()
    assert searched_approvals["page"]["total"] == 1

    decide = client.post(
        f"/api/v1/operator/mitigation/approvals/{approval_payload['action_id']}/decision",
        headers=_operator_headers(),
        json={"decision": "approve"},
    )
    assert decide.status_code == 200, decide.text
    after_approval = _dashboard_get(client, "/approvals", status="approved").json()
    assert after_approval["page"]["total"] == 1
    assert _dashboard_get(client, "/approvals", status="rejected").json()["page"]["total"] == 0

    # Failing attempt with transient failure becomes retry-eligible.
    fail_payload = _operation_payload("203.0.113.91", decision_outcome="execute")
    fail_op = _create_operation(client, headers_a, fail_payload)
    attempt_id = str(uuid.uuid4())
    claimed = _claim(
        client, headers_a, fail_payload["action_id"], attempt_id, policy_version=2
    )
    assert claimed.status_code == 200, claimed.text
    assert claimed.json()["claim_granted"] is True
    failed = _report_result(
        client,
        headers_a,
        fail_payload["action_id"],
        attempt_id,
        {
            "outcome": "failed",
            "failure_class": "transient",
            "failure_code": "simulated_store_busy",
        },
    )
    assert failed.status_code == 200, failed.text
    assert failed.json()["operation"]["state"] == "failed"
    assert failed.json()["operation"]["retry"]["retry_eligible"] is True

    # Successful operation on node-b.
    success_payload = _operation_payload("203.0.113.92", decision_outcome="execute")
    _create_operation(client, headers_b, success_payload)
    success_attempt = str(uuid.uuid4())
    success_claim = _claim(
        client, headers_b, success_payload["action_id"], success_attempt
    )
    assert success_claim.status_code == 200, success_claim.text
    assert success_claim.json()["claim_granted"] is True
    succeeded = _report_result(
        client,
        headers_b,
        success_payload["action_id"],
        success_attempt,
        {"outcome": "succeeded", "block_id": str(uuid.uuid4())},
    )
    assert succeeded.status_code == 200, succeeded.text
    assert succeeded.json()["operation"]["state"] == "succeeded"

    operations = _dashboard_get(client, "/operations").json()
    assert operations["page"]["total"] == 3
    assert {item["state"] for item in operations["items"]} >= {"approved", "failed", "succeeded"}
    filtered = _dashboard_get(client, "/operations", state="failed").json()
    assert filtered["page"]["total"] == 1
    assert filtered["items"][0]["threat_indicator"] == "203.0.113.91"
    by_node = _dashboard_get(client, "/operations", node="node-b").json()
    assert by_node["page"]["total"] == 1
    assert by_node["items"][0]["state"] == "succeeded"
    searched = _dashboard_get(client, "/operations", search="203.0.113.92").json()
    assert searched["page"]["total"] == 1
    paged = _dashboard_get(client, "/operations", limit=1, offset=1).json()
    assert paged["page"]["total"] == 3
    assert paged["page"]["has_more"] is True

    detail = _dashboard_get(
        client, f"/operations/{fail_payload['action_id']}"
    )
    assert detail.status_code == 200, detail.text
    detail_body = detail.json()
    assert detail_body["attempts"]
    assert detail_body["transitions"]
    assert any(
        transition["new_state"] == "failed"
        for transition in detail_body["transitions"]
    )

    # Analytics derive real attempt, retry and terminal outcome statistics.
    analytics = _dashboard_get(client, "/analytics", window_hours=24)
    assert analytics.status_code == 200, analytics.text
    stats = analytics.json()
    assert stats["window_hours"] == 24
    assert stats["mitigation"]["attempts_total"] == 2
    assert stats["mitigation"]["attempts_by_status"]["succeeded"] == 1
    assert stats["mitigation"]["attempts_by_status"]["failed"] == 1
    assert stats["mitigation"]["terminal_outcomes"]["succeeded"] == 1
    assert stats["mitigation"]["terminal_outcomes"]["failed"] == 1
    assert stats["mitigation"]["success_rate_available"] is True
    assert stats["mitigation"]["success_rate_percent"] == 50.0
    assert stats["recovery"]["current_recovery_required"] == 0
    assert stats["recovery"]["retry_requests_in_window"] == 0
    assert any(
        item["available"] is False
        and item["source"] == "central_policy_no_action_decisions"
        for item in stats["availability"]
    )
    assert stats["agent_availability"]["available"] is True
    assert stats["agent_availability"]["registered"] == 2
    assert stats["agent_availability"]["online"] == 0
    assert stats["agent_availability"]["availability_percent"] == 0.0


def test_activity_timeline_covers_categories_filters_operator_actions_and_redacts_secrets(
    client: TestClient, seeded
) -> None:
    _pk, headers_a, _node_a, _pub = _register(client, seeded, "node-a")
    update = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={"expected_version": 1, "allowlist": ["198.51.100.30"]},
    )
    assert update.status_code == 200, update.text
    payload = _operation_payload("203.0.113.95", decision_outcome="execute")
    _create_operation(client, headers_a, payload)
    attempt_id = str(uuid.uuid4())
    claim = _claim(
        client, headers_a, payload["action_id"], attempt_id, policy_version=2
    )
    assert claim.status_code == 200, claim.text
    assert claim.json()["claim_granted"] is True
    assert (
        _report_result(
            client,
            headers_a,
            payload["action_id"],
            attempt_id,
            {"outcome": "succeeded", "block_id": str(uuid.uuid4())},
        ).status_code
        == 200
    )

    timeline = _dashboard_get(client, "/activity", limit=100)
    assert timeline.status_code == 200, timeline.text
    activity = timeline.json()
    actions = {item["action"] for item in activity["items"]}
    assert {
        "node.registered",
        "node.policy_updated",
        "mitigation.lifecycle_transition",
        "mitigation.operation_claimed",
        "mitigation.operation_succeeded",
    } <= actions
    assert activity["category_counts"]["agents"] >= 1
    assert activity["category_counts"]["policy"] >= 1
    assert activity["category_counts"]["mitigation"] >= 1
    policy_event = next(
        item for item in activity["items"] if item["action"] == "node.policy_updated"
    )
    assert policy_event["category"] == "policy"
    assert policy_event["actor_type"] == "operator"
    assert policy_event["node_name"] == "node-a"

    # Category, actor, node, action, time and search filters.
    policy_only = _dashboard_get(client, "/activity", category="policy").json()
    assert policy_only["page"]["total"] >= 1
    assert all(item["category"] == "policy" for item in policy_only["items"])
    operator_only = _dashboard_get(client, "/activity", actor_type="operator").json()
    assert operator_only["items"]
    assert all(item["actor_type"] == "operator" for item in operator_only["items"])
    node_only = _dashboard_get(client, "/activity", node="node-a").json()
    assert node_only["page"]["total"] >= 1
    assert all(item["node_name"] == "node-a" for item in node_only["items"])
    action_only = _dashboard_get(
        client, "/activity", action="mitigation.operation_succeeded"
    ).json()
    assert action_only["page"]["total"] == 1
    searched = _dashboard_get(client, "/activity", search="operation_claimed").json()
    assert searched["page"]["total"] == 1
    future = _dashboard_get(
        client,
        "/activity",
        occurred_from=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
    ).json()
    assert future["page"]["total"] == 0
    paged = _dashboard_get(client, "/activity", limit=2, offset=1).json()
    assert paged["page"]["total"] >= 5
    assert len(paged["items"]) == 2
    assert paged["page"]["has_more"] is True

    # Secret-like keys in mirrored audit details must be redacted.
    with client.app.state.session_factory() as session:
        session.add(
            Event(
                actor_type="node",
                actor_id="node-a",
                action="mitigation.audit_event",
                entity_type="mitigation_audit_event",
                entity_id=str(uuid.uuid4()),
                details={
                    "node_name": "node-a",
                    "source_action": "action.executed",
                    "source_entity_type": "mitigation_action",
                    "source_entity_id": "op-1",
                    "source_details": {
                        "api_key": "SECRET-API-KEY-VALUE",
                        "operator_token": "SECRET-TOKEN-VALUE",
                        "private_key": "SECRET-PRIVATE-KEY",
                        "nested": {
                            "password": "SECRET-PASSWORD",
                            "safe": "kept",
                        },
                    },
                },
            )
        )
        session.commit()
    redacted_response = _dashboard_get(
        client, "/activity", search="mitigation_audit_event", limit=100
    )
    assert redacted_response.status_code == 200
    assert "SECRET-API-KEY-VALUE" not in redacted_response.text
    assert "SECRET-TOKEN-VALUE" not in redacted_response.text
    assert "SECRET-PRIVATE-KEY" not in redacted_response.text
    assert "SECRET-PASSWORD" not in redacted_response.text
    redacted_items = [
        item
        for item in redacted_response.json()["items"]
        if item["action"] == "mitigation.audit_event"
    ]
    assert redacted_items
    source_details = redacted_items[0]["details"]["source_details"]
    assert source_details["api_key"] == "[REDACTED]"
    assert source_details["operator_token"] == "[REDACTED]"
    assert source_details["private_key"] == "[REDACTED]"
    assert source_details["nested"] == {"password": "[REDACTED]", "safe": "kept"}


def test_dashboard_reports_recovery_states_alerts_windowed_analytics_and_empty_availability(
    client: TestClient, seeded, settings
) -> None:
    _pk, headers_a, node_a, _pub = _register(client, seeded, "node-a")
    payload = _operation_payload("203.0.113.120", decision_outcome="execute")
    _create_operation(client, headers_a, payload)
    attempt_id = str(uuid.uuid4())
    assert _claim(client, headers_a, payload["action_id"], attempt_id).status_code == 200

    # Move the execution start beyond the timeout so the next dashboard read
    # applies the existing M7 stale-operation recovery transition.
    with client.app.state.session_factory() as session:
        op = session.get(MitigationOperation, uuid.UUID(payload["action_id"]))
        assert op is not None
        op.execution_started_at = utcnow() - timedelta(
            seconds=settings.mitigation_execution_timeout_seconds + 30
        )
        session.commit()

    overview = _dashboard_get(client, "/overview").json()
    assert overview["summary"]["operations_recovery_required"] == 1
    assert overview["summary"]["operations_executing"] == 0
    assert any(
        alert["kind"] == "recovery_required" for alert in overview["alerts"]
    )

    operations = _dashboard_get(client, "/operations", state="recovery_required").json()
    assert operations["page"]["total"] == 1
    operation = operations["items"][0]
    assert operation["permitted_recovery_actions"]

    # Recovery analytics distinguish current state and windowed events.
    analytics = _dashboard_get(client, "/analytics", window_hours=1).json()
    assert analytics["recovery"]["current_recovery_required"] == 1
    assert analytics["recovery"]["uncertain_attempts"] == 1
    assert analytics["recovery"]["recovery_required_events_in_window"] >= 1
    assert analytics["mitigation"]["success_rate_available"] is False
    assert analytics["mitigation"]["success_rate_percent"] is None
    assert analytics["mitigation"]["success_rate_reason"]
    assert any(
        item["source"] == "rejected_threat_reports" and not item["available"]
        for item in analytics["availability"]
    )
    assert analytics["buckets"]
    assert sum(bucket["detections"] for bucket in analytics["buckets"]) == 0

    # Operator settles recovery explicitly with mark_failed, which proves the
    # dashboard itself never made the decision.
    decision = client.post(
        f"/api/v1/operator/mitigation/operations/{payload['action_id']}/recovery-decision",
        headers=_operator_headers(),
        json={"decision": "mark_failed", "reason": "operator confirmed failure"},
    )
    assert decision.status_code == 200, decision.text
    after = _dashboard_get(client, "/analytics", window_hours=1).json()
    assert after["recovery"]["current_recovery_required"] == 0
    assert after["mitigation"]["terminal_outcomes"]["failed"] == 1
    assert after["mitigation"]["success_rate_percent"] == 0.0
    assert after["mitigation"]["success_rate_available"] is True
    assert _dashboard_get(client, "/overview").json()["summary"]["operations_recovery_required"] == 0

    # Invalid query parameters fail with the standard validation envelope.
    invalid = client.get(
        "/api/v1/operator/dashboard/analytics",
        headers=_operator_headers(),
        params={"window_hours": 0},
    )
    assert invalid.status_code == 422
    invalid_sort = client.get(
        "/api/v1/operator/dashboard/agents",
        headers=_operator_headers(),
        params={"sort": "drop-table"},
    )
    assert invalid_sort.status_code == 422


def test_optional_built_frontend_serving_keeps_api_and_auth_boundaries(
    tmp_path, settings
) -> None:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text(
        "<!doctype html><div id=\"root\"></div>", encoding="utf-8"
    )
    (dist / "assets" / "app.js").write_text(
        "console.log('aegis-dashboard');", encoding="utf-8"
    )
    secret = tmp_path / "secret.txt"
    secret.write_text("do-not-serve-this", encoding="utf-8")

    app = create_app(settings.model_copy(update={"frontend_dist_dir": dist}))
    with TestClient(app) as frontend_client:
        root = frontend_client.get("/")
        assert root.status_code == 200
        assert "<div id=\"root\">" in root.text

        deep_link = frontend_client.get("/agents/node-a")
        assert deep_link.status_code == 200
        assert "<div id=\"root\">" in deep_link.text

        asset = frontend_client.get("/assets/app.js")
        assert asset.status_code == 200
        assert "aegis-dashboard" in asset.text

        missing_asset = frontend_client.get("/assets/missing.js")
        assert missing_asset.status_code == 404

        missing_api = frontend_client.get("/api/v1/does-not-exist")
        assert missing_api.status_code == 404
        assert "<div id=\"root\">" not in missing_api.text

        unauthorized = frontend_client.get(
            "/api/v1/operator/dashboard/overview"
        )
        assert unauthorized.status_code == 401
        assert "error" in unauthorized.json()

        traversal = frontend_client.get("/../secret.txt")
        assert "do-not-serve-this" not in traversal.text

    # A missing bundle directory is ignored with a warning and never breaks
    # normal API/health routing.
    missing_app = create_app(
        settings.model_copy(update={"frontend_dist_dir": tmp_path / "missing"})
    )
    with TestClient(missing_app) as missing_client:
        assert missing_client.get("/health").status_code == 200
        assert missing_client.get("/").status_code == 404
