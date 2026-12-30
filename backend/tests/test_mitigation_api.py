"""M6 backend tests for operator policy APIs, approvals and audit mirroring."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from aegis_backend.config import Settings
from aegis_backend.main import create_app
from aegis_backend.models import Event, MitigationApproval, MitigationAuditEvent
from aegis_contracts import (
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


def _event_count(client: TestClient, action: str) -> int:
    with client.app.state.session_factory() as session:
        return int(
            session.scalar(
                select(func.count()).select_from(Event).where(Event.action == action)
            )
            or 0
        )


def _event_rows(client: TestClient, action: str) -> list[Event]:
    with client.app.state.session_factory() as session:
        return list(
            session.scalars(
                select(Event).where(Event.action == action).order_by(Event.id)
            )
        )


def _approval_payload(action_id: str | None = None) -> dict[str, object]:
    return {
        "action_id": action_id or str(uuid.uuid4()),
        "decision_id": str(uuid.uuid4()),
        "report_id": str(uuid.uuid4()),
        "threat_indicator": "203.0.113.50",
        "action_type": "simulated_block_ip",
        "policy_version": 1,
    }


def _audit_payload(event_id: str | None = None) -> dict[str, object]:
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "action": "action.executed",
        "entity_type": "mitigation_action",
        "entity_id": str(uuid.uuid4()),
        "details": {"simulated": True, "threat_indicator": "203.0.113.50"},
        "occurred_at": "2026-01-01T00:00:05Z",
    }


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def test_operator_routes_fail_closed_without_configured_token_and_reject_bad_tokens(
    client: TestClient, seeded, tmp_path: Path
) -> None:
    # Configured token is required and never echoed back.
    missing = client.get("/api/v1/operator/nodes/node-a/policy")
    assert missing.status_code == 401
    assert missing.json()["error"]["code"] == "invalid_operator_token"
    assert "WWW-Authenticate" in missing.headers

    wrong = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers("wrong-token"),
        json={"expected_version": 1, "mode": "off"},
    )
    assert wrong.status_code == 401
    assert wrong.json()["error"]["code"] == "invalid_operator_token"
    assert "wrong-token" not in wrong.text

    # An agent API key is not an operator token.
    agent_key = str(seeded["node-a"]["api_key"])
    as_agent = client.get(
        "/api/v1/operator/nodes/node-a/policy", headers=_auth(agent_key)
    )
    assert as_agent.status_code == 401
    assert as_agent.json()["error"]["code"] == "invalid_operator_token"

    # Non-ASCII bearer input must fail closed cleanly, never as a 500.
    non_ascii = client.get(
        "/api/v1/operator/nodes/node-a/policy",
        headers={"Authorization": "Bearer t\u00f6ken".encode("latin-1")},
    )
    assert non_ascii.status_code == 401
    assert non_ascii.json()["error"]["code"] == "invalid_operator_token"
    assert "t\u00f6ken" not in non_ascii.text

    ok = client.get(
        "/api/v1/operator/nodes/node-a/policy", headers=_operator_headers()
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["mode"] == "auto"
    assert ok.json()["version"] == 1

    # When no token is configured, every operator route fails closed with 503.
    unconfigured_settings = Settings(
        _env_file=None,
        database_url=f"sqlite:///{tmp_path / 'unconfigured.db'}",
        runtime_dir=tmp_path / "unconfigured-runtime",
        agent_backend_url="http://testserver",
        heartbeat_interval_seconds=3,
        offline_after_seconds=15,
        log_level="WARNING",
        operator_token=None,
    )
    assert unconfigured_settings.operator_token is None
    assert OPERATOR_TOKEN not in repr(
        Settings(
            _env_file=None,
            database_url=unconfigured_settings.database_url,
            runtime_dir=unconfigured_settings.runtime_dir,
            operator_token=OPERATOR_TOKEN,
        )
    )
    assert (
        Settings(
            _env_file=None,
            database_url=unconfigured_settings.database_url,
            runtime_dir=unconfigured_settings.runtime_dir,
            operator_token="   ",
        ).operator_token
        is None
    )

    app = create_app(unconfigured_settings)
    with TestClient(app) as unconfigured:
        for method, path, body in (
            ("get", "/api/v1/operator/nodes/node-a/policy", None),
            (
                "put",
                "/api/v1/operator/nodes/node-a/policy",
                {"expected_version": 1, "mode": "off"},
            ),
            (
                "post",
                "/api/v1/operator/nodes/node-a/kill-switch",
                {"expected_version": 1, "enabled": True},
            ),
            ("get", "/api/v1/operator/mitigation/approvals", None),
            ("get", "/api/v1/operator/mitigation/audit", None),
        ):
            kwargs = {"headers": _operator_headers()}
            if body is not None:
                kwargs["json"] = body
            response = getattr(unconfigured, method)(path, **kwargs)
            assert response.status_code == 503, response.text
            assert response.json()["error"]["code"] == "operator_auth_not_configured"
            assert OPERATOR_TOKEN not in response.text


def test_operator_policy_updates_are_optimistic_canonical_audited_and_idempotent(
    client: TestClient, seeded
) -> None:
    first = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={
            "expected_version": 1,
            "mode": "approval",
            "allowlist": [
                "203.0.113.7",
                "203.0.113.7/32",
                "2001:0db8::1/128",
            ],
        },
    )
    assert first.status_code == 200, first.text
    assert first.json() == {
        "mode": "approval",
        "allowlist": ["203.0.113.7/32", "2001:db8::1/128"],
        "kill_switch": False,
        "version": 2,
    }
    events = _event_rows(client, "node.policy_updated")
    assert len(events) == 1
    assert events[0].actor_type == "operator"
    assert events[0].details["previous_version"] == 1
    assert events[0].details["version"] == 2
    assert events[0].details["previous_mode"] == "auto"
    assert events[0].details["mode"] == "approval"
    assert events[0].details["allowlist"] == ["203.0.113.7/32", "2001:db8::1/128"]

    # Stale expected_version is rejected without mutating policy or audit.
    conflict = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={"expected_version": 1, "mode": "off"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "policy_version_conflict"
    assert conflict.json()["error"]["details"]["current_version"] == 2
    assert _event_count(client, "node.policy_updated") == 1

    # Replaying the same values at the current version is a read-only no-op.
    noop = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={
            "expected_version": 2,
            "mode": "approval",
            "allowlist": ["203.0.113.7", "2001:db8::1/128"],
        },
    )
    assert noop.status_code == 200
    assert noop.json()["version"] == 2
    assert _event_count(client, "node.policy_updated") == 1

    # Partial changes preserve untouched fields.
    mode_change = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={"expected_version": 2, "mode": "off"},
    )
    assert mode_change.status_code == 200
    assert mode_change.json()["mode"] == "off"
    assert mode_change.json()["allowlist"] == ["203.0.113.7/32", "2001:db8::1/128"]
    assert mode_change.json()["kill_switch"] is False
    assert mode_change.json()["version"] == 3
    assert _event_count(client, "node.policy_updated") == 2

    # Invalid payloads never mutate policy.
    invalid_allowlist = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={"expected_version": 3, "allowlist": ["not-a-cidr"]},
    )
    assert invalid_allowlist.status_code == 422
    assert invalid_allowlist.json()["error"]["code"] == "validation_error"
    empty_update = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={"expected_version": 3},
    )
    assert empty_update.status_code == 422
    read_back = client.get(
        "/api/v1/operator/nodes/node-a/policy", headers=_operator_headers()
    )
    assert read_back.json()["version"] == 3
    assert read_back.json()["mode"] == "off"

    # Other nodes keep their own independent policies.
    other = client.get(
        "/api/v1/operator/nodes/node-c/policy", headers=_operator_headers()
    )
    assert other.json()["mode"] == "approval"
    assert other.json()["allowlist"] == []
    assert other.json()["version"] == 1

    missing_node = client.get(
        "/api/v1/operator/nodes/missing-node/policy", headers=_operator_headers()
    )
    assert missing_node.status_code == 404
    assert missing_node.json()["error"]["code"] == "node_not_found"


def test_operator_kill_switch_is_versioned_audited_idempotent_and_validated(
    client: TestClient, seeded
) -> None:
    enabled = client.post(
        "/api/v1/operator/nodes/node-b/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": 1, "enabled": True},
    )
    assert enabled.status_code == 200, enabled.text
    assert enabled.json()["kill_switch"] is True
    assert enabled.json()["version"] == 2
    assert enabled.json()["allowlist"] == ["203.0.113.10/32"]
    events = _event_rows(client, "node.kill_switch_enabled")
    assert len(events) == 1
    assert events[0].details["previous_version"] == 1
    assert events[0].details["version"] == 2
    assert events[0].details["kill_switch"] is True

    noop = client.post(
        "/api/v1/operator/nodes/node-b/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": 2, "enabled": True},
    )
    assert noop.status_code == 200
    assert noop.json()["version"] == 2
    assert _event_count(client, "node.kill_switch_enabled") == 1

    stale = client.post(
        "/api/v1/operator/nodes/node-b/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": 1, "enabled": False},
    )
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "policy_version_conflict"

    disabled = client.post(
        "/api/v1/operator/nodes/node-b/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": 2, "enabled": False},
    )
    assert disabled.status_code == 200
    assert disabled.json()["kill_switch"] is False
    assert disabled.json()["version"] == 3
    assert _event_count(client, "node.kill_switch_disabled") == 1

    missing_field = client.post(
        "/api/v1/operator/nodes/node-b/kill-switch",
        headers=_operator_headers(),
        json={"expected_version": 3},
    )
    assert missing_field.status_code == 422
    assert missing_field.json()["error"]["code"] == "validation_error"


def test_agent_policy_endpoint_requires_agent_auth_and_returns_own_policy(
    client: TestClient, seeded
) -> None:
    assert client.get("/api/v1/agent/policy").status_code == 401
    bad = client.get(
        "/api/v1/agent/policy", headers=_auth("definitely-not-a-real-key")
    )
    assert bad.status_code == 401
    assert bad.json()["error"]["code"] == "invalid_api_key"

    node_a_headers = _auth(str(seeded["node-a"]["api_key"]))
    node_b_headers = _auth(str(seeded["node-b"]["api_key"]))
    response_a = client.get("/api/v1/agent/policy", headers=node_a_headers)
    assert response_a.status_code == 200, response_a.text
    assert response_a.json() == {
        "mode": "auto",
        "allowlist": [],
        "kill_switch": False,
        "version": 1,
    }
    response_b = client.get("/api/v1/agent/policy", headers=node_b_headers)
    assert response_b.json()["allowlist"] == ["203.0.113.10/32"]

    update = client.put(
        "/api/v1/operator/nodes/node-a/policy",
        headers=_operator_headers(),
        json={"expected_version": 1, "mode": "approval", "kill_switch": True},
    )
    assert update.status_code == 200
    refreshed = client.get("/api/v1/agent/policy", headers=node_a_headers)
    assert refreshed.json() == {
        "mode": "approval",
        "allowlist": [],
        "kill_switch": True,
        "version": 2,
    }
    assert (
        client.get("/api/v1/agent/policy", headers=node_b_headers).json()["version"]
        == 1
    )

    from aegis_backend.models import Node

    with client.app.state.session_factory() as session:
        node = session.scalar(select(Node).where(Node.name == "node-a"))
        assert node is not None
        node.revoked_at = datetime.now(timezone.utc)
        session.commit()
    revoked = client.get("/api/v1/agent/policy", headers=node_a_headers)
    assert revoked.status_code == 403
    assert revoked.json()["error"]["code"] == "node_revoked"


def test_agent_approval_requests_are_idempotent_bound_isolated_and_decidable(
    client: TestClient, seeded
) -> None:
    unregistered_headers = _auth(str(seeded["node-c"]["api_key"]))
    payload_a = _approval_payload()
    unregistered = client.post(
        "/api/v1/agent/mitigation/approval-requests",
        headers=unregistered_headers,
        json=payload_a,
    )
    assert unregistered.status_code == 409
    assert unregistered.json()["error"]["code"] == "node_not_registered"

    headers_a = _register(client, seeded, "node-a")
    headers_b = _register(client, seeded, "node-b")

    created = client.post(
        "/api/v1/agent/mitigation/approval-requests",
        headers=headers_a,
        json=payload_a,
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["duplicate"] is False
    assert body["approval"]["action_id"] == payload_a["action_id"]
    assert body["approval"]["node_id"] == seeded["node-a"]["node_id"]
    assert body["approval"]["node_name"] == "node-a"
    assert body["approval"]["status"] == "pending"
    assert body["approval"]["decided_at"] is None
    assert _event_count(client, "mitigation.approval_requested") == 1

    replay = client.post(
        "/api/v1/agent/mitigation/approval-requests",
        headers=headers_a,
        json=payload_a,
    )
    assert replay.status_code == 200
    assert replay.json()["duplicate"] is True
    assert replay.json()["approval"]["requested_at"] == body["approval"]["requested_at"]
    assert _event_count(client, "mitigation.approval_requested") == 1

    # Same action_id with different content is a conflict.
    conflict_payload = dict(payload_a)
    conflict_payload["threat_indicator"] = "203.0.113.51"
    conflict = client.post(
        "/api/v1/agent/mitigation/approval-requests",
        headers=headers_a,
        json=conflict_payload,
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "approval_request_conflict"

    # Another node cannot claim the same action_id.
    cross_node = client.post(
        "/api/v1/agent/mitigation/approval-requests",
        headers=headers_b,
        json=payload_a,
    )
    assert cross_node.status_code == 409
    assert cross_node.json()["error"]["code"] == "approval_request_conflict"

    # Agents only see their own approval records.
    own_a = client.get("/api/v1/agent/mitigation/approvals", headers=headers_a)
    assert own_a.status_code == 200
    assert [item["action_id"] for item in own_a.json()] == [payload_a["action_id"]]
    own_b = client.get("/api/v1/agent/mitigation/approvals", headers=headers_b)
    assert own_b.json() == []

    # Operator listing is authenticated and filterable.
    assert client.get("/api/v1/operator/mitigation/approvals").status_code == 401
    listed = client.get(
        "/api/v1/operator/mitigation/approvals",
        headers=_operator_headers(),
        params={"node": "node-a", "status": "pending"},
    )
    assert listed.status_code == 200
    assert [item["action_id"] for item in listed.json()] == [payload_a["action_id"]]
    assert (
        client.get(
            "/api/v1/operator/mitigation/approvals",
            headers=_operator_headers(),
            params={"node": "node-b"},
        ).json()
        == []
    )

    # Unknown action and invalid decision payloads fail cleanly.
    unknown = client.post(
        f"/api/v1/operator/mitigation/approvals/{uuid.uuid4()}/decision",
        headers=_operator_headers(),
        json={"decision": "approve"},
    )
    assert unknown.status_code == 404
    assert unknown.json()["error"]["code"] == "approval_not_found"
    bad_decision = client.post(
        f"/api/v1/operator/mitigation/approvals/{payload_a['action_id']}/decision",
        headers=_operator_headers(),
        json={"decision": "maybe"},
    )
    assert bad_decision.status_code == 422
    assert bad_decision.json()["error"]["code"] == "validation_error"

    approved = client.post(
        f"/api/v1/operator/mitigation/approvals/{payload_a['action_id']}/decision",
        headers=_operator_headers(),
        json={"decision": "approve", "reason": "validated by operator"},
    )
    assert approved.status_code == 200, approved.text
    approved_body = approved.json()
    assert approved_body["duplicate"] is False
    assert approved_body["approval"]["status"] == "approved"
    assert approved_body["approval"]["decided_by"] == "operator"
    assert approved_body["approval"]["reason"] == "validated by operator"
    assert approved_body["approval"]["decided_at"] is not None
    assert _event_count(client, "mitigation.approval_approved") == 1

    approved_replay = client.post(
        f"/api/v1/operator/mitigation/approvals/{payload_a['action_id']}/decision",
        headers=_operator_headers(),
        json={"decision": "approve", "reason": "replayed"},
    )
    assert approved_replay.status_code == 200
    assert approved_replay.json()["duplicate"] is True
    assert (
        approved_replay.json()["approval"]["decided_at"]
        == approved_body["approval"]["decided_at"]
    )
    assert approved_replay.json()["approval"]["reason"] == "validated by operator"
    assert _event_count(client, "mitigation.approval_approved") == 1

    conflicting_decision = client.post(
        f"/api/v1/operator/mitigation/approvals/{payload_a['action_id']}/decision",
        headers=_operator_headers(),
        json={"decision": "reject", "reason": "too late"},
    )
    assert conflicting_decision.status_code == 409
    assert conflicting_decision.json()["error"]["code"] == "approval_already_decided"
    assert (
        conflicting_decision.json()["error"]["details"]["status"] == "approved"
    )

    # Agent sees the operator's decision on its next read.
    after = client.get(
        "/api/v1/agent/mitigation/approvals",
        headers=headers_a,
        params={"status": "approved"},
    )
    assert [item["action_id"] for item in after.json()] == [payload_a["action_id"]]

    # Reject flow on node-b, idempotent and conflict-safe.
    payload_b = _approval_payload()
    payload_b["threat_indicator"] = "198.51.100.8"
    created_b = client.post(
        "/api/v1/agent/mitigation/approval-requests",
        headers=headers_b,
        json=payload_b,
    )
    assert created_b.status_code == 201
    rejected = client.post(
        f"/api/v1/operator/mitigation/approvals/{payload_b['action_id']}/decision",
        headers=_operator_headers(),
        json={"decision": "reject", "reason": "not convincing"},
    )
    assert rejected.status_code == 200
    assert rejected.json()["approval"]["status"] == "rejected"
    assert rejected.json()["approval"]["reason"] == "not convincing"
    assert _event_count(client, "mitigation.approval_rejected") == 1
    reject_replay = client.post(
        f"/api/v1/operator/mitigation/approvals/{payload_b['action_id']}/decision",
        headers=_operator_headers(),
        json={"decision": "reject"},
    )
    assert reject_replay.json()["duplicate"] is True
    assert _event_count(client, "mitigation.approval_rejected") == 1
    late_approve = client.post(
        f"/api/v1/operator/mitigation/approvals/{payload_b['action_id']}/decision",
        headers=_operator_headers(),
        json={"decision": "approve"},
    )
    assert late_approve.status_code == 409
    assert late_approve.json()["error"]["code"] == "approval_already_decided"

    with client.app.state.session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(MitigationApproval))
            == 2
        )

    too_long_reason = client.post(
        f"/api/v1/operator/mitigation/approvals/{uuid.uuid4()}/decision",
        headers=_operator_headers(),
        json={"decision": "approve", "reason": "x" * 501},
    )
    assert too_long_reason.status_code == 422


def test_agent_mitigation_audit_events_are_idempotent_immutable_and_isolated(
    client: TestClient, seeded
) -> None:
    unregistered_headers = _auth(str(seeded["node-c"]["api_key"]))
    payload = _audit_payload()
    blocked = client.post(
        "/api/v1/agent/mitigation/events",
        headers=unregistered_headers,
        json=payload,
    )
    assert blocked.status_code == 409
    assert blocked.json()["error"]["code"] == "node_not_registered"

    headers_a = _register(client, seeded, "node-a")
    headers_b = _register(client, seeded, "node-b")

    created = client.post(
        "/api/v1/agent/mitigation/events", headers=headers_a, json=payload
    )
    assert created.status_code == 201, created.text
    event = created.json()["event"]
    assert created.json()["duplicate"] is False
    assert event["event_id"] == payload["event_id"]
    assert event["node_id"] == seeded["node-a"]["node_id"]
    assert event["node_name"] == "node-a"
    assert event["action"] == "action.executed"
    assert event["details"] == payload["details"]
    assert _parse_utc(event["occurred_at"]) == datetime(
        2026, 1, 1, 0, 0, 5, tzinfo=timezone.utc
    )
    assert _parse_utc(event["received_at"]).tzinfo is not None
    assert _event_count(client, "mitigation.audit_event") == 1

    replay = client.post(
        "/api/v1/agent/mitigation/events", headers=headers_a, json=payload
    )
    assert replay.status_code == 200
    assert replay.json()["duplicate"] is True
    assert replay.json()["event"]["received_at"] == event["received_at"]
    assert _event_count(client, "mitigation.audit_event") == 1

    # Same event_id with different content or another owner is rejected.
    changed = dict(payload)
    changed["details"] = {"simulated": True, "threat_indicator": "198.51.100.8"}
    conflict = client.post(
        "/api/v1/agent/mitigation/events", headers=headers_a, json=changed
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "mitigation_event_conflict"
    cross_node = client.post(
        "/api/v1/agent/mitigation/events", headers=headers_b, json=payload
    )
    assert cross_node.status_code == 409
    assert cross_node.json()["error"]["code"] == "mitigation_event_conflict"

    # Agent reads are owner-scoped and filterable.
    own_a = client.get("/api/v1/agent/mitigation/events", headers=headers_a)
    assert own_a.status_code == 200
    assert [item["event_id"] for item in own_a.json()] == [payload["event_id"]]
    own_a_filtered = client.get(
        "/api/v1/agent/mitigation/events",
        headers=headers_a,
        params={"action": "action.executed"},
    )
    assert len(own_a_filtered.json()) == 1
    assert (
        client.get(
            "/api/v1/agent/mitigation/events",
            headers=headers_a,
            params={"action": "block.simulated"},
        ).json()
        == []
    )
    assert (
        client.get("/api/v1/agent/mitigation/events", headers=headers_b).json() == []
    )

    # Operator audit listing requires auth and supports filters/bounds.
    assert client.get("/api/v1/operator/mitigation/audit").status_code == 401
    listed = client.get(
        "/api/v1/operator/mitigation/audit",
        headers=_operator_headers(),
        params={"node": "node-a", "action": "action.executed"},
    )
    assert listed.status_code == 200
    assert [item["event_id"] for item in listed.json()] == [payload["event_id"]]
    assert (
        client.get(
            "/api/v1/operator/mitigation/audit",
            headers=_operator_headers(),
            params={"node": "node-b"},
        ).json()
        == []
    )
    for bad_limit in (0, 501):
        bad = client.get(
            "/api/v1/operator/mitigation/audit",
            headers=_operator_headers(),
            params={"limit": bad_limit},
        )
        assert bad.status_code == 422

    # Invalid payload fields never persist.
    for bad_payload in (
        {**payload, "event_id": str(uuid.uuid4()), "action": "Action.Bad"},
        {**payload, "event_id": str(uuid.uuid4()), "entity_id": ""},
        {**payload, "event_id": str(uuid.uuid4()), "occurred_at": "not-a-time"},
    ):
        invalid = client.post(
            "/api/v1/agent/mitigation/events", headers=headers_a, json=bad_payload
        )
        assert invalid.status_code == 422, invalid.text
        assert invalid.json()["error"]["code"] == "validation_error"

    with client.app.state.session_factory() as session:
        assert (
            session.scalar(select(func.count()).select_from(MitigationAuditEvent))
            == 1
        )
