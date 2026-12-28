"""M6 contract tests for policy snapshots and simulated mitigation models."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from aegis_contracts import (
    ApprovalDecision,
    ApprovalDecisionRequest,
    ApprovalRecord,
    ApprovalRequestCreate,
    ApprovalStatus,
    KillSwitchRequest,
    MitigationActionRecord,
    MitigationActionStatus,
    MitigationActionType,
    MitigationAuditEventCreate,
    MitigationAuditEventRecord,
    MitigationDecisionOutcome,
    MitigationDecisionReason,
    PolicyDecisionRecord,
    PolicyMode,
    PolicySnapshot,
    PolicyUpdateRequest,
    SimulatedBlockRecord,
    canonicalize_allowlist,
    canonicalize_cidr,
)


def test_allowlist_canonicalization_validates_dedupes_and_orders() -> None:
    assert canonicalize_cidr(" 203.0.113.10 ") == "203.0.113.10/32"
    assert canonicalize_cidr("2001:0db8:0:0::1/128") == "2001:db8::1/128"

    values = canonicalize_allowlist(
        [
            "2001:0db8::1/128",
            "203.0.113.10/32",
            "203.0.113.10",
            "198.51.100.7",
            "2001:db8::1",
        ]
    )
    assert values == [
        "198.51.100.7/32",
        "203.0.113.10/32",
        "2001:db8::1/128",
    ]

    for bad in ("", "   ", "not-an-ip", "203.0.113.0/33", "2001:db8::/129", None):
        with pytest.raises(ValueError):
            canonicalize_cidr(bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        canonicalize_allowlist("203.0.113.10/32")  # type: ignore[arg-type]


def test_policy_snapshot_and_update_request_use_canonical_allowlists() -> None:
    snapshot = PolicySnapshot(
        mode=PolicyMode.APPROVAL,
        allowlist=["203.0.113.10", "203.0.113.10/32", "2001:0db8::1"],
        kill_switch=True,
        version=4,
    )
    assert snapshot.allowlist == ["203.0.113.10/32", "2001:db8::1/128"]

    with pytest.raises(ValidationError):
        PolicySnapshot(mode=PolicyMode.AUTO, allowlist=["definitely-not-a-cidr"], version=1)

    update = PolicyUpdateRequest(
        expected_version=2,
        allowlist=["203.0.113.10", "203.0.113.10/32"],
    )
    assert update.allowlist == ["203.0.113.10/32"]
    assert update.mode is None and update.kill_switch is None

    with pytest.raises(ValidationError, match="At least one"):
        PolicyUpdateRequest(expected_version=2)
    with pytest.raises(ValidationError):
        PolicyUpdateRequest(expected_version=0, mode=PolicyMode.OFF)
    with pytest.raises(ValidationError):
        PolicyUpdateRequest(expected_version=1, mode=PolicyMode.AUTO, extra="nope")
    with pytest.raises(ValidationError):
        PolicyUpdateRequest(expected_version=1, allowlist=["bad/cidr"])


def test_kill_switch_and_approval_requests_are_strict() -> None:
    assert KillSwitchRequest(expected_version=1, enabled=True).enabled is True
    with pytest.raises(ValidationError):
        KillSwitchRequest(expected_version=0, enabled=True)
    with pytest.raises(ValidationError):
        KillSwitchRequest(expected_version=1, enabled=True, extra_field=1)

    action_id = uuid.uuid4()
    request = ApprovalRequestCreate(
        action_id=action_id,
        decision_id=uuid.uuid4(),
        report_id=uuid.uuid4(),
        threat_indicator="2001:0db8::1",
        policy_version=3,
    )
    assert request.threat_indicator == "2001:db8::1"
    assert request.action_type == MitigationActionType.SIMULATED_BLOCK_IP

    with pytest.raises(ValidationError):
        ApprovalRequestCreate(
            action_id=uuid.uuid4(),
            decision_id=uuid.uuid4(),
            report_id=uuid.uuid4(),
            threat_indicator="not-an-ip",
            policy_version=1,
        )
    with pytest.raises(ValidationError):
        ApprovalRequestCreate(
            action_id=action_id,
            decision_id=uuid.uuid4(),
            report_id=uuid.uuid4(),
            threat_indicator="203.0.113.50",
            policy_version=1,
            action_type="real_firewall_block",
        )
    with pytest.raises(ValidationError):
        ApprovalDecisionRequest(decision=ApprovalDecision.APPROVE, reason="x" * 501)
    with pytest.raises(ValidationError):
        ApprovalDecisionRequest(decision="maybe")  # type: ignore[arg-type]


def test_decision_action_and_block_contracts_preserve_simulation_semantics() -> None:
    now = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    naive = now.replace(tzinfo=None)
    decision = PolicyDecisionRecord(
        decision_id=uuid.uuid4(),
        node_id=uuid.uuid4(),
        report_id=uuid.uuid4(),
        threat_indicator="203.0.113.50",
        policy_version=1,
        policy_mode=PolicyMode.AUTO,
        outcome=MitigationDecisionOutcome.EXECUTE,
        reason_code=MitigationDecisionReason.AUTO_MODE,
        evaluated_at=naive,
        details={"verification": ""},
    )
    assert decision.evaluated_at == now
    assert decision.evaluated_at.tzinfo is timezone.utc

    action = MitigationActionRecord(
        action_id=uuid.uuid4(),
        node_id=uuid.uuid4(),
        decision_id=decision.decision_id,
        report_id=decision.report_id,
        threat_indicator="2001:0db8::5",
        status=MitigationActionStatus.EXECUTED,
        policy_version=1,
        created_at=naive,
        updated_at=now,
        decided_at=None,
        decided_by=None,
        reason=None,
        executed_at=now,
    )
    assert action.threat_indicator == "2001:db8::5"
    assert action.action_type == MitigationActionType.SIMULATED_BLOCK_IP

    with pytest.raises(ValidationError):
        MitigationActionRecord(
            **{
                **action.model_dump(),
                "threat_indicator": "not-an-ip",
            }
        )

    block = SimulatedBlockRecord(
        block_id=uuid.uuid4(),
        action_id=action.action_id,
        node_id=action.node_id,
        threat_indicator="203.0.113.50",
        policy_version=1,
        executed_at=naive,
    )
    assert block.simulated is True
    assert block.executed_at == now

    with pytest.raises(ValidationError):
        SimulatedBlockRecord(**{**block.model_dump(), "simulated": False})
    with pytest.raises(ValidationError):
        SimulatedBlockRecord(
            **{**block.model_dump(), "action_type": "modify_os_firewall"}
        )


def test_approval_and_audit_contracts_normalize_and_validate() -> None:
    now = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    record = ApprovalRecord(
        action_id=uuid.uuid4(),
        node_id=uuid.uuid4(),
        node_name="node-a",
        decision_id=uuid.uuid4(),
        report_id=uuid.uuid4(),
        threat_indicator="203.0.113.50",
        policy_version=1,
        status=ApprovalStatus.APPROVED,
        requested_at=now.replace(tzinfo=None),
        decided_at=now,
        decided_by="operator",
        reason="verified",
    )
    assert record.requested_at == now
    assert record.decided_at == now
    assert record.threat_indicator == "203.0.113.50"

    with pytest.raises(ValidationError):
        ApprovalRecord(**{**record.model_dump(), "status": "maybe"})
    with pytest.raises(ValidationError):
        ApprovalRecord(**{**record.model_dump(), "decided_by": "x" * 65})

    event = MitigationAuditEventCreate(
        event_id=uuid.uuid4(),
        action="action.executed",
        entity_type="mitigation_action",
        entity_id=str(uuid.uuid4()),
        details={"simulated": True, "indicator": "203.0.113.50"},
        occurred_at=now.replace(tzinfo=None),
    )
    assert event.occurred_at == now

    for bad_action in ("Action.Executed", "action with space", "9leading", ""):
        with pytest.raises(ValidationError):
            MitigationAuditEventCreate(
                event_id=uuid.uuid4(),
                action=bad_action,
                entity_type="mitigation_action",
                entity_id="x",
                occurred_at=now,
            )
    with pytest.raises(ValidationError):
        MitigationAuditEventCreate(
            event_id=uuid.uuid4(),
            action="action.executed",
            entity_type="mitigation_action",
            entity_id="x",
            occurred_at="not-a-timestamp",
        )

    mirror = MitigationAuditEventRecord(
        **event.model_dump(),
        node_id=uuid.uuid4(),
        node_name="node-a",
        received_at=now,
    )
    assert mirror.received_at == now
    assert mirror.event_id == event.event_id
