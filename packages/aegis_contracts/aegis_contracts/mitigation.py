"""Strict shared contracts for policy-driven simulated mitigation (M6).

Nothing in these contracts authorizes a real host or network change. A
``simulated_block_ip`` action is an auditable local record only; it never maps
to an OS firewall command, subprocess, socket or host configuration change.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aegis_contracts.models import (
    PolicyMode,
    canonicalize_allowlist,
    ensure_finite_numbers,
)


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _canonical_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError("indicator must be a valid IPv4 or IPv6 address") from exc


class MitigationActionType(str, Enum):
    SIMULATED_BLOCK_IP = "simulated_block_ip"


class MitigationDecisionOutcome(str, Enum):
    NO_ACTION = "no_action"
    EXECUTE = "execute"
    APPROVAL_REQUIRED = "approval_required"


class MitigationDecisionReason(str, Enum):
    REPORT_NOT_ACTIONABLE_OR_UNVERIFIED = "report_not_actionable_or_unverified"
    KILL_SWITCH = "kill_switch"
    MODE_OFF = "mode_off"
    ALLOWLISTED = "allowlisted"
    DUPLICATE_ACTION = "duplicate_action"
    AUTO_MODE = "auto_mode"
    APPROVAL_MODE = "approval_mode"


class MitigationActionStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class ApprovalDecision(str, Enum):
    APPROVE = "approve"
    REJECT = "reject"


class PolicyDecisionRecord(BaseModel):
    """One durable policy evaluation for a trusted-intelligence input."""

    model_config = ConfigDict(extra="forbid")

    decision_id: UUID
    node_id: UUID
    report_id: UUID
    origin_node_id: UUID | None = None
    origin_node_name: str | None = None
    threat_indicator: str = Field(min_length=1, max_length=64)
    action_type: MitigationActionType = MitigationActionType.SIMULATED_BLOCK_IP
    policy_version: int = Field(ge=1)
    policy_mode: PolicyMode
    outcome: MitigationDecisionOutcome
    reason_code: MitigationDecisionReason
    evaluated_at: datetime
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("evaluated_at")
    @classmethod
    def _normalize_evaluated_at(cls, value: datetime) -> datetime:
        return _utc(value)


class MitigationActionRecord(BaseModel):
    """A local simulated mitigation action and its current lifecycle state."""

    model_config = ConfigDict(extra="forbid")

    action_id: UUID
    node_id: UUID
    decision_id: UUID
    report_id: UUID
    origin_node_id: UUID | None = None
    origin_node_name: str | None = None
    threat_indicator: str
    action_type: MitigationActionType = MitigationActionType.SIMULATED_BLOCK_IP
    status: MitigationActionStatus
    policy_version: int = Field(ge=1)
    created_at: datetime
    updated_at: datetime
    decided_at: datetime | None = None
    decided_by: str | None = Field(default=None, max_length=64)
    reason: str | None = Field(default=None, max_length=500)
    executed_at: datetime | None = None

    @field_validator("threat_indicator")
    @classmethod
    def _canonical_indicator(cls, value: str) -> str:
        return _canonical_ip(value)

    @field_validator("created_at", "updated_at", "decided_at", "executed_at")
    @classmethod
    def _normalize_timestamps(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _utc(value)


class SimulatedBlockRecord(BaseModel):
    """Immutable proof of one simulated (never real) block execution."""

    model_config = ConfigDict(extra="forbid")

    block_id: UUID
    action_id: UUID
    node_id: UUID
    action_type: MitigationActionType = MitigationActionType.SIMULATED_BLOCK_IP
    threat_indicator: str
    policy_version: int = Field(ge=1)
    simulated: Literal[True] = True
    executed_at: datetime

    @field_validator("threat_indicator")
    @classmethod
    def _canonical_indicator(cls, value: str) -> str:
        return _canonical_ip(value)

    @field_validator("executed_at")
    @classmethod
    def _normalize_executed_at(cls, value: datetime) -> datetime:
        return _utc(value)


class PolicyUpdateRequest(BaseModel):
    """Optimistically concurrent operator policy update."""

    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    mode: PolicyMode | None = None
    allowlist: list[str] | None = None
    kill_switch: bool | None = None

    @field_validator("allowlist")
    @classmethod
    def _canonical_allowlist(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return canonicalize_allowlist(value)

    @model_validator(mode="after")
    def _require_change_field(self) -> PolicyUpdateRequest:
        if self.mode is None and self.allowlist is None and self.kill_switch is None:
            raise ValueError("At least one of mode, allowlist or kill_switch must be provided.")
        return self


class KillSwitchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=1)
    enabled: bool


class ApprovalRequestCreate(BaseModel):
    """Agent request to register one pending simulated action for approval."""

    model_config = ConfigDict(extra="forbid")

    action_id: UUID
    decision_id: UUID
    report_id: UUID
    threat_indicator: str
    action_type: MitigationActionType = MitigationActionType.SIMULATED_BLOCK_IP
    policy_version: int = Field(ge=1)

    @field_validator("threat_indicator")
    @classmethod
    def _canonical_indicator(cls, value: str) -> str:
        return _canonical_ip(value)


class ApprovalRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: UUID
    node_id: UUID
    node_name: str
    decision_id: UUID
    report_id: UUID
    threat_indicator: str
    action_type: MitigationActionType = MitigationActionType.SIMULATED_BLOCK_IP
    policy_version: int = Field(ge=1)
    status: ApprovalStatus
    requested_at: datetime
    decided_at: datetime | None = None
    decided_by: str | None = Field(default=None, max_length=64)
    reason: str | None = Field(default=None, max_length=500)

    @field_validator("threat_indicator")
    @classmethod
    def _canonical_indicator(cls, value: str) -> str:
        return _canonical_ip(value)

    @field_validator("requested_at", "decided_at")
    @classmethod
    def _normalize_timestamps(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _utc(value)


class ApprovalIngestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    duplicate: bool
    approval: ApprovalRecord


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: ApprovalDecision
    reason: str | None = Field(default=None, max_length=500)


class ApprovalDecisionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    duplicate: bool
    approval: ApprovalRecord


class MitigationAuditEventCreate(BaseModel):
    """Agent-authored immutable local audit event mirrored to the backend."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    event_id: UUID
    action: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_.]*$")
    entity_type: str = Field(min_length=1, max_length=32)
    entity_id: str = Field(min_length=1, max_length=64)
    details: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime

    @field_validator("details")
    @classmethod
    def _finite_details(cls, value: dict[str, Any]) -> dict[str, Any]:
        ensure_finite_numbers(value)
        return value

    @field_validator("occurred_at")
    @classmethod
    def _normalize_occurred_at(cls, value: datetime) -> datetime:
        return _utc(value)


class MitigationAuditEventRecord(MitigationAuditEventCreate):
    node_id: UUID
    node_name: str
    received_at: datetime

    @field_validator("received_at")
    @classmethod
    def _normalize_received_at(cls, value: datetime) -> datetime:
        return _utc(value)


class MitigationAuditIngestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    duplicate: bool
    event: MitigationAuditEventRecord
