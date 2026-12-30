"""Strict read-only contracts for the M8 centralized monitoring dashboard.

These contracts aggregate existing backend data for authenticated operators.
They never carry credentials, private keys, raw API keys or operator tokens.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from aegis_contracts.mitigation import ApprovalRecord
from aegis_contracts.mitigation_lifecycle import (
    MitigationOperationRecord,
    MitigationRecoveryDecision,
)
from aegis_contracts.models import DetectionSeverity, PolicyMode, PolicySnapshot


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class DashboardCategory(str, Enum):
    AGENTS = "agents"
    THREATS = "threats"
    INTELLIGENCE = "intelligence"
    POLICY = "policy"
    APPROVALS = "approvals"
    MITIGATION = "mitigation"
    RECOVERY = "recovery"
    SYSTEM = "system"


class DashboardAgentStatus(str, Enum):
    ONLINE = "online"
    OFFLINE = "offline"
    PENDING = "pending"
    REVOKED = "revoked"


class DashboardAgentHealth(str, Enum):
    HEALTHY = "healthy"
    STALE = "stale"
    UNREGISTERED = "unregistered"
    REVOKED = "revoked"


class DashboardCommunicationStatus(str, Enum):
    CONNECTED = "connected"
    DISCONNECTED = "disconnected"
    NEVER_CONNECTED = "never_connected"
    REVOKED = "revoked"


class DashboardAvailability(BaseModel):
    """Availability metadata for a data source or derived metric."""

    model_config = ConfigDict(extra="forbid")

    source: str
    available: bool
    reason: str | None = Field(default=None, max_length=500)


class DashboardMetric(BaseModel):
    """A metric that distinguishes an unavailable value from a real zero."""

    model_config = ConfigDict(extra="forbid")

    available: bool
    value: int | float | None = None
    reason: str | None = Field(default=None, max_length=500)


class DashboardPageMeta(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
    has_more: bool


class DashboardAgentRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: UUID
    name: str
    status: DashboardAgentStatus
    health: DashboardAgentHealth
    communication_status: DashboardCommunicationStatus
    registered: bool
    hostname: str | None = None
    platform: str | None = None
    agent_version: str | None = None
    key_fingerprint: str | None = None
    policy_mode: PolicyMode
    allowlist: list[str] = Field(default_factory=list)
    kill_switch: bool = False
    policy_version: int = Field(ge=1)
    registered_at: datetime | None = None
    created_at: datetime
    last_seen_at: datetime | None = None
    last_heartbeat_at: datetime | None = None
    heartbeat_age_seconds: float | None = Field(default=None, ge=0)
    uptime_seconds: float | None = Field(default=None, ge=0)
    events_count: int = Field(default=0, ge=0)
    detections_count: int = Field(default=0, ge=0)
    threat_reports_count: int = Field(default=0, ge=0)
    operations_count: int = Field(default=0, ge=0)
    pending_approvals_count: int = Field(default=0, ge=0)
    last_activity_at: datetime | None = None

    @field_validator(
        "registered_at",
        "created_at",
        "last_seen_at",
        "last_heartbeat_at",
        "last_activity_at",
    )
    @classmethod
    def _normalize_timestamps(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _utc(value)


class DashboardOperationRecord(MitigationOperationRecord):
    permitted_recovery_actions: list[MitigationRecoveryDecision] = Field(default_factory=list)


class DashboardAgentDetail(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent: DashboardAgentRecord
    policy: PolicySnapshot
    recent_activity: list["DashboardActivityEvent"] = Field(default_factory=list)
    recent_operations: list[DashboardOperationRecord] = Field(default_factory=list)


class DashboardAgentList(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    items: list[DashboardAgentRecord]
    page: DashboardPageMeta
    status_counts: dict[str, int] = Field(default_factory=dict)


class DashboardThreatReportRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_id: UUID
    detection_id: UUID
    origin_node_id: UUID
    origin_node_name: str
    threat_indicator: str
    rule_id: str
    title: str
    explanation: str
    severity: DetectionSeverity
    detected_at: datetime
    report_created_at: datetime
    received_at: datetime
    signature_verified: bool
    trusted: bool
    verification_basis: str
    payload_sha256: str
    key_fingerprint: str | None = None
    evidence_count: int = Field(ge=0)

    @field_validator("detected_at", "report_created_at", "received_at")
    @classmethod
    def _normalize_timestamps(cls, value: datetime) -> datetime:
        return _utc(value)


class DashboardThreatReportList(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    items: list[DashboardThreatReportRecord]
    page: DashboardPageMeta
    severity_counts: dict[str, int] = Field(default_factory=dict)
    trusted_count: int = Field(ge=0)
    rejected: DashboardMetric


class DashboardOperationList(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    items: list[DashboardOperationRecord]
    page: DashboardPageMeta
    state_counts: dict[str, int] = Field(default_factory=dict)


class DashboardApprovalList(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    items: list[ApprovalRecord]
    page: DashboardPageMeta
    status_counts: dict[str, int] = Field(default_factory=dict)


class DashboardActivityEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str
    occurred_at: datetime
    category: DashboardCategory
    action: str
    source_action: str | None = None
    actor_type: str
    actor_id: str | None = None
    entity_type: str
    entity_id: str
    node_name: str | None = None
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    derived: bool = False

    @field_validator("occurred_at")
    @classmethod
    def _normalize_occurred_at(cls, value: datetime) -> datetime:
        return _utc(value)


class DashboardActivityList(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    items: list[DashboardActivityEvent]
    page: DashboardPageMeta
    category_counts: dict[str, int] = Field(default_factory=dict)


class DashboardPolicyNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: UUID
    name: str
    status: DashboardAgentStatus
    mode: PolicyMode
    allowlist: list[str] = Field(default_factory=list)
    kill_switch: bool
    policy_version: int = Field(ge=1)
    heartbeat_age_seconds: float | None = Field(default=None, ge=0)
    last_heartbeat_at: datetime | None = None


class DashboardPolicyMonitoring(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    nodes: list[DashboardPolicyNode]
    decision_outcomes: dict[str, int] = Field(default_factory=dict)
    approval_statuses: dict[str, int] = Field(default_factory=dict)
    blocked_reasons: dict[str, int] = Field(default_factory=dict)
    kill_switch_enabled_count: int = Field(ge=0)
    availability: list[DashboardAvailability] = Field(default_factory=list)


class DashboardAlert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: str
    severity: str
    kind: str
    title: str
    message: str
    node_name: str | None = None
    action_id: UUID | None = None
    occurred_at: datetime | None = None

    @field_validator("occurred_at")
    @classmethod
    def _normalize_occurred_at(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _utc(value)


class DashboardSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agents_total: int = Field(ge=0)
    agents_online: int = Field(ge=0)
    agents_offline: int = Field(ge=0)
    agents_pending: int = Field(ge=0)
    agents_revoked: int = Field(ge=0)
    detections_total: int = Field(ge=0)
    threat_reports_total: int = Field(ge=0)
    threat_reports_verified: int = Field(ge=0)
    operations_total: int = Field(ge=0)
    operations_awaiting_approval: int = Field(ge=0)
    operations_ready: int = Field(ge=0)
    operations_executing: int = Field(ge=0)
    operations_succeeded: int = Field(ge=0)
    operations_failed: int = Field(ge=0)
    operations_recovery_required: int = Field(ge=0)
    operations_recovered: int = Field(ge=0)
    operations_cancelled: int = Field(ge=0)
    operations_rejected: int = Field(ge=0)
    approvals_pending: int = Field(ge=0)
    approvals_approved: int = Field(ge=0)
    approvals_rejected: int = Field(ge=0)
    kill_switches_enabled: int = Field(ge=0)


class DashboardOverviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    summary: DashboardSummary
    alerts: list[DashboardAlert] = Field(default_factory=list)
    policy_modes: dict[str, int] = Field(default_factory=dict)
    agent_statuses: dict[str, int] = Field(default_factory=dict)
    mitigation_states: dict[str, int] = Field(default_factory=dict)
    approval_statuses: dict[str, int] = Field(default_factory=dict)
    kill_switch: dict[str, int] = Field(default_factory=dict)
    recent_activity: list[DashboardActivityEvent] = Field(default_factory=list)
    availability: list[DashboardAvailability] = Field(default_factory=list)


class DashboardTimeBucket(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bucket_start: datetime
    detections: int = Field(ge=0)
    threat_reports: int = Field(ge=0)
    blocked_actions: int = Field(ge=0)

    @field_validator("bucket_start")
    @classmethod
    def _normalize_bucket_start(cls, value: datetime) -> datetime:
        return _utc(value)


class DashboardSeverityAnalytics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detections: dict[str, int] = Field(default_factory=dict)
    threat_reports: dict[str, int] = Field(default_factory=dict)


class DashboardAgentAvailability(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total: int = Field(ge=0)
    registered: int = Field(ge=0)
    online: int = Field(ge=0)
    offline: int = Field(ge=0)
    pending: int = Field(ge=0)
    revoked: int = Field(ge=0)
    availability_percent: float | None = None
    available: bool
    reason: str | None = None


class DashboardPolicyAnalytics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_outcomes: dict[str, int] = Field(default_factory=dict)
    blocked_reasons: dict[str, int] = Field(default_factory=dict)
    available: bool
    reason: str | None = None


class DashboardMitigationAnalytics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    states: dict[str, int] = Field(default_factory=dict)
    terminal_outcomes: dict[str, int] = Field(default_factory=dict)
    success_rate_percent: float | None = None
    success_rate_available: bool
    success_rate_reason: str | None = None
    attempts_total: int = Field(ge=0)
    attempts_by_status: dict[str, int] = Field(default_factory=dict)
    retries_total: int = Field(ge=0)


class DashboardRecoveryAnalytics(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_recovery_required: int = Field(ge=0)
    recovered_total: int = Field(ge=0)
    uncertain_attempts: int = Field(ge=0)
    recovery_required_events_in_window: int = Field(ge=0)
    retry_requests_in_window: int = Field(ge=0)
    recovery_decisions_in_window: int = Field(ge=0)


class DashboardAnalyticsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    generated_at: datetime
    window_hours: int = Field(ge=1, le=8760)
    window_start: datetime
    bucket_seconds: int = Field(ge=1)
    buckets: list[DashboardTimeBucket] = Field(default_factory=list)
    severity_distribution: DashboardSeverityAnalytics
    agent_availability: DashboardAgentAvailability
    policy_decisions: DashboardPolicyAnalytics
    mitigation: DashboardMitigationAnalytics
    recovery: DashboardRecoveryAnalytics
    availability: list[DashboardAvailability] = Field(default_factory=list)


DashboardAgentDetail.model_rebuild()
