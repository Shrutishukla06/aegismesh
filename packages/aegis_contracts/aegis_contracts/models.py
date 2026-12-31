"""Versioned JSON contracts shared by the backend and agents.

These models are deliberately small and strict. They are the single source of
truth for request/response field names, so a rename cannot drift between the
FastAPI routes and the agent HTTP client.
"""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


ML_ANOMALY_RULE_ID = "isolation_forest_anomaly"
FLOW_SCHEMA_VERSION = 1
THREAT_REPORT_SCHEMA_VERSION = 1


class PolicyMode(str, Enum):
    OFF = "off"
    APPROVAL = "approval"
    AUTO = "auto"


def canonicalize_cidr(value: str) -> str:
    """Validate one IPv4/IPv6 CIDR entry and return its canonical form."""

    if not isinstance(value, str):
        raise ValueError("Allowlist entries must be CIDR strings.")
    candidate = value.strip()
    if not candidate:
        raise ValueError("Allowlist entries must not be empty.")
    try:
        network = ipaddress.ip_network(candidate, strict=False)
    except ValueError as exc:
        raise ValueError(f"Allowlist entry is not a valid IPv4/IPv6 CIDR: {value!r}") from exc
    return str(network)


def canonicalize_allowlist(values: list[str]) -> list[str]:
    """Validate, canonicalize and deduplicate allowlist entries deterministically."""

    if not isinstance(values, list):
        raise ValueError("allowlist must be a list of CIDR strings.")
    canonical = [canonicalize_cidr(value) for value in values]
    unique = sorted(set(canonical), key=lambda item: (item.count(":"), item))
    return unique


def ensure_finite_numbers(value: Any) -> Any:
    """Reject NaN/Infinity recursively so JSON storage and responses stay valid."""

    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("JSON numbers must be finite")
        return value
    if isinstance(value, dict):
        for key, item in value.items():
            ensure_finite_numbers(key)
            ensure_finite_numbers(item)
        return value
    if isinstance(value, (list, tuple)):
        for item in value:
            ensure_finite_numbers(item)
        return value
    return value


class PolicySnapshot(BaseModel):
    """Current per-node policy returned to an authenticated agent."""

    model_config = ConfigDict(extra="forbid")

    mode: PolicyMode
    allowlist: list[str] = Field(default_factory=list)
    kill_switch: bool = False
    version: int = Field(ge=1)

    @field_validator("allowlist")
    @classmethod
    def _canonical_allowlist(cls, value: list[str]) -> list[str]:
        return canonicalize_allowlist(value)


class AgentRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    public_key: str = Field(min_length=40, max_length=64, description="Base64 Ed25519 public key")
    hostname: str = Field(min_length=1, max_length=255)
    platform: str = Field(min_length=1, max_length=100)
    agent_version: str = Field(min_length=1, max_length=50)


class AgentRegisterResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_id: UUID
    name: str
    key_fingerprint: str
    registered: bool
    already_registered: bool
    policy: PolicySnapshot


class HeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    agent_version: str = Field(min_length=1, max_length=50)
    hostname: str = Field(min_length=1, max_length=255)
    platform: str = Field(min_length=1, max_length=100)
    uptime_seconds: float = Field(ge=0)
    sent_at: datetime


class HeartbeatResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    server_time: datetime
    node_id: UUID
    name: str
    status: Literal["online"] = "online"
    heartbeat_interval_seconds: int = Field(ge=1, le=300)
    offline_after_seconds: int = Field(ge=1, le=3600)
    policy: PolicySnapshot


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "degraded"]
    service: str
    version: str
    time: datetime
    database: Literal["ok", "error"]
    database_backend: str


class FlowRecord(BaseModel):
    """Normalized, payload-free description of one bidirectional network flow.

    Forward is the direction of the first packet observed for the flow (the
    initiator). Counts are aggregates over all packets in both directions.

    TCP flag categories are deliberately non-overlapping:

    - ``syn_count``: SYN set, ACK not set
    - ``syn_ack_count``: SYN and ACK both set
    - ``ack_count``: ACK set, SYN not set
    - ``fin_count``/``rst_count``/``psh_count``/``urg_count``: flag set on any packet

    ``packet_rate`` and ``byte_rate`` use ``max(duration_seconds, 1.0)`` as the
    divisor so single-packet flows do not produce unbounded values.
    """

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    flow_id: str = Field(min_length=8, max_length=64)
    source_ip: str = Field(min_length=1, max_length=64)
    destination_ip: str = Field(min_length=1, max_length=64)
    source_port: int = Field(ge=0, le=65535)
    destination_port: int = Field(ge=0, le=65535)
    protocol: Literal["tcp", "udp"]
    start_time: datetime
    end_time: datetime
    duration_seconds: float = Field(ge=0)
    packet_count: int = Field(ge=1)
    forward_packet_count: int = Field(ge=0)
    reverse_packet_count: int = Field(ge=0)
    byte_count: int = Field(ge=1)
    forward_byte_count: int = Field(ge=0)
    reverse_byte_count: int = Field(ge=0)
    syn_count: int = Field(ge=0)
    syn_ack_count: int = Field(ge=0)
    ack_count: int = Field(ge=0)
    fin_count: int = Field(ge=0)
    rst_count: int = Field(ge=0)
    psh_count: int = Field(ge=0)
    urg_count: int = Field(ge=0)
    packet_rate: float = Field(ge=0)
    byte_rate: float = Field(ge=0)


# The single numeric feature vector definition used for ML training and
# inference. Order matters: training and inference both call
# ``flow_feature_vector`` which iterates this tuple in order.
ML_FEATURE_NAMES: tuple[str, ...] = (
    "duration_seconds",
    "packet_count",
    "forward_packet_count",
    "reverse_packet_count",
    "byte_count",
    "forward_byte_count",
    "reverse_byte_count",
    "source_port",
    "destination_port",
    "syn_count",
    "syn_ack_count",
    "ack_count",
    "fin_count",
    "rst_count",
    "psh_count",
    "packet_rate",
    "byte_rate",
)


class DetectionEngine(str, Enum):
    RULE = "rule"
    ML = "ml"


class DetectionSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DetectionReport(BaseModel):
    """Detection submitted by an agent (or produced by an engine).

    Rule-based detections are actionable detections. ML-only anomalies are
    always ``engine=ml``, ``severity=info`` and ``informational=True`` so later
    sharing/mitigation stages can exclude them from automatic action.
    """

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    detection_id: UUID
    engine: DetectionEngine
    rule_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_]*$")
    title: str = Field(min_length=1, max_length=200)
    explanation: str = Field(min_length=1, max_length=2000)
    severity: DetectionSeverity
    informational: bool
    source_ip: str = Field(min_length=1, max_length=64)
    destination_ip: str = Field(min_length=1, max_length=64)
    detected_at: datetime
    evidence: list[FlowRecord] = Field(min_length=1, max_length=50)
    details: dict[str, str | int | float | bool | None] = Field(default_factory=dict)

    @field_validator("details")
    @classmethod
    def _finite_details(cls, value: dict[str, Any]) -> dict[str, Any]:
        ensure_finite_numbers(value)
        return value

    @model_validator(mode="after")
    def _validate_engine_disposition(self) -> DetectionReport:
        if self.engine == DetectionEngine.ML:
            if self.rule_id != ML_ANOMALY_RULE_ID:
                raise ValueError(f"ML detections must use rule_id '{ML_ANOMALY_RULE_ID}'")
            if self.severity != DetectionSeverity.INFO:
                raise ValueError("ML-only anomalies must have severity 'info'")
            if not self.informational:
                raise ValueError("ML-only anomalies must be marked informational")
        else:
            if self.severity == DetectionSeverity.INFO:
                raise ValueError("Rule detections cannot use severity 'info'")
            if self.informational:
                raise ValueError("Rule detections cannot be marked informational")
        return self


class DetectionRecord(DetectionReport):
    """A persisted detection together with its originating node."""

    node_id: UUID
    node_name: str
    received_at: datetime


class DetectionIngestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    duplicate: bool
    detection: DetectionRecord


class ThreatReportPayload(BaseModel):
    """Unsigned actionable threat report derived from one rule detection.

    This is the canonical signed payload. It deliberately excludes packet
    payloads, credentials, node-supplied secrets and informational findings.
    ``threat_indicator`` is the source IP indicator canonicalized as an IP
    address. ML anomalies and informational severities are rejected here, and
    the backend additionally verifies the report against the persisted
    detection.
    """

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    schema_version: Literal[1] = THREAT_REPORT_SCHEMA_VERSION
    report_id: UUID
    detection_id: UUID
    origin_node_id: UUID
    origin_node_name: str = Field(
        min_length=2, max_length=32, pattern=r"^[a-z0-9][a-z0-9-]{1,31}$"
    )
    engine: Literal["rule"] = "rule"
    threat_indicator: str = Field(min_length=2, max_length=64)
    rule_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_]*$")
    title: str = Field(min_length=1, max_length=200)
    explanation: str = Field(min_length=1, max_length=2000)
    severity: DetectionSeverity
    detected_at: datetime
    evidence: list[FlowRecord] = Field(min_length=1, max_length=50)
    report_created_at: datetime

    @field_validator("threat_indicator")
    @classmethod
    def _canonicalize_threat_indicator(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError(
                "threat_indicator must be a valid IPv4 or IPv6 address"
            ) from exc

    @field_validator("detected_at", "report_created_at")
    @classmethod
    def _normalize_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def _validate_actionable(self) -> ThreatReportPayload:
        if self.rule_id == ML_ANOMALY_RULE_ID:
            raise ValueError("ML anomaly findings cannot be included in threat reports")
        if self.severity == DetectionSeverity.INFO:
            raise ValueError("Informational severity cannot be used in threat reports")
        return self


class SignedThreatReport(ThreatReportPayload):
    """A threat report payload together with its SHA-256 hash and signature."""

    payload_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature: str = Field(min_length=1, max_length=256)

    def unsigned_payload(self) -> ThreatReportPayload:
        return ThreatReportPayload.model_validate(
            {name: getattr(self, name) for name in ThreatReportPayload.model_fields}
        )


class ThreatReportRecord(SignedThreatReport):
    """A persisted, verified threat report returned by the backend."""

    received_at: datetime


class NodePublicIdentity(BaseModel):
    """Read-only public signing identity for one registered node."""

    model_config = ConfigDict(extra="forbid")

    node_id: UUID
    name: str
    public_key: str | None = None
    key_fingerprint: str | None = None
    registered: bool


class ThreatReportIngestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    duplicate: bool
    report: ThreatReportRecord
