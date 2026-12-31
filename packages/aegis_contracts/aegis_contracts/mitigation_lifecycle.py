"""Strict shared contracts for M7 mitigation lifecycle orchestration.

Every action remains a ``simulated_block_ip`` record.  Nothing in this module
authorizes a real firewall, OS, network or infrastructure change.  Backend
orchestration tracks an explicit lifecycle, attempts, retry metadata and
recovery state; only the owning agent performs the simulated local write.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aegis_contracts.mitigation import (
    MitigationActionType,
    MitigationDecisionOutcome,
)
from aegis_contracts.models import ensure_finite_numbers


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _canonical_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError("indicator must be a valid IPv4 or IPv6 address") from exc


class MitigationLifecycleState(str, Enum):
    REQUESTED = "requested"
    POLICY_VALIDATION = "policy_validation"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    READY = "ready"
    EXECUTING = "executing"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    RECOVERY_REQUIRED = "recovery_required"
    RECOVERED = "recovered"


class MitigationFailureClass(str, Enum):
    TRANSIENT = "transient"
    PERMANENT = "permanent"
    UNCERTAIN = "uncertain"


class MitigationAttemptStatus(str, Enum):
    CLAIMED = "claimed"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


class MitigationAttemptOutcome(str, Enum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


class MitigationRecoveryObservedState(str, Enum):
    SUCCEEDED = "succeeded"
    NOT_EXECUTED = "not_executed"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


class MitigationRecoveryDecision(str, Enum):
    CONFIRM_SUCCEEDED = "confirm_succeeded"
    REQUEUE = "requeue"
    MARK_FAILED = "mark_failed"
    CANCEL = "cancel"


# Explicit lifecycle transition graph.  Terminal states have no outgoing edges.
ALLOWED_TRANSITIONS: dict[MitigationLifecycleState, frozenset[MitigationLifecycleState]] = {
    MitigationLifecycleState.REQUESTED: frozenset(
        {
            MitigationLifecycleState.POLICY_VALIDATION,
            MitigationLifecycleState.CANCELLED,
            MitigationLifecycleState.FAILED,
        }
    ),
    MitigationLifecycleState.POLICY_VALIDATION: frozenset(
        {
            MitigationLifecycleState.AWAITING_APPROVAL,
            MitigationLifecycleState.APPROVED,
            MitigationLifecycleState.READY,
            MitigationLifecycleState.REJECTED,
            MitigationLifecycleState.CANCELLED,
            MitigationLifecycleState.FAILED,
        }
    ),
    MitigationLifecycleState.AWAITING_APPROVAL: frozenset(
        {
            MitigationLifecycleState.APPROVED,
            MitigationLifecycleState.REJECTED,
            MitigationLifecycleState.CANCELLED,
            MitigationLifecycleState.FAILED,
        }
    ),
    MitigationLifecycleState.APPROVED: frozenset(
        {
            MitigationLifecycleState.READY,
            MitigationLifecycleState.REJECTED,
            MitigationLifecycleState.CANCELLED,
            MitigationLifecycleState.FAILED,
        }
    ),
    MitigationLifecycleState.READY: frozenset(
        {
            MitigationLifecycleState.EXECUTING,
            MitigationLifecycleState.CANCELLED,
            MitigationLifecycleState.FAILED,
            MitigationLifecycleState.RECOVERY_REQUIRED,
        }
    ),
    MitigationLifecycleState.EXECUTING: frozenset(
        {
            MitigationLifecycleState.SUCCEEDED,
            MitigationLifecycleState.FAILED,
            MitigationLifecycleState.RECOVERY_REQUIRED,
        }
    ),
    MitigationLifecycleState.FAILED: frozenset(
        {
            MitigationLifecycleState.READY,
            MitigationLifecycleState.CANCELLED,
            MitigationLifecycleState.RECOVERY_REQUIRED,
        }
    ),
    MitigationLifecycleState.RECOVERY_REQUIRED: frozenset(
        {
            MitigationLifecycleState.RECOVERED,
            MitigationLifecycleState.READY,
            MitigationLifecycleState.FAILED,
            MitigationLifecycleState.CANCELLED,
        }
    ),
    MitigationLifecycleState.SUCCEEDED: frozenset(),
    MitigationLifecycleState.REJECTED: frozenset(),
    MitigationLifecycleState.CANCELLED: frozenset(),
    MitigationLifecycleState.RECOVERED: frozenset(),
}

TERMINAL_LIFECYCLE_STATES: frozenset[MitigationLifecycleState] = frozenset(
    {
        MitigationLifecycleState.SUCCEEDED,
        MitigationLifecycleState.REJECTED,
        MitigationLifecycleState.CANCELLED,
        MitigationLifecycleState.RECOVERED,
    }
)


def allowed_next_states(
    state: MitigationLifecycleState | str,
) -> frozenset[MitigationLifecycleState]:
    try:
        parsed = state if isinstance(state, MitigationLifecycleState) else MitigationLifecycleState(state)
    except ValueError:
        return frozenset()
    return ALLOWED_TRANSITIONS.get(parsed, frozenset())


def is_legal_transition(
    previous: MitigationLifecycleState | str | None,
    new: MitigationLifecycleState | str,
) -> bool:
    try:
        target = new if isinstance(new, MitigationLifecycleState) else MitigationLifecycleState(new)
    except ValueError:
        return False
    if previous is None:
        return target == MitigationLifecycleState.REQUESTED
    try:
        source = (
            previous
            if isinstance(previous, MitigationLifecycleState)
            else MitigationLifecycleState(previous)
        )
    except ValueError:
        return False
    return target in ALLOWED_TRANSITIONS.get(source, frozenset())


def validate_lifecycle_transition(
    previous: MitigationLifecycleState | str | None,
    new: MitigationLifecycleState | str,
) -> None:
    if not is_legal_transition(previous, new):
        raise ValueError(f"Illegal mitigation lifecycle transition: {previous!r} -> {new!r}")


class MitigationLifecycleTransitionRecord(BaseModel):
    """One timestamped, auditable lifecycle state change."""

    model_config = ConfigDict(extra="forbid")

    transition_id: UUID
    operation_id: UUID
    node_id: UUID
    previous_state: MitigationLifecycleState | None = None
    new_state: MitigationLifecycleState
    reason_code: str = Field(min_length=1, max_length=64)
    actor_type: str = Field(min_length=1, max_length=16)
    actor_id: str | None = Field(default=None, max_length=64)
    occurred_at: datetime
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("occurred_at")
    @classmethod
    def _normalize_occurred_at(cls, value: datetime) -> datetime:
        return _utc(value)


class MitigationRetryMetadata(BaseModel):
    """Persistent retry policy and scheduling state for one operation."""

    model_config = ConfigDict(extra="forbid")

    attempt_count: int = Field(ge=0)
    max_attempts: int = Field(ge=1)
    retry_eligible: bool = False
    next_retry_at: datetime | None = None
    backoff_seconds: int | None = Field(default=None, ge=0)
    last_failure_class: MitigationFailureClass | None = None
    last_failure_code: str | None = Field(default=None, max_length=64)

    @field_validator("next_retry_at")
    @classmethod
    def _normalize_next_retry(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _utc(value)


class MitigationOperationCreate(BaseModel):
    """Agent request to register a locally validated mitigation action."""

    model_config = ConfigDict(extra="forbid")

    action_id: UUID
    decision_id: UUID
    report_id: UUID
    threat_indicator: str
    action_type: MitigationActionType = MitigationActionType.SIMULATED_BLOCK_IP
    policy_version: int = Field(ge=1)
    decision_outcome: MitigationDecisionOutcome

    @field_validator("threat_indicator")
    @classmethod
    def _canonical_indicator(cls, value: str) -> str:
        return _canonical_ip(value)

    @model_validator(mode="after")
    def _require_actionable_outcome(self) -> MitigationOperationCreate:
        if self.decision_outcome == MitigationDecisionOutcome.NO_ACTION:
            raise ValueError("NO_ACTION decisions must not create mitigation operations")
        return self


class MitigationOperationRecord(BaseModel):
    """Central orchestration state for one per-agent simulated action."""

    model_config = ConfigDict(extra="forbid")

    action_id: UUID
    node_id: UUID
    node_name: str
    decision_id: UUID
    report_id: UUID
    threat_indicator: str
    action_type: MitigationActionType = MitigationActionType.SIMULATED_BLOCK_IP
    policy_version: int = Field(ge=1)
    decision_outcome: MitigationDecisionOutcome
    approval_required: bool
    state: MitigationLifecycleState
    result_outcome: MitigationAttemptOutcome | None = None
    current_attempt_id: UUID | None = None
    current_attempt_number: int | None = Field(default=None, ge=1)
    retry: MitigationRetryMetadata
    observed_state: MitigationRecoveryObservedState | None = None
    observed_attempt_id: UUID | None = None
    observed_block_id: UUID | None = None
    observed_at: datetime | None = None
    observed_details: dict[str, Any] = Field(default_factory=dict)
    requested_at: datetime
    updated_at: datetime
    execution_started_at: datetime | None = None
    terminal_at: datetime | None = None

    @field_validator("threat_indicator")
    @classmethod
    def _canonical_indicator(cls, value: str) -> str:
        return _canonical_ip(value)

    @field_validator(
        "observed_at",
        "requested_at",
        "updated_at",
        "execution_started_at",
        "terminal_at",
    )
    @classmethod
    def _normalize_timestamps(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _utc(value)


class MitigationAttemptRecord(BaseModel):
    """One durable execution attempt for an operation."""

    model_config = ConfigDict(extra="forbid")

    attempt_id: UUID
    operation_id: UUID
    node_id: UUID
    attempt_number: int = Field(ge=1)
    status: MitigationAttemptStatus
    claimed_at: datetime
    finished_at: datetime | None = None
    reported_at: datetime | None = None
    failure_class: MitigationFailureClass | None = None
    failure_code: str | None = Field(default=None, max_length=64)
    block_id: UUID | None = None
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("claimed_at", "finished_at", "reported_at")
    @classmethod
    def _normalize_timestamps(cls, value: datetime | None) -> datetime | None:
        return None if value is None else _utc(value)


class MitigationOperationIngestResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    duplicate: bool
    operation: MitigationOperationRecord


class MitigationOperationDetail(MitigationOperationRecord):
    """Operation record plus attempts, lifecycle audit history and permitted moves."""

    attempts: list[MitigationAttemptRecord] = Field(default_factory=list)
    transitions: list[MitigationLifecycleTransitionRecord] = Field(default_factory=list)
    permitted_recovery_actions: list[MitigationRecoveryDecision] = Field(default_factory=list)


class OperationClaimRequest(BaseModel):
    """Agent claim of the single active execution attempt for an operation."""

    model_config = ConfigDict(extra="forbid")

    attempt_id: UUID
    policy_version: int = Field(ge=1)


class OperationClaimResponse(BaseModel):
    """Claim decision.  A granted claim is permission, never success proof."""

    model_config = ConfigDict(extra="forbid")

    claim_granted: bool
    reason_code: str = Field(min_length=1, max_length=64)
    operation: MitigationOperationRecord
    attempt: MitigationAttemptRecord | None = None


class AttemptResultRequest(BaseModel):
    """Explicit outcome report from the owning agent for its active attempt."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    outcome: MitigationAttemptOutcome
    failure_class: MitigationFailureClass | None = None
    failure_code: str | None = Field(
        default=None, max_length=64, pattern=r"^[a-z][a-z0-9_.-]*$"
    )
    block_id: UUID | None = None
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("details")
    @classmethod
    def _finite_details(cls, value: dict[str, Any]) -> dict[str, Any]:
        ensure_finite_numbers(value)
        return value

    @model_validator(mode="after")
    def _validate_outcome_fields(self) -> AttemptResultRequest:
        if self.outcome == MitigationAttemptOutcome.SUCCEEDED:
            if self.failure_class is not None or self.failure_code is not None:
                raise ValueError("succeeded results must not carry failure metadata")
            if self.block_id is None:
                raise ValueError("succeeded results require the simulated block_id")
        elif self.outcome == MitigationAttemptOutcome.FAILED:
            if self.failure_class not in (
                MitigationFailureClass.TRANSIENT,
                MitigationFailureClass.PERMANENT,
            ):
                raise ValueError("failed results require transient or permanent failure_class")
            if not self.failure_code:
                raise ValueError("failed results require a failure_code")
            if self.block_id is not None:
                raise ValueError("failed results must not carry a block_id")
        else:  # UNCERTAIN
            if self.block_id is not None:
                raise ValueError("uncertain results must not carry a block_id")
            if self.failure_class not in (None, MitigationFailureClass.UNCERTAIN):
                raise ValueError("uncertain results may only use the uncertain failure_class")
        return self


class AttemptResultResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    duplicate: bool
    operation: MitigationOperationRecord
    attempt: MitigationAttemptRecord


class OperationReconcileRequest(BaseModel):
    """Agent observation used to reconcile an interrupted/uncertain attempt."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    attempt_id: UUID
    observed_state: MitigationRecoveryObservedState
    block_id: UUID | None = None
    failure_class: MitigationFailureClass | None = None
    failure_code: str | None = Field(
        default=None, max_length=64, pattern=r"^[a-z][a-z0-9_.-]*$"
    )
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("details")
    @classmethod
    def _finite_details(cls, value: dict[str, Any]) -> dict[str, Any]:
        ensure_finite_numbers(value)
        return value

    @model_validator(mode="after")
    def _validate_observation(self) -> OperationReconcileRequest:
        if self.observed_state == MitigationRecoveryObservedState.SUCCEEDED:
            if self.block_id is None:
                raise ValueError("observed succeeded requires a local simulated block_id")
        elif self.block_id is not None:
            raise ValueError("only observed succeeded may carry a block_id")
        if self.observed_state == MitigationRecoveryObservedState.FAILED:
            if self.failure_class not in (
                MitigationFailureClass.TRANSIENT,
                MitigationFailureClass.PERMANENT,
            ):
                raise ValueError("observed failed requires transient or permanent failure_class")
            if not self.failure_code:
                raise ValueError("observed failed requires a failure_code")
        return self


class OperationReconcileResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    duplicate: bool
    operation: MitigationOperationRecord


class OperationReasonRequest(BaseModel):
    """Operator cancellation or retry reason."""

    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)


class RecoveryDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: MitigationRecoveryDecision
    reason: str | None = Field(default=None, max_length=500)


class OperationMutationResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    duplicate: bool
    operation: MitigationOperationRecord
