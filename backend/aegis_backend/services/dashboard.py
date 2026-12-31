"""Read-only M8 dashboard aggregation services.

All values are derived from existing backend tables.  This module does not
evaluate policies, mutate state or expose credentials.  Unsupported/absent
metrics are returned explicitly as unavailable rather than as fabricated zeroes.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from uuid import UUID

from sqlalchemy import Text, and_, cast, false, func, not_, or_, select
from sqlalchemy.orm import Session

from aegis_backend.config import Settings
from aegis_backend.errors import APIError
from aegis_backend.models import (
    Detection,
    Event,
    MitigationApproval,
    MitigationAuditEvent,
    MitigationOperation,
    MitigationOperationAttempt,
    Node,
    ThreatReport,
)
from aegis_backend.services.mitigation import list_mitigation_events
from aegis_backend.services.nodes import node_status, policy_snapshot
from aegis_backend.services.orchestration import (
    list_operation_records,
    operation_record,
    permitted_recovery_actions,
)
from aegis_backend.services.threat_reports import threat_report_record
from aegis_backend.time_utils import as_utc, utcnow
from aegis_contracts import (
    ApprovalRecord,
    ApprovalStatus,
    DashboardActivityEvent,
    DashboardActivityList,
    DashboardAgentAvailability,
    DashboardAgentDetail,
    DashboardAgentHealth,
    DashboardAgentList,
    DashboardAgentRecord,
    DashboardAgentStatus,
    DashboardAlert,
    DashboardAnalyticsResponse,
    DashboardApprovalList,
    DashboardAvailability,
    DashboardCategory,
    DashboardCommunicationStatus,
    DashboardMetric,
    DashboardMitigationAnalytics,
    DashboardOperationList,
    DashboardOperationRecord,
    DashboardOverviewResponse,
    DashboardPageMeta,
    DashboardPolicyAnalytics,
    DashboardPolicyMonitoring,
    DashboardPolicyNode,
    DashboardRecoveryAnalytics,
    DashboardSeverityAnalytics,
    DashboardSummary,
    DashboardThreatReportList,
    DashboardThreatReportRecord,
    DashboardTimeBucket,
    DetectionSeverity,
    MitigationLifecycleState,
    MitigationRecoveryDecision,
    PolicyMode,
    PolicySnapshot,
    canonical_threat_payload_bytes,
    decode_public_key,
    verify_bytes,
)

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_THREAT_SEVERITIES = ("critical", "high", "medium", "low")


def _contains_pattern(term: str) -> str:
    """Build a literal, case-insensitive substring LIKE pattern.

    User-supplied ``%``, ``_`` and the escape character are escaped so that
    search input is matched literally instead of acting as a wildcard.
    """

    escaped = (
        term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    )
    return f"%{escaped}%"


_SENSITIVE_KEY_FRAGMENTS = (
    "api_key",
    "apikey",
    "authorization",
    "credential",
    "password",
    "private_key",
    "secret",
    "token",
)

_ACTIVITY_LABELS: dict[str, str] = {
    "node.seeded": "Agent seeded",
    "node.registered": "Agent registered",
    "node.seed_rotated": "Agent seed rotated",
    "node.policy_updated": "Agent policy updated",
    "node.kill_switch_enabled": "Kill switch enabled",
    "node.kill_switch_disabled": "Kill switch disabled",
    "detection.recorded": "Detection recorded",
    "threat_report.recorded": "Signed threat report recorded",
    "mitigation.approval_requested": "Approval requested",
    "mitigation.approval_pending": "Approval pending",
    "mitigation.approval_approved": "Approval approved",
    "mitigation.approval_rejected": "Approval rejected",
    "mitigation.audit_event": "Agent audit event",
    "mitigation.lifecycle_transition": "Mitigation lifecycle transition",
    "mitigation.operation_claimed": "Execution attempt claimed",
    "mitigation.operation_succeeded": "Mitigation operation succeeded",
    "mitigation.operation_failed": "Mitigation operation failed",
    "mitigation.operation_cancelled": "Mitigation operation cancelled",
    "mitigation.operation_retry_requested": "Mitigation retry requested",
    "mitigation.operation_observed": "Recovery observation recorded",
    "mitigation.recovery_decision": "Recovery decision recorded",
}

_UNAVAILABLE_SOURCES: tuple[DashboardAvailability, ...] = (
    DashboardAvailability(
        source="rejected_threat_reports",
        available=False,
        reason=(
            "Rejected report submissions are rejected at the API boundary and are "
            "not persisted by the backend; only cryptographically verified reports "
            "are stored."
        ),
    ),
    DashboardAvailability(
        source="shared_report_delivery_receipts",
        available=False,
        reason=(
            "Intelligence sharing is pull-based; receivers do not upload read receipts, "
            "so per-receiver delivery confirmation is not available."
        ),
    ),
    DashboardAvailability(
        source="central_policy_no_action_decisions",
        available=False,
        reason=(
            "NO_ACTION policy decisions remain local to agents. The backend "
            "centralizes actionable operations, approvals and uploaded audit events."
        ),
    ),
    DashboardAvailability(
        source="historical_disconnect_events",
        available=False,
        reason=(
            "Disconnection is inferred from heartbeat freshness. The timeline includes "
            "a derived current offline marker, not persisted historical disconnect rows."
        ),
    ),
)


def _sanitize(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for raw_key, raw_value in value.items():
            key = str(raw_key)
            lowered = key.lower()
            if any(fragment in lowered for fragment in _SENSITIVE_KEY_FRAGMENTS):
                cleaned[key] = "[REDACTED]"
            else:
                cleaned[key] = _sanitize(raw_value)
        return cleaned
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    return value


def _count(session: Session, statement) -> int:
    return int(session.scalar(statement) or 0)


def _node_status_map(nodes: Iterable[Node], settings: Settings, now: datetime) -> dict[UUID, str]:
    return {node.id: node_status(node, settings.offline_after_seconds, now=now) for node in nodes}


def _agent_status_counts(nodes: Iterable[Node], settings: Settings, now: datetime) -> dict[str, int]:
    counts = {status.value: 0 for status in DashboardAgentStatus}
    for status in _node_status_map(nodes, settings, now).values():
        counts[status] = counts.get(status, 0) + 1
    return counts


def _communication_status(status: str) -> DashboardCommunicationStatus:
    if status == DashboardAgentStatus.ONLINE.value:
        return DashboardCommunicationStatus.CONNECTED
    if status == DashboardAgentStatus.OFFLINE.value:
        return DashboardCommunicationStatus.DISCONNECTED
    if status == DashboardAgentStatus.REVOKED.value:
        return DashboardCommunicationStatus.REVOKED
    return DashboardCommunicationStatus.NEVER_CONNECTED


def _agent_health(status: str) -> DashboardAgentHealth:
    if status == DashboardAgentStatus.ONLINE.value:
        return DashboardAgentHealth.HEALTHY
    if status == DashboardAgentStatus.OFFLINE.value:
        return DashboardAgentHealth.STALE
    if status == DashboardAgentStatus.REVOKED.value:
        return DashboardAgentHealth.REVOKED
    return DashboardAgentHealth.UNREGISTERED


def _heartbeat_age(node: Node, now: datetime) -> float | None:
    if node.last_heartbeat_at is None:
        return None
    return max(0.0, (as_utc(now) - as_utc(node.last_heartbeat_at)).total_seconds())


def _agent_counts(session: Session, node_ids: list[UUID]) -> dict[UUID, dict[str, Any]]:
    counts: dict[UUID, dict[str, Any]] = {
        node_id: {
            "events": 0,
            "detections": 0,
            "reports": 0,
            "operations": 0,
            "pending_approvals": 0,
            "last_activity": None,
        }
        for node_id in node_ids
    }
    if not node_ids:
        return counts
    id_strings = [str(node_id) for node_id in node_ids]
    for actor_id, count in session.execute(
        select(Event.actor_id, func.count())
        .where(Event.actor_id.in_(id_strings))
        .group_by(Event.actor_id)
    ).all():
        try:
            node_id = UUID(str(actor_id))
        except ValueError:
            continue
        if node_id in counts:
            counts[node_id]["events"] = int(count)
    for node_id, count in session.execute(
        select(Event.actor_id, func.max(Event.occurred_at))
        .where(Event.actor_id.in_(id_strings))
        .group_by(Event.actor_id)
    ).all():
        try:
            parsed = UUID(str(node_id))
        except ValueError:
            continue
        if parsed in counts and count is not None:
            counts[parsed]["last_activity"] = as_utc(count)
    for node_id, count in session.execute(
        select(Detection.node_id, func.count())
        .where(Detection.node_id.in_(node_ids))
        .group_by(Detection.node_id)
    ).all():
        counts[node_id]["detections"] = int(count)
    for node_id, count in session.execute(
        select(ThreatReport.node_id, func.count())
        .where(ThreatReport.node_id.in_(node_ids))
        .group_by(ThreatReport.node_id)
    ).all():
        counts[node_id]["reports"] = int(count)
    for node_id, count in session.execute(
        select(MitigationOperation.node_id, func.count())
        .where(MitigationOperation.node_id.in_(node_ids))
        .group_by(MitigationOperation.node_id)
    ).all():
        counts[node_id]["operations"] = int(count)
    for node_id, count in session.execute(
        select(MitigationApproval.node_id, func.count())
        .where(
            MitigationApproval.node_id.in_(node_ids),
            MitigationApproval.status == ApprovalStatus.PENDING.value,
        )
        .group_by(MitigationApproval.node_id)
    ).all():
        counts[node_id]["pending_approvals"] = int(count)
    return counts


def _agent_record(
    node: Node,
    status: str,
    counts: dict[str, Any],
    settings: Settings,
    now: datetime,
) -> DashboardAgentRecord:
    last_activity = counts.get("last_activity")
    for candidate in (node.last_heartbeat_at, node.last_seen_at, node.registered_at):
        if candidate is not None and (last_activity is None or as_utc(candidate) > last_activity):
            last_activity = as_utc(candidate)
    raw_uptime = (node.runtime_info or {}).get("uptime_seconds")
    uptime: float | None = None
    if isinstance(raw_uptime, (int, float)) and raw_uptime >= 0:
        uptime = float(raw_uptime)
    return DashboardAgentRecord(
        node_id=node.id,
        name=node.name,
        status=DashboardAgentStatus(status),
        health=_agent_health(status),
        communication_status=_communication_status(status),
        registered=node.public_key is not None and node.registered_at is not None,
        hostname=node.hostname,
        platform=node.platform,
        agent_version=node.agent_version,
        key_fingerprint=node.key_fingerprint,
        policy_mode=PolicyMode(node.mode),
        allowlist=list(node.allowlist_json or []),
        kill_switch=bool(node.kill_switch),
        policy_version=int(node.policy_version),
        registered_at=node.registered_at,
        created_at=node.created_at,
        last_seen_at=node.last_seen_at,
        last_heartbeat_at=node.last_heartbeat_at,
        heartbeat_age_seconds=_heartbeat_age(node, now),
        uptime_seconds=uptime,
        events_count=int(counts.get("events", 0)),
        detections_count=int(counts.get("detections", 0)),
        threat_reports_count=int(counts.get("reports", 0)),
        operations_count=int(counts.get("operations", 0)),
        pending_approvals_count=int(counts.get("pending_approvals", 0)),
        last_activity_at=last_activity,
    )


def _operation_dashboard_record(session: Session, op: MitigationOperation) -> DashboardOperationRecord:
    record = operation_record(session, op)
    return DashboardOperationRecord(
        **record.model_dump(),
        permitted_recovery_actions=permitted_recovery_actions(op),
    )


def _event_category(action: str, details: dict[str, Any]) -> DashboardCategory:
    source_action = details.get("source_action")
    new_state = details.get("new_state")
    if action in {
        "node.policy_updated",
        "node.kill_switch_enabled",
        "node.kill_switch_disabled",
    }:
        return DashboardCategory.POLICY
    if action == "mitigation.audit_event" and source_action in {
        "policy.updated",
        "action.execution_blocked",
    }:
        return DashboardCategory.POLICY
    if action.startswith("node."):
        return DashboardCategory.AGENTS
    if action == "detection.recorded":
        return DashboardCategory.THREATS
    if action == "threat_report.recorded":
        return DashboardCategory.INTELLIGENCE
    if action == "mitigation.recovery_decision":
        return DashboardCategory.RECOVERY
    if action == "mitigation.lifecycle_transition" and new_state in {
        MitigationLifecycleState.RECOVERY_REQUIRED.value,
        MitigationLifecycleState.RECOVERED.value,
    }:
        return DashboardCategory.RECOVERY
    if action.startswith("mitigation.approval"):
        return DashboardCategory.APPROVALS
    if action == "mitigation.audit_event" and isinstance(source_action, str):
        if source_action.startswith("approval."):
            return DashboardCategory.APPROVALS
        if source_action.startswith("operation."):
            return (
                DashboardCategory.RECOVERY
                if source_action in {"operation.requeued", "operation.recovered"}
                else DashboardCategory.MITIGATION
            )
    if action.startswith("mitigation."):
        return DashboardCategory.MITIGATION
    return DashboardCategory.SYSTEM


def _category_condition(category: DashboardCategory):
    policy_actions = [
        "node.policy_updated",
        "node.kill_switch_enabled",
        "node.kill_switch_disabled",
    ]
    audit = Event.action == "mitigation.audit_event"
    source = Event.details["source_action"].as_string()
    if category == DashboardCategory.AGENTS:
        return and_(
            Event.action.like("node.%"),
            not_(Event.action.in_(policy_actions)),
        )
    if category == DashboardCategory.THREATS:
        return Event.action == "detection.recorded"
    if category == DashboardCategory.INTELLIGENCE:
        return Event.action == "threat_report.recorded"
    if category == DashboardCategory.POLICY:
        return or_(
            Event.action.in_(policy_actions),
            and_(audit, source.in_(["policy.updated", "action.execution_blocked"])),
        )
    if category == DashboardCategory.APPROVALS:
        return or_(
            Event.action.like("mitigation.approval%"),
            and_(audit, source.like("approval.%")),
        )
    if category == DashboardCategory.RECOVERY:
        return or_(
            Event.action == "mitigation.recovery_decision",
            and_(
                Event.action == "mitigation.lifecycle_transition",
                Event.details["new_state"].as_string().in_(["recovery_required", "recovered"]),
            ),
            and_(audit, source.in_(["operation.requeued", "operation.recovered"])),
        )
    if category == DashboardCategory.MITIGATION:
        return and_(
            Event.action.like("mitigation.%"),
            not_(
                or_(
                    Event.action.like("mitigation.approval%"),
                    Event.action == "mitigation.recovery_decision",
                    and_(
                        Event.action == "mitigation.lifecycle_transition",
                        Event.details["new_state"].as_string().in_(["recovery_required", "recovered"]),
                    ),
                    and_(
                        audit,
                        or_(
                            source.in_(["policy.updated", "action.execution_blocked"]),
                            source.like("approval.%"),
                            source.in_(["operation.requeued", "operation.recovered"]),
                        ),
                    ),
                )
            ),
        )
    prior = [
        _category_condition(item)
        for item in (
            DashboardCategory.POLICY,
            DashboardCategory.AGENTS,
            DashboardCategory.THREATS,
            DashboardCategory.INTELLIGENCE,
            DashboardCategory.RECOVERY,
            DashboardCategory.APPROVALS,
            DashboardCategory.MITIGATION,
        )
    ]
    return not_(or_(*prior))


def _event_summary(
    action: str,
    category: DashboardCategory,
    node_name: str | None,
    details: dict[str, Any],
) -> str:
    source_action = details.get("source_action")
    if action == "mitigation.audit_event" and isinstance(source_action, str):
        label = f"Agent audit: {source_action}"
    elif action == "mitigation.lifecycle_transition":
        previous_state = details.get("previous_state")
        new_state = details.get("new_state")
        label = f"Mitigation lifecycle {previous_state or 'new'} -> {new_state or 'unknown'}"
    else:
        label = _ACTIVITY_LABELS.get(action, action)
    if node_name:
        return f"{label} ({node_name})"
    return label


def _event_to_activity(
    event: Event,
    nodes_by_id: dict[str, Node],
) -> DashboardActivityEvent:
    raw_details = dict(event.details or {})
    details = _sanitize(raw_details)
    source_action = raw_details.get("source_action")
    if not isinstance(source_action, str):
        source_action = None
    node_name = raw_details.get("node_name")
    if not isinstance(node_name, str):
        actor_node = nodes_by_id.get(str(event.actor_id))
        if actor_node is not None:
            node_name = actor_node.name
        elif event.entity_type == "node":
            entity_node = nodes_by_id.get(str(event.entity_id))
            if entity_node is not None:
                node_name = entity_node.name
    category = _event_category(event.action, raw_details)
    return DashboardActivityEvent(
        event_id=str(event.id),
        occurred_at=as_utc(event.occurred_at),
        category=category,
        action=event.action,
        source_action=source_action,
        actor_type=event.actor_type,
        actor_id=event.actor_id,
        entity_type=event.entity_type,
        entity_id=event.entity_id,
        node_name=node_name,
        summary=_event_summary(event.action, category, node_name, raw_details),
        details=details,
        derived=False,
    )


def _derived_offline_events(
    nodes: list[Node],
    settings: Settings,
    now: datetime,
    *,
    node_filter: str | None,
    action_filter: str | None,
    search: str | None,
    occurred_from: datetime | None,
    occurred_to: datetime | None,
) -> list[DashboardActivityEvent]:
    derived: list[DashboardActivityEvent] = []
    for node in nodes:
        status = node_status(node, settings.offline_after_seconds, now=now)
        if status != DashboardAgentStatus.OFFLINE.value:
            continue
        baseline = node.last_heartbeat_at or node.registered_at
        if baseline is None:
            continue
        if node_filter and node.name != node_filter:
            continue
        if action_filter and action_filter != "node.disconnected":
            continue
        occurred_at = as_utc(baseline) + timedelta(
            seconds=settings.offline_after_seconds
        )
        if occurred_from is not None and occurred_at < occurred_from:
            continue
        if occurred_to is not None and occurred_at > occurred_to:
            continue
        if node.last_heartbeat_at is not None:
            summary = (
                f"Agent offline (inferred): no heartbeat within "
                f"{settings.offline_after_seconds}s ({node.name})"
            )
        else:
            summary = (
                f"Agent offline (inferred): registered without a heartbeat "
                f"({node.name})"
            )
        if search and search.lower() not in f"{summary} {node.name} node.disconnected".lower():
            continue
        derived.append(
            DashboardActivityEvent(
                event_id=f"derived:offline:{node.id}",
                occurred_at=occurred_at,
                category=DashboardCategory.AGENTS,
                action="node.disconnected",
                source_action=None,
                actor_type="system",
                actor_id=str(node.id),
                entity_type="node",
                entity_id=str(node.id),
                node_name=node.name,
                summary=summary,
                details=_sanitize(
                    {
                        "node_name": node.name,
                        "last_heartbeat_at": (
                            as_utc(node.last_heartbeat_at).isoformat()
                            if node.last_heartbeat_at is not None
                            else None
                        ),
                        "registered_at": (
                            as_utc(node.registered_at).isoformat()
                            if node.registered_at is not None
                            else None
                        ),
                        "offline_after_seconds": settings.offline_after_seconds,
                        "inferred": True,
                    }
                ),
                derived=True,
            )
        )
    return derived


def list_activity_events(
    session: Session,
    settings: Settings,
    *,
    category: DashboardCategory | None = None,
    node_name: str | None = None,
    action: str | None = None,
    actor_type: str | None = None,
    search: str | None = None,
    occurred_from: datetime | None = None,
    occurred_to: datetime | None = None,
    limit: int = 50,
    offset: int = 0,
    now: datetime | None = None,
) -> DashboardActivityList:
    reference = utcnow() if now is None else now
    nodes = list(session.scalars(select(Node).order_by(Node.name.asc())))
    nodes_by_id = {str(node.id): node for node in nodes}
    nodes_by_name = {node.name: node for node in nodes}
    bounded_limit = max(1, min(limit, 200))
    bounded_offset = max(0, offset)
    from_utc = as_utc(occurred_from) if occurred_from is not None else None
    to_utc = as_utc(occurred_to) if occurred_to is not None else None

    # Base filters apply to every facet count as well as the page query.
    base_conditions: list[Any] = []
    impossible = False
    if node_name:
        node = nodes_by_name.get(node_name)
        if node is None:
            impossible = True
        else:
            base_conditions.append(
                or_(
                    Event.actor_id == str(node.id),
                    Event.details["node_name"].as_string() == node.name,
                    Event.details["node_id"].as_string() == str(node.id),
                )
            )
    if action:
        base_conditions.append(Event.action == action)
    if actor_type:
        base_conditions.append(Event.actor_type == actor_type)
    if from_utc is not None:
        base_conditions.append(Event.occurred_at >= from_utc)
    if to_utc is not None:
        base_conditions.append(Event.occurred_at <= to_utc)
    if search and search.strip():
        pattern = _contains_pattern(search.strip())
        base_conditions.append(
            or_(
                Event.action.ilike(pattern, escape="\\"),
                Event.entity_type.ilike(pattern, escape="\\"),
                Event.entity_id.ilike(pattern, escape="\\"),
                Event.actor_id.ilike(pattern, escape="\\"),
                cast(Event.details, Text).ilike(pattern, escape="\\"),
            )
        )
    if impossible:
        base_conditions = [false()]

    # Offline markers are inferred from heartbeat freshness. They match the
    # agent/offline filters, including action=node.disconnected or search terms.
    derived_all = _derived_offline_events(
        nodes,
        settings,
        reference,
        node_filter=node_name,
        action_filter=action,
        search=search,
        occurred_from=from_utc,
        occurred_to=to_utc,
    )

    page_conditions = list(base_conditions)
    if category is not None:
        page_conditions.append(_category_condition(category))
    if actor_type and actor_type != "system":
        derived_all = []
    derived_visible = (
        derived_all
        if category in (None, DashboardCategory.AGENTS) and not impossible
        else []
    )

    base_query = select(Event)
    count_query = select(func.count()).select_from(Event)
    for condition in page_conditions:
        base_query = base_query.where(condition)
        count_query = count_query.where(condition)
    event_total = _count(session, count_query)

    if derived_visible:
        event_limit = bounded_offset + bounded_limit
        rows = list(
            session.scalars(
                base_query.order_by(Event.occurred_at.desc(), Event.id.desc()).limit(
                    event_limit
                )
            )
        )
        items = [_event_to_activity(row, nodes_by_id) for row in rows] + derived_visible
        items.sort(
            key=lambda item: (item.occurred_at, item.event_id),
            reverse=True,
        )
        paged = items[bounded_offset : bounded_offset + bounded_limit]
        total = event_total + len(derived_visible)
    else:
        rows = list(
            session.scalars(
                base_query.order_by(Event.occurred_at.desc(), Event.id.desc())
                .offset(bounded_offset)
                .limit(bounded_limit)
            )
        )
        paged = [_event_to_activity(row, nodes_by_id) for row in rows]
        total = event_total

    derived_facet_matches = [
        item for item in derived_all if category is None or category == DashboardCategory.AGENTS
    ]
    category_counts: dict[str, int] = {}
    for item in DashboardCategory:
        facet_conditions = [*base_conditions, _category_condition(item)]
        query = select(func.count()).select_from(Event)
        for condition in facet_conditions:
            query = query.where(condition)
        count = _count(session, query)
        if item == DashboardCategory.AGENTS and derived_facet_matches and not impossible:
            count += len(derived_all)
        category_counts[item.value] = count

    return DashboardActivityList(
        generated_at=reference,
        items=paged,
        page=DashboardPageMeta(
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            has_more=bounded_offset + len(paged) < total,
        ),
        category_counts=category_counts,
    )


def list_agents(
    session: Session,
    settings: Settings,
    *,
    status: DashboardAgentStatus | str | None = None,
    search: str | None = None,
    sort: str = "name",
    limit: int = 50,
    offset: int = 0,
) -> DashboardAgentList:
    now = utcnow()
    bounded_limit = max(1, min(limit, 200))
    bounded_offset = max(0, offset)
    nodes = list(session.scalars(select(Node).order_by(Node.name.asc())))
    status_map = _node_status_map(nodes, settings, now)
    status_counts = _agent_status_counts(nodes, settings, now)
    target_status = DashboardAgentStatus(status).value if status is not None else None
    needle = search.strip().lower() if search else None
    filtered: list[Node] = []
    for node in nodes:
        if target_status is not None and status_map[node.id] != target_status:
            continue
        if needle:
            haystack = " ".join(
                str(value or "")
                for value in (
                    node.name,
                    node.hostname,
                    node.platform,
                    node.agent_version,
                    node.key_fingerprint,
                )
            ).lower()
            if needle not in haystack:
                continue
        filtered.append(node)
    if sort == "status":
        filtered.sort(key=lambda node: (status_map[node.id], node.name))
    elif sort == "last_heartbeat":
        filtered.sort(
            key=lambda node: (
                as_utc(node.last_heartbeat_at).timestamp()
                if node.last_heartbeat_at
                else float("-inf"),
                node.name,
            ),
            reverse=True,
        )
    elif sort == "registered":
        filtered.sort(
            key=lambda node: (
                as_utc(node.registered_at).timestamp() if node.registered_at else float("-inf"),
                node.name,
            ),
            reverse=True,
        )
    else:
        filtered.sort(key=lambda node: node.name)
    total = len(filtered)
    page_nodes = filtered[bounded_offset : bounded_offset + bounded_limit]
    counts = _agent_counts(session, [node.id for node in page_nodes])
    items = [
        _agent_record(node, status_map[node.id], counts[node.id], settings, now)
        for node in page_nodes
    ]
    return DashboardAgentList(
        generated_at=now,
        items=items,
        page=DashboardPageMeta(
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            has_more=bounded_offset + len(items) < total,
        ),
        status_counts=status_counts,
    )


def agent_detail(
    session: Session,
    settings: Settings,
    name: str,
) -> DashboardAgentDetail:
    now = utcnow()
    node = session.scalar(select(Node).where(Node.name == name))
    if node is None:
        raise APIError(404, "node_not_found", "The requested node was not found.")
    status = node_status(node, settings.offline_after_seconds, now=now)
    counts = _agent_counts(session, [node.id])[node.id]
    record = _agent_record(node, status, counts, settings, now)
    recent_activity = list_activity_events(
        session,
        settings,
        node_name=node.name,
        limit=10,
        offset=0,
        now=now,
    ).items
    operation_rows = list(
        session.scalars(
            select(MitigationOperation)
            .where(MitigationOperation.node_id == node.id)
            .order_by(
                MitigationOperation.requested_at.desc(),
                MitigationOperation.action_id.desc(),
            )
            .limit(10)
        )
    )
    return DashboardAgentDetail(
        agent=record,
        policy=policy_snapshot(node),
        recent_activity=recent_activity,
        recent_operations=[_operation_dashboard_record(session, op) for op in operation_rows],
    )


def _report_signature_verified(row: ThreatReport, public_key: str | None) -> bool:
    if not public_key:
        return False
    try:
        record = threat_report_record(row)
        canonical = canonical_threat_payload_bytes(record)
        expected_hash = hashlib.sha256(canonical).hexdigest()
        if not hmac.compare_digest(record.payload_sha256, expected_hash):
            return False
        decoded = decode_public_key(public_key)
        return verify_bytes(decoded, canonical, record.signature)
    except (TypeError, ValueError):
        return False


def _verified_report_count(session: Session) -> int:
    """Count reports whose persisted payload still verifies live.

    Persisted rows are verified at ingest, but signatures are rechecked here so
    aggregate dashboard counts stay consistent with list/detail views if the
    database is modified after ingestion.
    """

    rows = session.execute(
        select(ThreatReport, Node.public_key).join(Node, Node.id == ThreatReport.node_id)
    ).all()
    return sum(1 for row, public_key in rows if _report_signature_verified(row, public_key))


def _dashboard_threat_report_record(
    row: ThreatReport,
    origin_name: str,
    public_key: str | None,
    fingerprint: str | None,
) -> DashboardThreatReportRecord:
    verified = _report_signature_verified(row, public_key)
    return DashboardThreatReportRecord(
        report_id=row.id,
        detection_id=row.detection_id,
        origin_node_id=row.node_id,
        origin_node_name=origin_name,
        threat_indicator=row.threat_indicator,
        rule_id=row.rule_id,
        title=row.title,
        explanation=row.explanation,
        severity=DetectionSeverity(row.severity),
        detected_at=row.detected_at,
        report_created_at=row.report_created_at,
        received_at=row.received_at,
        signature_verified=verified,
        trusted=verified,
        verification_basis=(
            "ed25519_verified_at_ingest"
            if verified
            else "stored_signature_not_verifiable"
        ),
        payload_sha256=row.payload_sha256,
        key_fingerprint=fingerprint,
        evidence_count=len(row.evidence or []),
    )


def threat_report_detail(
    session: Session, report_id: UUID
) -> DashboardThreatReportRecord:
    row = session.execute(
        select(ThreatReport, Node.name, Node.public_key, Node.key_fingerprint)
        .join(Node, Node.id == ThreatReport.node_id)
        .where(ThreatReport.id == report_id)
    ).first()
    if row is None:
        raise APIError(404, "threat_report_not_found", "Threat report was not found.")
    return _dashboard_threat_report_record(*row)


def list_dashboard_threat_reports(
    session: Session,
    *,
    node_name: str | None = None,
    severity: DetectionSeverity | str | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> DashboardThreatReportList:
    now = utcnow()
    bounded_limit = max(1, min(limit, 200))
    bounded_offset = max(0, offset)
    statement = select(ThreatReport, Node.name, Node.public_key, Node.key_fingerprint).join(
        Node, Node.id == ThreatReport.node_id
    )
    count_statement = select(func.count()).select_from(ThreatReport).join(
        Node, Node.id == ThreatReport.node_id
    )
    conditions = []
    if node_name:
        conditions.append(Node.name == node_name)
    if severity is not None:
        parsed = severity if isinstance(severity, DetectionSeverity) else DetectionSeverity(severity)
        conditions.append(ThreatReport.severity == parsed.value)
    if search and search.strip():
        pattern = _contains_pattern(search.strip())
        conditions.append(
            or_(
                ThreatReport.title.ilike(pattern, escape="\\"),
                ThreatReport.threat_indicator.ilike(pattern, escape="\\"),
                ThreatReport.rule_id.ilike(pattern, escape="\\"),
                ThreatReport.origin_node_name.ilike(pattern, escape="\\"),
                cast(ThreatReport.id, Text).ilike(pattern, escape="\\"),
            )
        )
    for condition in conditions:
        statement = statement.where(condition)
        count_statement = count_statement.where(condition)
    total = _count(session, count_statement)
    rows = session.execute(
        statement.order_by(ThreatReport.received_at.desc(), ThreatReport.id.desc())
        .offset(bounded_offset)
        .limit(bounded_limit)
    ).all()
    items: list[DashboardThreatReportRecord] = [
        _dashboard_threat_report_record(row, origin_name, public_key, fingerprint)
        for row, origin_name, public_key, fingerprint in rows
    ]
    severity_counts = {key: 0 for key in _THREAT_SEVERITIES}
    for raw_severity, count in session.execute(
        select(ThreatReport.severity, func.count()).group_by(ThreatReport.severity)
    ).all():
        severity_counts[str(raw_severity)] = int(count)
    trusted_count = _verified_report_count(session)
    return DashboardThreatReportList(
        generated_at=now,
        items=items,
        page=DashboardPageMeta(
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            has_more=bounded_offset + len(items) < total,
        ),
        severity_counts=severity_counts,
        trusted_count=trusted_count,
        rejected=DashboardMetric(
            available=False,
            value=None,
            reason=(
                "Rejected report submissions are not persisted; the backend stores "
                "only verified reports."
            ),
        ),
    )


def list_dashboard_operations(
    session: Session,
    *,
    node_name: str | None = None,
    state: MitigationLifecycleState | str | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> DashboardOperationList:
    now = utcnow()
    bounded_limit = max(1, min(limit, 200))
    bounded_offset = max(0, offset)
    statement = select(MitigationOperation).join(Node, Node.id == MitigationOperation.node_id)
    count_statement = select(func.count()).select_from(MitigationOperation).join(
        Node, Node.id == MitigationOperation.node_id
    )
    conditions = []
    if node_name:
        conditions.append(Node.name == node_name)
    if state is not None:
        parsed = (
            state if isinstance(state, MitigationLifecycleState) else MitigationLifecycleState(state)
        )
        conditions.append(MitigationOperation.state == parsed.value)
    if search and search.strip():
        pattern = _contains_pattern(search.strip())
        conditions.append(
            or_(
                MitigationOperation.threat_indicator.ilike(pattern, escape="\\"),
                cast(MitigationOperation.action_id, Text).ilike(pattern, escape="\\"),
                Node.name.ilike(pattern, escape="\\"),
            )
        )
    for condition in conditions:
        statement = statement.where(condition)
        count_statement = count_statement.where(condition)
    total = _count(session, count_statement)
    rows = list(
        session.scalars(
            statement.order_by(
                MitigationOperation.requested_at.desc(),
                MitigationOperation.action_id.desc(),
            )
            .offset(bounded_offset)
            .limit(bounded_limit)
        )
    )
    items = [_operation_dashboard_record(session, row) for row in rows]
    state_counts = {item.value: 0 for item in MitigationLifecycleState}
    for raw_state, count in session.execute(
        select(MitigationOperation.state, func.count()).group_by(MitigationOperation.state)
    ).all():
        state_counts[str(raw_state)] = int(count)
    return DashboardOperationList(
        generated_at=now,
        items=items,
        page=DashboardPageMeta(
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            has_more=bounded_offset + len(items) < total,
        ),
        state_counts=state_counts,
    )


def list_dashboard_approvals(
    session: Session,
    *,
    node_name: str | None = None,
    status: ApprovalStatus | str | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> DashboardApprovalList:
    now = utcnow()
    bounded_limit = max(1, min(limit, 200))
    bounded_offset = max(0, offset)
    statement = select(MitigationApproval, Node.name).join(
        Node, Node.id == MitigationApproval.node_id
    )
    count_statement = select(func.count()).select_from(MitigationApproval).join(
        Node, Node.id == MitigationApproval.node_id
    )
    conditions = []
    if node_name:
        conditions.append(Node.name == node_name)
    if status is not None:
        parsed = status if isinstance(status, ApprovalStatus) else ApprovalStatus(status)
        conditions.append(MitigationApproval.status == parsed.value)
    if search and search.strip():
        pattern = _contains_pattern(search.strip())
        conditions.append(
            or_(
                MitigationApproval.threat_indicator.ilike(pattern, escape="\\"),
                cast(MitigationApproval.action_id, Text).ilike(pattern, escape="\\"),
                Node.name.ilike(pattern, escape="\\"),
            )
        )
    for condition in conditions:
        statement = statement.where(condition)
        count_statement = count_statement.where(condition)
    total = _count(session, count_statement)
    rows = session.execute(
        statement.order_by(
            MitigationApproval.requested_at.desc(), MitigationApproval.action_id.desc()
        )
        .offset(bounded_offset)
        .limit(bounded_limit)
    ).all()
    items = [
        ApprovalRecord(
            action_id=row.action_id,
            node_id=row.node_id,
            node_name=owner,
            decision_id=row.decision_id,
            report_id=row.report_id,
            threat_indicator=row.threat_indicator,
            action_type=row.action_type,
            policy_version=row.policy_version,
            status=ApprovalStatus(row.status),
            requested_at=as_utc(row.requested_at),
            decided_at=as_utc(row.decided_at) if row.decided_at is not None else None,
            decided_by=row.decided_by,
            reason=row.reason,
        )
        for row, owner in rows
    ]
    status_counts = {item.value: 0 for item in ApprovalStatus}
    for raw_status, count in session.execute(
        select(MitigationApproval.status, func.count()).group_by(MitigationApproval.status)
    ).all():
        status_counts[str(raw_status)] = int(count)
    return DashboardApprovalList(
        generated_at=now,
        items=items,
        page=DashboardPageMeta(
            total=total,
            limit=bounded_limit,
            offset=bounded_offset,
            has_more=bounded_offset + len(items) < total,
        ),
        status_counts=status_counts,
    )


def policy_monitoring(session: Session, settings: Settings) -> DashboardPolicyMonitoring:
    now = utcnow()
    nodes = list(session.scalars(select(Node).order_by(Node.name.asc())))
    status_map = _node_status_map(nodes, settings, now)
    policy_nodes = [
        DashboardPolicyNode(
            node_id=node.id,
            name=node.name,
            status=DashboardAgentStatus(status_map[node.id]),
            mode=PolicyMode(node.mode),
            allowlist=list(node.allowlist_json or []),
            kill_switch=bool(node.kill_switch),
            policy_version=int(node.policy_version),
            heartbeat_age_seconds=_heartbeat_age(node, now),
            last_heartbeat_at=node.last_heartbeat_at,
        )
        for node in nodes
    ]
    decision_outcomes = {item: 0 for item in ("execute", "approval_required")}
    for raw_outcome, count in session.execute(
        select(MitigationOperation.decision_outcome, func.count()).group_by(
            MitigationOperation.decision_outcome
        )
    ).all():
        decision_outcomes[str(raw_outcome)] = int(count)
    approval_statuses = {item.value: 0 for item in ApprovalStatus}
    for raw_status, count in session.execute(
        select(MitigationApproval.status, func.count()).group_by(MitigationApproval.status)
    ).all():
        approval_statuses[str(raw_status)] = int(count)
    blocked_reasons: dict[str, int] = {}
    audit_rows = session.execute(
        select(MitigationAuditEvent.details).where(
            MitigationAuditEvent.action == "action.execution_blocked"
        )
    ).all()
    for (details,) in audit_rows:
        reason = "unknown"
        if isinstance(details, dict) and isinstance(details.get("reason_code"), str):
            reason = details["reason_code"]
        blocked_reasons[reason] = blocked_reasons.get(reason, 0) + 1
    return DashboardPolicyMonitoring(
        generated_at=now,
        nodes=policy_nodes,
        decision_outcomes=decision_outcomes,
        approval_statuses=approval_statuses,
        blocked_reasons=dict(sorted(blocked_reasons.items())),
        kill_switch_enabled_count=sum(1 for node in nodes if node.kill_switch),
        availability=[
            DashboardAvailability(
                source="policy_evaluation_events",
                available=True,
                reason=(
                    "Derived from registered mitigation operations, approval records and "
                    "mirrored local audit events. NO_ACTION decisions remain agent-local."
                ),
            ),
            *list(_UNAVAILABLE_SOURCES),
        ],
    )


def _overview_alerts(
    session: Session,
    settings: Settings,
    nodes: list[Node],
    now: datetime,
) -> list[DashboardAlert]:
    alerts: list[DashboardAlert] = []
    nodes_by_id = {node.id: node for node in nodes}
    for node in nodes:
        if node_status(node, settings.offline_after_seconds, now=now) == "offline":
            alerts.append(
                DashboardAlert(
                    alert_id=f"agent-offline:{node.id}",
                    severity="warning",
                    kind="agent_offline",
                    title="Agent offline",
                    message=f"{node.name} has not sent a heartbeat within the offline window.",
                    node_name=node.name,
                    occurred_at=node.last_heartbeat_at,
                )
            )
        if node.kill_switch:
            alerts.append(
                DashboardAlert(
                    alert_id=f"kill-switch:{node.id}",
                    severity="warning",
                    kind="kill_switch_enabled",
                    title="Kill switch enabled",
                    message=f"Policy kill switch is enabled on {node.name}; execution is blocked.",
                    node_name=node.name,
                )
            )
    recovery_rows = list(
        session.scalars(
            select(MitigationOperation)
            .where(MitigationOperation.state == MitigationLifecycleState.RECOVERY_REQUIRED.value)
            .order_by(MitigationOperation.updated_at.desc(), MitigationOperation.action_id)
            .limit(10)
        )
    )
    for op in recovery_rows:
        node = nodes_by_id.get(op.node_id)
        alerts.append(
            DashboardAlert(
                alert_id=f"recovery:{op.action_id}",
                severity="critical",
                kind="recovery_required",
                title="Mitigation recovery required",
                message=(
                    f"{node.name if node else 'unknown node'} needs an explicit recovery "
                    f"decision for {op.threat_indicator}."
                ),
                node_name=node.name if node else None,
                action_id=op.action_id,
                occurred_at=op.updated_at,
            )
        )
    pending_rows = session.execute(
        select(MitigationApproval, Node.name)
        .join(Node, Node.id == MitigationApproval.node_id)
        .where(MitigationApproval.status == ApprovalStatus.PENDING.value)
        .order_by(MitigationApproval.requested_at.desc(), MitigationApproval.action_id)
        .limit(10)
    ).all()
    for approval, owner in pending_rows:
        alerts.append(
            DashboardAlert(
                alert_id=f"approval-pending:{approval.action_id}",
                severity="warning",
                kind="approval_pending",
                title="Approval pending",
                message=f"{owner} awaits operator approval for {approval.threat_indicator}.",
                node_name=owner,
                action_id=approval.action_id,
                occurred_at=approval.requested_at,
            )
        )
    order = {"critical": 0, "warning": 1, "info": 2}
    alerts.sort(
        key=lambda item: (
            order.get(item.severity, 9),
            -(as_utc(item.occurred_at).timestamp() if item.occurred_at else 0.0),
            item.alert_id,
        )
    )
    return alerts[:20]


def overview(session: Session, settings: Settings) -> DashboardOverviewResponse:
    now = utcnow()
    nodes = list(session.scalars(select(Node).order_by(Node.name.asc())))
    status_map = _node_status_map(nodes, settings, now)
    agent_statuses = _agent_status_counts(nodes, settings, now)
    policy_modes = {mode.value: 0 for mode in PolicyMode}
    for node in nodes:
        policy_modes[node.mode] = policy_modes.get(node.mode, 0) + 1
    mitigation_states = {item.value: 0 for item in MitigationLifecycleState}
    for raw_state, count in session.execute(
        select(MitigationOperation.state, func.count()).group_by(MitigationOperation.state)
    ).all():
        mitigation_states[str(raw_state)] = int(count)
    approval_statuses = {item.value: 0 for item in ApprovalStatus}
    for raw_status, count in session.execute(
        select(MitigationApproval.status, func.count()).group_by(MitigationApproval.status)
    ).all():
        approval_statuses[str(raw_status)] = int(count)
    detections_total = _count(session, select(func.count()).select_from(Detection))
    reports_total = _count(session, select(func.count()).select_from(ThreatReport))
    reports_verified = _verified_report_count(session)
    kill_switches_enabled = sum(1 for node in nodes if node.kill_switch)
    summary = DashboardSummary(
        agents_total=len(nodes),
        agents_online=agent_statuses.get(DashboardAgentStatus.ONLINE.value, 0),
        agents_offline=agent_statuses.get(DashboardAgentStatus.OFFLINE.value, 0),
        agents_pending=agent_statuses.get(DashboardAgentStatus.PENDING.value, 0),
        agents_revoked=agent_statuses.get(DashboardAgentStatus.REVOKED.value, 0),
        detections_total=detections_total,
        threat_reports_total=reports_total,
        threat_reports_verified=reports_verified,
        operations_total=sum(mitigation_states.values()),
        operations_awaiting_approval=mitigation_states.get(
            MitigationLifecycleState.AWAITING_APPROVAL.value, 0
        ),
        operations_ready=mitigation_states.get(MitigationLifecycleState.READY.value, 0),
        operations_executing=mitigation_states.get(MitigationLifecycleState.EXECUTING.value, 0),
        operations_succeeded=mitigation_states.get(MitigationLifecycleState.SUCCEEDED.value, 0),
        operations_failed=mitigation_states.get(MitigationLifecycleState.FAILED.value, 0),
        operations_recovery_required=mitigation_states.get(
            MitigationLifecycleState.RECOVERY_REQUIRED.value, 0
        ),
        operations_recovered=mitigation_states.get(MitigationLifecycleState.RECOVERED.value, 0),
        operations_cancelled=mitigation_states.get(MitigationLifecycleState.CANCELLED.value, 0),
        operations_rejected=mitigation_states.get(MitigationLifecycleState.REJECTED.value, 0),
        approvals_pending=approval_statuses.get(ApprovalStatus.PENDING.value, 0),
        approvals_approved=approval_statuses.get(ApprovalStatus.APPROVED.value, 0),
        approvals_rejected=approval_statuses.get(ApprovalStatus.REJECTED.value, 0),
        kill_switches_enabled=kill_switches_enabled,
    )
    return DashboardOverviewResponse(
        generated_at=now,
        summary=summary,
        alerts=_overview_alerts(session, settings, nodes, now),
        policy_modes=policy_modes,
        agent_statuses=agent_statuses,
        mitigation_states=mitigation_states,
        approval_statuses=approval_statuses,
        kill_switch={
            "enabled": kill_switches_enabled,
            "disabled": len(nodes) - kill_switches_enabled,
        },
        recent_activity=list_activity_events(
            session, settings, limit=8, offset=0, now=now
        ).items,
        availability=list(_UNAVAILABLE_SOURCES),
    )


def _bucket_seconds(window_hours: int) -> int:
    if window_hours <= 48:
        return 3600
    if window_hours <= 336:
        return 6 * 3600
    return 24 * 3600


def analytics(
    session: Session,
    settings: Settings,
    *,
    window_hours: int = 168,
    now: datetime | None = None,
) -> DashboardAnalyticsResponse:
    reference = utcnow() if now is None else now
    bounded_hours = max(1, min(int(window_hours), 8760))
    window_start = reference - timedelta(hours=bounded_hours)
    bucket_seconds = _bucket_seconds(bounded_hours)
    window_seconds = bounded_hours * 3600
    bucket_count = max(1, (window_seconds + bucket_seconds - 1) // bucket_seconds)
    bucket_starts = [
        window_start + timedelta(seconds=index * bucket_seconds)
        for index in range(bucket_count)
    ]
    bucket_values = {
        index: {"detections": 0, "threat_reports": 0, "blocked_actions": 0}
        for index in range(bucket_count)
    }

    def bucket_index(timestamp: datetime) -> int | None:
        elapsed = (as_utc(timestamp) - window_start).total_seconds()
        if elapsed < 0 or elapsed > window_seconds:
            return None
        index = int(elapsed // bucket_seconds)
        return index if 0 <= index < bucket_count else None

    detection_severity = {key: 0 for key in _SEVERITIES}
    for severity, received_at in session.execute(
        select(Detection.severity, Detection.received_at).where(
            Detection.received_at >= window_start
        )
    ).all():
        detection_severity[str(severity)] = detection_severity.get(str(severity), 0) + 1
        index = bucket_index(received_at)
        if index is not None:
            bucket_values[index]["detections"] += 1

    report_severity = {key: 0 for key in _THREAT_SEVERITIES}
    for severity, received_at in session.execute(
        select(ThreatReport.severity, ThreatReport.received_at).where(
            ThreatReport.received_at >= window_start
        )
    ).all():
        report_severity[str(severity)] = report_severity.get(str(severity), 0) + 1
        index = bucket_index(received_at)
        if index is not None:
            bucket_values[index]["threat_reports"] += 1

    blocked_conditions = [
        MitigationAuditEvent.action == "action.execution_blocked",
        MitigationAuditEvent.occurred_at >= window_start,
    ]
    for occurred_at in session.scalars(
        select(MitigationAuditEvent.occurred_at).where(*blocked_conditions)
    ):
        index = bucket_index(occurred_at)
        if index is not None:
            bucket_values[index]["blocked_actions"] += 1

    buckets = [
        DashboardTimeBucket(
            bucket_start=start,
            detections=bucket_values[index]["detections"],
            threat_reports=bucket_values[index]["threat_reports"],
            blocked_actions=bucket_values[index]["blocked_actions"],
        )
        for index, start in enumerate(bucket_starts)
    ]

    nodes = list(session.scalars(select(Node)))
    statuses = _node_status_map(nodes, settings, reference)
    online = sum(1 for status in statuses.values() if status == "online")
    offline = sum(1 for status in statuses.values() if status == "offline")
    pending = sum(1 for status in statuses.values() if status == "pending")
    revoked = sum(1 for status in statuses.values() if status == "revoked")
    registered = sum(
        1 for node in nodes if node.public_key is not None and node.registered_at is not None
    )
    if registered > 0:
        availability_percent: float | None = round((online / registered) * 100.0, 2)
        availability_available = True
        availability_reason = None
    else:
        availability_percent = None
        availability_available = False
        availability_reason = "No registered agents are available to compute availability."

    decision_outcomes = {item: 0 for item in ("execute", "approval_required")}
    for outcome, count in session.execute(
        select(MitigationOperation.decision_outcome, func.count())
        .where(MitigationOperation.requested_at >= window_start)
        .group_by(MitigationOperation.decision_outcome)
    ).all():
        decision_outcomes[str(outcome)] = int(count)
    blocked_reasons: dict[str, int] = {}
    for (details,) in session.execute(
        select(MitigationAuditEvent.details).where(*blocked_conditions)
    ).all():
        reason = "unknown"
        if isinstance(details, dict) and isinstance(details.get("reason_code"), str):
            reason = details["reason_code"]
        blocked_reasons[reason] = blocked_reasons.get(reason, 0) + 1

    states = {item.value: 0 for item in MitigationLifecycleState}
    for raw_state, count in session.execute(
        select(MitigationOperation.state, func.count()).group_by(MitigationOperation.state)
    ).all():
        states[str(raw_state)] = int(count)
    terminal_outcomes = {
        "succeeded": states.get(MitigationLifecycleState.SUCCEEDED.value, 0),
        "recovered": states.get(MitigationLifecycleState.RECOVERED.value, 0),
        "failed": states.get(MitigationLifecycleState.FAILED.value, 0),
        "rejected": states.get(MitigationLifecycleState.REJECTED.value, 0),
        "cancelled": states.get(MitigationLifecycleState.CANCELLED.value, 0),
    }
    success_denominator = (
        terminal_outcomes["succeeded"]
        + terminal_outcomes["recovered"]
        + terminal_outcomes["failed"]
    )
    if success_denominator > 0:
        success_rate: float | None = round(
            (
                (terminal_outcomes["succeeded"] + terminal_outcomes["recovered"])
                / success_denominator
            )
            * 100.0,
            2,
        )
        success_rate_available = True
        success_rate_reason = None
    else:
        success_rate = None
        success_rate_available = False
        success_rate_reason = "No completed mitigation execution outcomes are available."

    attempts_total = _count(
        session, select(func.count()).select_from(MitigationOperationAttempt)
    )
    attempts_by_status: dict[str, int] = {
        "claimed": 0,
        "succeeded": 0,
        "failed": 0,
        "uncertain": 0,
    }
    for raw_status, count in session.execute(
        select(MitigationOperationAttempt.status, func.count()).group_by(
            MitigationOperationAttempt.status
        )
    ).all():
        attempts_by_status[str(raw_status)] = int(count)
    retries_total = _count(
        session,
        select(func.count())
        .select_from(MitigationOperationAttempt)
        .where(MitigationOperationAttempt.attempt_number > 1),
    )

    recovery_events_in_window = 0
    retry_requests_in_window = 0
    recovery_decisions_in_window = 0
    event_rows = session.execute(
        select(Event.action, Event.details).where(
            Event.occurred_at >= window_start,
            Event.action.in_(
                [
                    "mitigation.lifecycle_transition",
                    "mitigation.operation_retry_requested",
                    "mitigation.recovery_decision",
                ]
            ),
        )
    ).all()
    for action, details in event_rows:
        if action == "mitigation.operation_retry_requested":
            retry_requests_in_window += 1
        elif action == "mitigation.recovery_decision":
            recovery_decisions_in_window += 1
        elif action == "mitigation.lifecycle_transition":
            new_state = details.get("new_state") if isinstance(details, dict) else None
            if new_state in {
                MitigationLifecycleState.RECOVERY_REQUIRED.value,
                MitigationLifecycleState.RECOVERED.value,
            }:
                recovery_events_in_window += 1

    return DashboardAnalyticsResponse(
        generated_at=reference,
        window_hours=bounded_hours,
        window_start=window_start,
        bucket_seconds=bucket_seconds,
        buckets=buckets,
        severity_distribution=DashboardSeverityAnalytics(
            detections=detection_severity,
            threat_reports=report_severity,
        ),
        agent_availability=DashboardAgentAvailability(
            total=len(nodes),
            registered=registered,
            online=online,
            offline=offline,
            pending=pending,
            revoked=revoked,
            availability_percent=availability_percent,
            available=availability_available,
            reason=availability_reason,
        ),
        policy_decisions=DashboardPolicyAnalytics(
            decision_outcomes=decision_outcomes,
            blocked_reasons=dict(sorted(blocked_reasons.items())),
            available=True,
            reason=(
                "Windowed actionable operation outcomes and mirrored blocked-action audit "
                "events; NO_ACTION decisions remain agent-local."
            ),
        ),
        mitigation=DashboardMitigationAnalytics(
            states=states,
            terminal_outcomes=terminal_outcomes,
            success_rate_percent=success_rate,
            success_rate_available=success_rate_available,
            success_rate_reason=success_rate_reason,
            attempts_total=attempts_total,
            attempts_by_status=attempts_by_status,
            retries_total=retries_total,
        ),
        recovery=DashboardRecoveryAnalytics(
            current_recovery_required=states.get(
                MitigationLifecycleState.RECOVERY_REQUIRED.value, 0
            ),
            recovered_total=states.get(MitigationLifecycleState.RECOVERED.value, 0),
            uncertain_attempts=attempts_by_status.get("uncertain", 0),
            recovery_required_events_in_window=recovery_events_in_window,
            retry_requests_in_window=retry_requests_in_window,
            recovery_decisions_in_window=recovery_decisions_in_window,
        ),
        availability=[
            DashboardAvailability(
                source="threat_activity_time_series",
                available=True,
                reason=(
                    "Backend receipt timestamps for detections and verified threat reports, "
                    "plus mirrored blocked-action audit events."
                ),
            ),
            *list(_UNAVAILABLE_SOURCES),
        ],
    )
