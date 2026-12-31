"""Authenticated, read-only M8 centralized monitoring dashboard APIs.

Every endpoint reuses the existing operator bearer authentication and returns
aggregated data from existing backend tables only.  Dashboard reads never
evaluate policy, execute mitigation, approve actions or mutate operator state.
The one maintenance action reused from existing operator read routes is the
M7 stale-operation expiry that marks timed-out EXECUTING rows as
recovery_required; it is part of ensuring the displayed lifecycle is accurate.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from aegis_backend.api.deps import get_app_settings, get_current_operator, get_db
from aegis_backend.config import Settings
from aegis_backend.services import dashboard as dashboard_service
from aegis_backend.services.orchestration import (
    expire_stale_executing_operations,
    operation_detail,
)
from aegis_contracts import (
    ApprovalStatus,
    DashboardActivityList,
    DashboardAgentDetail,
    DashboardAgentList,
    DashboardAgentStatus,
    DashboardAnalyticsResponse,
    DashboardApprovalList,
    DashboardCategory,
    DashboardOperationList,
    DashboardOverviewResponse,
    DashboardPolicyMonitoring,
    DashboardThreatReportList,
    DashboardThreatReportRecord,
    DetectionSeverity,
    MitigationLifecycleState,
    MitigationOperationDetail,
)

router = APIRouter(
    prefix="/api/v1/operator/dashboard", tags=["operator-dashboard"]
)


def _dashboard_db(
    session: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    _operator: str = Depends(get_current_operator),
) -> Session:
    # Authentication resolves before this dependency so an unauthenticated
    # request can never trigger stale-operation expiry (a state change).
    if expire_stale_executing_operations(session, settings):
        session.commit()
    return session


@router.get("/overview", response_model=DashboardOverviewResponse)
def read_overview(
    session: Session = Depends(_dashboard_db),
    settings: Settings = Depends(get_app_settings),
    _operator: str = Depends(get_current_operator),
) -> DashboardOverviewResponse:
    return dashboard_service.overview(session, settings)


@router.get("/agents", response_model=DashboardAgentList)
def read_agents(
    status: DashboardAgentStatus | None = Query(default=None),
    search: str | None = Query(default=None, max_length=128),
    sort: str = Query(default="name", pattern="^(name|status|last_heartbeat|registered)$"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(_dashboard_db),
    settings: Settings = Depends(get_app_settings),
    _operator: str = Depends(get_current_operator),
) -> DashboardAgentList:
    return dashboard_service.list_agents(
        session,
        settings,
        status=status,
        search=search,
        sort=sort,
        limit=limit,
        offset=offset,
    )


@router.get("/agents/{name}", response_model=DashboardAgentDetail)
def read_agent_detail(
    name: str,
    session: Session = Depends(_dashboard_db),
    settings: Settings = Depends(get_app_settings),
    _operator: str = Depends(get_current_operator),
) -> DashboardAgentDetail:
    return dashboard_service.agent_detail(session, settings, name)


@router.get("/threat-reports", response_model=DashboardThreatReportList)
def read_threat_reports(
    node: str | None = Query(default=None, max_length=64),
    severity: DetectionSeverity | None = Query(default=None),
    search: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(_dashboard_db),
    _operator: str = Depends(get_current_operator),
) -> DashboardThreatReportList:
    return dashboard_service.list_dashboard_threat_reports(
        session,
        node_name=node,
        severity=severity,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/threat-reports/{report_id}", response_model=DashboardThreatReportRecord
)
def read_threat_report_detail(
    report_id: UUID,
    session: Session = Depends(_dashboard_db),
    _operator: str = Depends(get_current_operator),
) -> DashboardThreatReportRecord:
    return dashboard_service.threat_report_detail(session, report_id)


@router.get("/policy", response_model=DashboardPolicyMonitoring)
def read_policy_monitoring(
    session: Session = Depends(_dashboard_db),
    settings: Settings = Depends(get_app_settings),
    _operator: str = Depends(get_current_operator),
) -> DashboardPolicyMonitoring:
    return dashboard_service.policy_monitoring(session, settings)


@router.get("/approvals", response_model=DashboardApprovalList)
def read_approvals(
    node: str | None = Query(default=None, max_length=64),
    status: ApprovalStatus | None = Query(default=None),
    search: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(_dashboard_db),
    _operator: str = Depends(get_current_operator),
) -> DashboardApprovalList:
    return dashboard_service.list_dashboard_approvals(
        session,
        node_name=node,
        status=status,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/operations", response_model=DashboardOperationList)
def read_operations(
    node: str | None = Query(default=None, max_length=64),
    state: MitigationLifecycleState | None = Query(default=None),
    search: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(_dashboard_db),
    _operator: str = Depends(get_current_operator),
) -> DashboardOperationList:
    return dashboard_service.list_dashboard_operations(
        session,
        node_name=node,
        state=state,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/operations/{action_id}", response_model=MitigationOperationDetail
)
def read_operation_detail(
    action_id: UUID,
    session: Session = Depends(_dashboard_db),
    _operator: str = Depends(get_current_operator),
) -> MitigationOperationDetail:
    return operation_detail(session, action_id)


@router.get("/activity", response_model=DashboardActivityList)
def read_activity(
    category: DashboardCategory | None = Query(default=None),
    node: str | None = Query(default=None, max_length=64),
    action: str | None = Query(default=None, max_length=64),
    actor_type: str | None = Query(default=None, max_length=16),
    search: str | None = Query(default=None, max_length=128),
    occurred_from: datetime | None = Query(default=None),
    occurred_to: datetime | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    session: Session = Depends(_dashboard_db),
    settings: Settings = Depends(get_app_settings),
    _operator: str = Depends(get_current_operator),
) -> DashboardActivityList:
    return dashboard_service.list_activity_events(
        session,
        settings,
        category=category,
        node_name=node,
        action=action,
        actor_type=actor_type,
        search=search,
        occurred_from=occurred_from,
        occurred_to=occurred_to,
        limit=limit,
        offset=offset,
    )


@router.get("/analytics", response_model=DashboardAnalyticsResponse)
def read_analytics(
    window_hours: int = Query(default=168, ge=1, le=8760),
    session: Session = Depends(_dashboard_db),
    settings: Settings = Depends(get_app_settings),
    _operator: str = Depends(get_current_operator),
) -> DashboardAnalyticsResponse:
    return dashboard_service.analytics(
        session, settings, window_hours=window_hours
    )
