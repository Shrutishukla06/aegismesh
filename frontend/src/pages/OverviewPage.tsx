import type { PageProps } from "../pageTypes";
import { usePolling } from "../usePolling";
import type { OverviewResponse, ThreatReportList } from "../types";
import { formatDateTime, formatNumber, humanize, sortedEntries } from "../format";
import {
  LIFECYCLE_STATE_ORDER,
  derivePosture,
  lifecycleStateTone,
} from "../dashboardView";
import { BarList, DonutChart, InlineNotice } from "../components/Charts";
import {
  AvailabilityList,
  Badge,
  ErrorBanner,
  LoadingState,
  Panel,
  StatCard,
  StatusBadge,
} from "../components/ui";

function ratio(value: number, total: number): number {
  if (total <= 0) return 0;
  return Math.max(0, Math.min(100, Math.round((value / total) * 100)));
}

export function OverviewPage({ token, refreshMs }: PageProps) {
  const { data, error, errorCode, status, lastSuccessAt, refresh } =
    usePolling<OverviewResponse>("/overview", token, null, {
      intervalMs: refreshMs,
    });
  const reports = usePolling<ThreatReportList>(
    "/threat-reports",
    token,
    { limit: 1 },
    { intervalMs: refreshMs },
  );

  if (!data && !error) {
    return <LoadingState label="Loading security overview from backend…" />;
  }
  if (!data) {
    return (
      <ErrorBanner
        message={error ?? "Overview unavailable."}
        code={errorCode}
        onRetry={refresh}
      />
    );
  }

  const { summary } = data;
  const posture = derivePosture(summary, data.alerts);
  const agentPercent = ratio(summary.agents_online, summary.agents_total);
  const verifiedPercent = ratio(
    summary.threat_reports_verified,
    summary.threat_reports_total,
  );
  const alertTone = (severity: string) =>
    severity === "critical" ? "danger" : severity === "warning" ? "warn" : "info";

  return (
    <div className="page-stack">
      <div className="page-intro">
        <div>
          <p className="eyebrow">Centralized monitoring</p>
          <h1>Security overview</h1>
          <p className="muted">
            Live read-only aggregation of agents, threats, policy decisions and
            simulated mitigation orchestration. Generated{" "}
            {formatDateTime(data.generated_at)}.
          </p>
        </div>
        <StatusBadge
          value={status === "live" ? "live" : status}
          tone={status === "live" ? "ok" : "warn"}
        />
      </div>

      {error && (
        <ErrorBanner
          message={error}
          code={errorCode}
          stale={lastSuccessAt !== null}
          onRetry={refresh}
        />
      )}

      <section className={`posture-card posture-${posture.tone}`} aria-label="Security posture">
        <div className="posture-copy">
          <p className="eyebrow">Security posture</p>
          <h2>{posture.label}</h2>
          <p className="posture-detail">{posture.detail}</p>
          <p className="posture-context">
            Derived from live agent, alert, approval and lifecycle state. No score is
            calculated or inferred.
          </p>
        </div>
        <div className="posture-metrics">
          <div className="posture-metric">
            <span>Agents online</span>
            <strong>
              {formatNumber(summary.agents_online)}
              <small> / {formatNumber(summary.agents_total)}</small>
            </strong>
            <div className="posture-bar" aria-hidden="true">
              <span style={{ width: `${agentPercent}%` }} />
            </div>
          </div>
          <div className="posture-metric">
            <span>Verified reports</span>
            <strong>
              {formatNumber(summary.threat_reports_verified)}
              <small> / {formatNumber(summary.threat_reports_total)}</small>
            </strong>
            <div className="posture-bar" aria-hidden="true">
              <span style={{ width: `${verifiedPercent}%` }} />
            </div>
          </div>
          <div className="posture-metric">
            <span>Recovery queue</span>
            <strong>{formatNumber(summary.operations_recovery_required)}</strong>
            <small className="posture-foot">
              {formatNumber(summary.operations_failed)} failed
            </small>
          </div>
          <div className="posture-metric">
            <span>Open alerts</span>
            <strong>{formatNumber(data.alerts.length)}</strong>
            <small className="posture-foot">
              {formatNumber(summary.kill_switches_enabled)} kill switch
              {summary.kill_switches_enabled === 1 ? "" : "es"} enabled
            </small>
          </div>
        </div>
      </section>

      <div className="stat-grid stat-grid-six">
        <StatCard
          label="Agents online"
          value={`${formatNumber(summary.agents_online)} / ${formatNumber(summary.agents_total)}`}
          hint={`${summary.agents_offline} offline · ${summary.agents_pending} pending · ${summary.agents_revoked} revoked`}
          tone={summary.agents_online > 0 ? "ok" : "warn"}
        />
        <StatCard
          label="Threat reports"
          value={formatNumber(summary.threat_reports_total)}
          hint={`${formatNumber(summary.threat_reports_verified)} signature-verified · ${formatNumber(summary.detections_total)} detections`}
          tone="info"
        />
        <StatCard
          label="Pending approvals"
          value={formatNumber(summary.approvals_pending)}
          hint={`${summary.operations_awaiting_approval} operations awaiting approval`}
          tone={summary.approvals_pending > 0 ? "warn" : "neutral"}
        />
        <StatCard
          label="Recovery required"
          value={formatNumber(summary.operations_recovery_required)}
          hint={`${summary.operations_failed} failed · ${summary.operations_recovered} recovered`}
          tone={summary.operations_recovery_required > 0 ? "danger" : "ok"}
        />
        <StatCard
          label="Active operations"
          value={formatNumber(
            summary.operations_ready +
              summary.operations_executing +
              summary.operations_awaiting_approval,
          )}
          hint={`${summary.operations_executing} executing · ${summary.operations_ready} ready`}
          tone="purple"
        />
        <StatCard
          label="Kill switches enabled"
          value={formatNumber(summary.kill_switches_enabled)}
          hint={`${summary.operations_succeeded} succeeded · ${summary.operations_cancelled} cancelled`}
          tone={summary.kill_switches_enabled > 0 ? "warn" : "neutral"}
        />
      </div>

      <div className="grid-two">
        <Panel
          title="Active alerts"
          subtitle="Derived from current agent, approval and lifecycle state"
          actions={<Badge tone={data.alerts.length > 0 ? "warn" : "ok"}>{data.alerts.length} active</Badge>}
        >
          {data.alerts.length === 0 ? (
            <p className="empty-inline">No active alerts from the backend.</p>
          ) : (
            <ul className="alert-list">
              {data.alerts.map((alert) => (
                <li
                  key={alert.alert_id}
                  className={`alert-item alert-${alert.severity.toLowerCase()}`}
                >
                  <div className="alert-head">
                    <StatusBadge value={alert.severity} tone={alertTone(alert.severity)} />
                    <strong>{alert.title}</strong>
                    <span className="muted small">
                      {formatDateTime(alert.occurred_at)}
                    </span>
                  </div>
                  <p>{alert.message}</p>
                  {alert.action_id && (
                    <p className="muted small">Action {alert.action_id}</p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel
          title="Threat severity distribution"
          subtitle="Stored threat reports by severity"
          actions={
            reports.data ? (
              <Badge tone="ok">
                {formatNumber(reports.data.trusted_count)} verified
              </Badge>
            ) : null
          }
        >
          {reports.data ? (
            <BarList
              items={sortedEntries(reports.data.severity_counts).map(([label, value]) => ({
                label,
                value,
                tone:
                  label === "critical" || label === "high"
                    ? "danger"
                    : label === "medium"
                      ? "warn"
                      : "info",
              }))}
              emptyMessage="No threat reports are stored."
              showPercent
            />
          ) : reports.error ? (
            <InlineNotice tone="warn">
              Threat severity unavailable: {reports.error}
            </InlineNotice>
          ) : (
            <LoadingState label="Loading severity distribution…" />
          )}
        </Panel>
      </div>

      <div className="grid-two">
        <Panel title="Agent status" subtitle="Heartbeat-derived registration state">
          <DonutChart
            centerLabel="Agents"
            items={sortedEntries(data.agent_statuses).map(([label, value]) => ({
              label,
              value,
              tone:
                label === "online"
                  ? "ok"
                  : label === "offline" || label === "pending"
                    ? "warn"
                    : "danger",
            }))}
            emptyMessage="No agents are registered in the backend."
          />
        </Panel>

        <Panel
          title="Mitigation lifecycle states"
          subtitle="Real operation counts across the full backend lifecycle"
        >
          <div className="lifecycle-board lifecycle-board-compact">
            {LIFECYCLE_STATE_ORDER.map((state) => {
              const count = data.mitigation_states[state] ?? 0;
              return (
                <div
                  key={state}
                  className={`lifecycle-state lifecycle-${lifecycleStateTone(state)} ${
                    count === 0 ? "lifecycle-zero" : ""
                  }`}
                >
                  <span>{humanize(state)}</span>
                  <strong>{formatNumber(count)}</strong>
                </div>
              );
            })}
          </div>
        </Panel>
      </div>

      <div className="grid-two">
        <Panel title="Policy modes & approvals">
          <div className="split-panels">
            <BarList
              items={sortedEntries(data.policy_modes).map(([label, value]) => ({
                label,
                value,
                tone: label === "auto" ? "info" : label === "approval" ? "purple" : "neutral",
              }))}
            />
            <BarList
              items={sortedEntries(data.approval_statuses).map(([label, value]) => ({
                label,
                value,
                tone:
                  label === "approved"
                    ? "ok"
                    : label === "rejected"
                      ? "danger"
                      : "warn",
              }))}
            />
          </div>
        </Panel>

        <Panel
          title="Recent system activity"
          subtitle="Latest audited events from the backend timeline"
        >
          {data.recent_activity.length === 0 ? (
            <p className="empty-inline">No system events have been recorded yet.</p>
          ) : (
            <ul className="compact-timeline">
              {data.recent_activity.map((event) => (
                <li key={event.event_id}>
                  <span
                    className={`timeline-dot timeline-dot-${event.category}`}
                    aria-hidden="true"
                  />
                  <div>
                    <div className="timeline-head">
                      <strong>{event.summary}</strong>
                      <span className="muted small">
                        {formatDateTime(event.occurred_at)}
                      </span>
                    </div>
                    <div className="timeline-meta">
                      <span className="badge badge-neutral">
                        {humanize(event.category)}
                      </span>
                      {event.node_name && (
                        <span className="muted small">Node {event.node_name}</span>
                      )}
                      <span className="muted small">
                        Actor {humanize(event.actor_type)}
                      </span>
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <Panel title="Monitoring coverage">
        <AvailabilityList
          items={data.availability}
          title="Data source availability"
        />
      </Panel>
    </div>
  );
}
