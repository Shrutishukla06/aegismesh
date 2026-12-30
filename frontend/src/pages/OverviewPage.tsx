import type { PageProps } from "../pageTypes";
import { usePolling } from "../usePolling";
import type { OverviewResponse } from "../types";
import { formatDateTime, formatNumber, humanize, sortedEntries } from "../format";
import { BarList, DonutChart } from "../components/Charts";
import {
  AvailabilityList,
  ErrorBanner,
  LoadingState,
  Panel,
  StatCard,
  StatusBadge,
} from "../components/ui";

export function OverviewPage({ token, refreshMs }: PageProps) {
  const { data, error, errorCode, status, lastSuccessAt, refresh } =
    usePolling<OverviewResponse>("/overview", token, null, {
      intervalMs: refreshMs,
    });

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

      <div className="stat-grid">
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
        >
          {data.alerts.length === 0 ? (
            <p className="empty-inline">No active alerts from the backend.</p>
          ) : (
            <ul className="alert-list">
              {data.alerts.map((alert) => (
                <li key={alert.alert_id} className="alert-item">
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
      </div>

      <div className="grid-two">
        <Panel title="Mitigation lifecycle distribution">
          <BarList
            items={sortedEntries(data.mitigation_states).map(([label, value]) => ({
              label,
              value,
              tone:
                label === "succeeded" || label === "recovered"
                  ? "ok"
                  : label === "failed" || label === "recovery_required" || label === "rejected"
                    ? "danger"
                    : label === "executing" || label === "ready"
                      ? "info"
                      : "neutral",
            }))}
            emptyMessage="No mitigation operations have been registered."
          />
        </Panel>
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
      </div>

      <div className="grid-two">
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
                  <span className="timeline-dot" aria-hidden="true" />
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
        <Panel title="Monitoring coverage">
          <AvailabilityList
            items={data.availability}
            title="Unavailable data sources (explicitly not zero)"
          />
        </Panel>
      </div>
    </div>
  );
}
