import type { PageProps } from "../pageTypes";
import { usePolling } from "../usePolling";
import type { ActivityList, PolicyMonitoring } from "../types";
import {
  formatDateTime,
  formatDuration,
  formatNumber,
  humanize,
  sortedEntries,
} from "../format";
import { BarList, DonutChart } from "../components/Charts";
import {
  AvailabilityList,
  Badge,
  EmptyState,
  ErrorBanner,
  LoadingState,
  Panel,
  StatCard,
  StatusBadge,
} from "../components/ui";

export function PolicyPage({ token, refreshMs }: PageProps) {
  const { data, error, errorCode, refresh } = usePolling<PolicyMonitoring>(
    "/policy",
    token,
    null,
    { intervalMs: refreshMs },
  );
  const policyEvents = usePolling<ActivityList>(
    "/activity",
    token,
    { category: "policy", limit: 25 },
    { intervalMs: refreshMs },
  );

  if (!data && !error) return <LoadingState label="Loading policy monitoring…" />;
  if (!data) return <ErrorBanner message={error ?? "Policy data unavailable."} code={errorCode} onRetry={refresh} />;

  return (
    <div className="page-stack">
      <div className="page-intro">
        <div>
          <p className="eyebrow">Policy & decisions</p>
          <h1>Policy decision monitoring</h1>
          <p className="muted">
            Current per-agent policy snapshots and backend-recorded actionable
            decisions. Evaluation remains on agents; this view never evaluates policy.
          </p>
        </div>
        <div className="badge-row">
          <Badge tone="info">Read-only view</Badge>
          {data.kill_switch_enabled_count > 0 ? (
            <Badge tone="danger">
              {formatNumber(data.kill_switch_enabled_count)} kill switch
              {data.kill_switch_enabled_count === 1 ? "" : "es"} enabled
            </Badge>
          ) : (
            <Badge tone="ok">No kill switches enabled</Badge>
          )}
        </div>
      </div>

      {error && <ErrorBanner message={error} code={errorCode} stale onRetry={refresh} />}

      <div className="stat-grid stat-grid-compact">
        <StatCard
          label="Agents with policy"
          value={formatNumber(data.nodes.length)}
          hint="Current policy versions from backend"
          tone="info"
        />
        <StatCard
          label="Kill switches enabled"
          value={formatNumber(data.kill_switch_enabled_count)}
          hint="Emergency execution block active"
          tone={data.kill_switch_enabled_count > 0 ? "danger" : "ok"}
        />
        <StatCard
          label="Execute decisions"
          value={formatNumber(data.decision_outcomes.execute ?? 0)}
          hint="Recorded actionable mitigation operations"
          tone="ok"
        />
        <StatCard
          label="Approval-required decisions"
          value={formatNumber(data.decision_outcomes.approval_required ?? 0)}
          hint="Recorded actionable mitigation operations"
          tone="warn"
        />
        <StatCard
          label="Blocked action events"
          value={formatNumber(
            Object.values(data.blocked_reasons).reduce((sum, value) => sum + value, 0),
          )}
          hint="Mirrored local agent audit events"
          tone="danger"
        />
      </div>

      <Panel title="Agent policy snapshots">
        <div className="table-wrap" role="region" aria-label="Agent policy snapshots" tabIndex={0}>
          <table className="data-table data-table-wide">
            <thead>
              <tr>
                <th>Agent</th>
                <th>Status</th>
                <th>Mode</th>
                <th>Policy version</th>
                <th>Kill switch</th>
                <th>Allowlist</th>
                <th>Last heartbeat</th>
              </tr>
            </thead>
            <tbody>
              {data.nodes.map((node) => (
                <tr key={node.node_id}>
                  <td>
                    <strong>{node.name}</strong>
                  </td>
                  <td>
                    <StatusBadge value={node.status} />
                  </td>
                  <td>
                    <StatusBadge value={node.mode} />
                  </td>
                  <td>v{node.policy_version}</td>
                  <td>
                    <Badge tone={node.kill_switch ? "danger" : "ok"}>
                      {node.kill_switch ? "Enabled" : "Disabled"}
                    </Badge>
                  </td>
                  <td>
                    {node.allowlist.length ? (
                      <span className="chip-list">
                        {node.allowlist.map((entry) => (
                          <code key={entry}>{entry}</code>
                        ))}
                      </span>
                    ) : (
                      <span className="muted">Empty</span>
                    )}
                  </td>
                  <td>
                    <div>
                      {node.heartbeat_age_seconds === null
                        ? "No heartbeat"
                        : `${formatDuration(node.heartbeat_age_seconds)} ago`}
                    </div>
                    <div className="muted small">
                      {formatDateTime(node.last_heartbeat_at)}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <div className="grid-two">
        <Panel
          title="Policy decision outcomes"
          subtitle="Actionable central outcomes only; NO_ACTION decisions stay agent-local"
        >
          <DonutChart
            centerLabel="Decisions"
            items={sortedEntries(data.decision_outcomes).map(([label, value]) => ({
              label,
              value,
              tone: label === "execute" ? "ok" : "warn",
            }))}
            emptyMessage="No actionable policy decisions have been registered."
          />
        </Panel>
        <Panel
          title="Blocked execution reasons"
          subtitle="Mirrored local audit events (action.execution_blocked)"
        >
          <BarList
            items={sortedEntries(data.blocked_reasons).map(([label, value]) => ({
              label,
              value,
              tone: "danger",
            }))}
            emptyMessage="No blocked action events have been uploaded."
          />
        </Panel>
      </div>

      <div className="grid-two">
        <Panel title="Approval status distribution">
          <BarList
            items={sortedEntries(data.approval_statuses).map(([label, value]) => ({
              label,
              value,
              tone: label === "approved" ? "ok" : label === "rejected" ? "danger" : "warn",
            }))}
            emptyMessage="No approval records are stored."
          />
        </Panel>
        <Panel
          title="Recent policy decisions & changes"
          subtitle="Policy updates, kill-switch changes and blocked execution audit events"
        >
          {policyEvents.data?.items.length ? (
            <ul className="compact-timeline">
              {policyEvents.data.items.map((event) => (
                <li key={event.event_id}>
                  <span
                    className={`timeline-dot timeline-dot-${event.category}`}
                    aria-hidden="true"
                  />
                  <div>
                    <div className="timeline-head">
                      <strong>{event.summary}</strong>
                      <span className="muted small">{formatDateTime(event.occurred_at)}</span>
                    </div>
                    <span className="muted small">
                      {event.node_name ? `${event.node_name} · ` : ""}
                      {humanize(event.actor_type)} · {event.action}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          ) : policyEvents.error ? (
            <ErrorBanner
              message={policyEvents.error}
              code={policyEvents.errorCode}
              onRetry={policyEvents.refresh}
            />
          ) : (
            <EmptyState message="No policy events have been recorded." />
          )}
        </Panel>
      </div>

      <Panel title="Availability & interpretation">
        <AvailabilityList items={data.availability} />
      </Panel>
    </div>
  );
}
