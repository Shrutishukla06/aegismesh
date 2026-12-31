import { useState } from "react";

import type { PageProps } from "../pageTypes";
import { usePolling } from "../usePolling";
import type { AnalyticsResponse } from "../types";
import {
  formatDateTime,
  formatNumber,
  formatPercent,
  humanize,
  sortedEntries,
} from "../format";
import { BarList, DonutChart, InlineNotice, TimeSeriesChart } from "../components/Charts";
import {
  AvailabilityList,
  ErrorBanner,
  LoadingState,
  Panel,
  StatCard,
} from "../components/ui";

const WINDOW_OPTIONS = [
  { value: 24, label: "Last 24 hours" },
  { value: 72, label: "Last 72 hours" },
  { value: 168, label: "Last 7 days" },
  { value: 720, label: "Last 30 days" },
  { value: 2160, label: "Last 90 days" },
];

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

function severityTone(label: string) {
  if (label === "critical" || label === "high") return "danger" as const;
  if (label === "medium") return "warn" as const;
  if (label === "low") return "info" as const;
  return "neutral" as const;
}

function orderedSeverities(record: Record<string, number>): Array<[string, number]> {
  const known = SEVERITY_ORDER.filter((key) => key in record).map(
    (key) => [key, record[key]] as [string, number],
  );
  const extra = sortedEntries(record).filter(([key]) => !SEVERITY_ORDER.includes(key));
  return [...known, ...extra];
}

export function AnalyticsPage({ token, refreshMs }: PageProps) {
  const [windowHours, setWindowHours] = useState(168);

  const { data, error, errorCode, refresh } = usePolling<AnalyticsResponse>(
    "/analytics",
    token,
    { window_hours: windowHours },
    { intervalMs: refreshMs },
  );

  if (!data && !error) {
    return <LoadingState label="Loading system analytics from backend…" />;
  }
  if (!data) {
    return (
      <ErrorBanner
        message={error ?? "Analytics unavailable."}
        code={errorCode}
        onRetry={refresh}
      />
    );
  }

  const windowTotals = data.buckets.reduce(
    (accumulator, bucket) => ({
      detections: accumulator.detections + bucket.detections,
      threat_reports: accumulator.threat_reports + bucket.threat_reports,
      blocked_actions: accumulator.blocked_actions + bucket.blocked_actions,
    }),
    { detections: 0, threat_reports: 0, blocked_actions: 0 },
  );

  const availability = data.agent_availability;
  const policy = data.policy_decisions;
  const mitigation = data.mitigation;
  const recovery = data.recovery;
  const hasPolicyDecisions =
    policy.available &&
    (policy.decision_outcomes.execute > 0 ||
      policy.decision_outcomes.approval_required > 0);

  return (
    <div className="page-stack">
      <div className="page-intro">
        <div>
          <p className="eyebrow">Measured from stored records</p>
          <h1>System analytics</h1>
          <p className="muted">
            Real backend aggregations. Unavailable metrics are shown as unavailable and
            are never rendered as zero. Window starts{" "}
            {formatDateTime(data.window_start)} (server time).
          </p>
        </div>
        <label className="window-select">
          <span>Window</span>
          <select
            value={windowHours}
            onChange={(event) => setWindowHours(Number(event.target.value))}
          >
            {WINDOW_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </label>
      </div>

      {error && (
        <ErrorBanner message={error} code={errorCode} stale onRetry={refresh} />
      )}

      <div className="stat-grid stat-grid-six">
        <StatCard
          label="Detections in window"
          value={formatNumber(windowTotals.detections)}
          hint="Sum of recorded detection buckets"
          tone="info"
        />
        <StatCard
          label="Threat reports in window"
          value={formatNumber(windowTotals.threat_reports)}
          hint="Sum of recorded report buckets"
          tone="purple"
        />
        <StatCard
          label="Blocked actions in window"
          value={formatNumber(windowTotals.blocked_actions)}
          hint="Local agent execution_blocked audit events"
          tone={windowTotals.blocked_actions > 0 ? "danger" : "neutral"}
        />
        <StatCard
          label="Agent availability"
          value={
            availability.available
              ? formatPercent(availability.availability_percent)
              : "Unavailable"
          }
          unavailableReason={
            availability.available ? null : availability.reason
          }
          hint={`${formatNumber(availability.online)} of ${formatNumber(availability.registered)} registered agents online`}
          tone={
            availability.available && (availability.availability_percent ?? 0) > 0
              ? "ok"
              : "warn"
          }
        />
        <StatCard
          label="Mitigation success rate"
          value={
            mitigation.success_rate_available
              ? formatPercent(mitigation.success_rate_percent)
              : "Unavailable"
          }
          unavailableReason={
            mitigation.success_rate_available ? null : mitigation.success_rate_reason
          }
          hint="Succeeded + recovered of completed outcomes"
          tone={
            mitigation.success_rate_available &&
            (mitigation.success_rate_percent ?? 0) >= 50
              ? "ok"
              : "warn"
          }
        />
        <StatCard
          label="Retries recorded"
          value={formatNumber(mitigation.retries_total)}
          hint={`${formatNumber(mitigation.attempts_total)} total execution attempts`}
          tone={mitigation.retries_total > 0 ? "warn" : "neutral"}
        />
      </div>

      <Panel
        title="Threat activity over time"
        subtitle={`${formatNumber(data.window_hours)}-hour window · ${data.buckets.length} buckets of ${Math.round(data.bucket_seconds / 60)} minutes`}
      >
        <TimeSeriesChart
          buckets={data.buckets}
          bucketSeconds={data.bucket_seconds}
        />
      </Panel>

      <div className="grid-two">
        <Panel
          title="Detection severity distribution"
          subtitle="Detections received in the selected window"
        >
          <DonutChart
            centerLabel="Detections"
            items={orderedSeverities(data.severity_distribution.detections).map(
              ([label, value]) => ({
                label,
                value,
                tone: severityTone(label),
              }),
            )}
            emptyMessage="No detections were recorded in this window."
          />
        </Panel>
        <Panel
          title="Threat report severity distribution"
          subtitle="Verified reports received in the selected window"
        >
          <DonutChart
            centerLabel="Reports"
            items={orderedSeverities(data.severity_distribution.threat_reports).map(
              ([label, value]) => ({
                label,
                value,
                tone: severityTone(label),
              }),
            )}
            emptyMessage="No threat reports were recorded in this window."
          />
        </Panel>
      </div>

      <div className="grid-two">
        <Panel
          title="Agent availability"
          subtitle="Online registered agents vs all registered agents"
        >
          {availability.total === 0 ? (
            <p className="empty-inline">No agents exist in the backend yet.</p>
          ) : (
            <>
              <DonutChart
                centerLabel="Agents"
                items={[
                  { label: "online", value: availability.online, tone: "ok" },
                  { label: "offline", value: availability.offline, tone: "warn" },
                  { label: "pending", value: availability.pending, tone: "neutral" },
                  { label: "revoked", value: availability.revoked, tone: "danger" },
                ]}
                emptyMessage="No status values are available."
              />
              {availability.available ? (
                <div className="metric-strip">
                  <span>
                    Availability: <strong>{formatPercent(availability.availability_percent)}</strong>
                  </span>
                  <span>
                    Registered: <strong>{formatNumber(availability.registered)}</strong>
                  </span>
                  <span>
                    Total nodes: <strong>{formatNumber(availability.total)}</strong>
                  </span>
                </div>
              ) : (
                <InlineNotice tone="warn">
                  Availability percentage unavailable: {availability.reason}
                </InlineNotice>
              )}
            </>
          )}
        </Panel>

        <Panel
          title="Policy decision distribution"
          subtitle="Actionable central decisions in the selected window"
        >
          {!policy.available ? (
            <InlineNotice tone="warn">
              Policy decision analytics unavailable: {policy.reason ?? "Unknown reason."}
            </InlineNotice>
          ) : (
            <>
              <div className="split-panels">
                <DonutChart
                  centerLabel="Decisions"
                  items={sortedEntries(policy.decision_outcomes).map(([label, value]) => ({
                    label,
                    value,
                    tone: label === "execute" ? "ok" : "warn",
                  }))}
                  emptyMessage="No actionable decisions were recorded in this window."
                />
                <BarList
                  items={sortedEntries(policy.blocked_reasons).map(([label, value]) => ({
                    label,
                    value,
                    tone: "danger",
                  }))}
                  emptyMessage="No blocked execution events in this window."
                />
              </div>
              {!hasPolicyDecisions && (
                <p className="muted small">
                  NO_ACTION decisions are evaluated and recorded agent-locally and are
                  not uploaded, so only execute/approval_required decisions are counted
                  here.
                </p>
              )}
            </>
          )}
        </Panel>
      </div>

      <div className="grid-two">
        <Panel
          title="Mitigation outcomes"
          subtitle="Lifecycle states across all recorded operations"
        >
          <div className="split-panels">
            <div>
              <h3>Terminal outcomes</h3>
              <BarList
                items={sortedEntries(mitigation.terminal_outcomes).map(([label, value]) => ({
                  label,
                  value,
                  tone:
                    label === "succeeded" || label === "recovered"
                      ? "ok"
                      : label === "failed" || label === "rejected"
                        ? "danger"
                        : "neutral",
                }))}
                emptyMessage="No completed mitigation operations."
              />
            </div>
            <div>
              <h3>Current states</h3>
              <BarList
                items={sortedEntries(mitigation.states).filter(([, value]) => value > 0).map(([label, value]) => ({
                  label,
                  value,
                  tone:
                    label === "succeeded" || label === "recovered"
                      ? "ok"
                      : label === "failed" || label === "recovery_required" || label === "rejected"
                        ? "danger"
                        : label === "ready" || label === "executing" || label === "approved"
                          ? "info"
                          : "neutral",
                }))}
                emptyMessage="No mitigation operations have been registered."
              />
            </div>
          </div>
          <h3>Attempt outcomes</h3>
          <BarList
            items={sortedEntries(mitigation.attempts_by_status).map(([label, value]) => ({
              label,
              value,
              tone: label === "succeeded" ? "ok" : label === "failed" || label === "uncertain" ? "danger" : "info",
            }))}
            emptyMessage="No execution attempts have been claimed."
          />
        </Panel>

        <Panel
          title="Recovery & retry statistics"
          subtitle="Current recovery obligations and activity recorded in the window"
        >
          <div className="stat-grid stat-grid-tight">
            <StatCard
              label="Recovery required now"
              value={formatNumber(recovery.current_recovery_required)}
              tone={recovery.current_recovery_required > 0 ? "danger" : "ok"}
            />
            <StatCard
              label="Recovered total"
              value={formatNumber(recovery.recovered_total)}
              tone="ok"
            />
            <StatCard
              label="Uncertain attempts"
              value={formatNumber(recovery.uncertain_attempts)}
              hint="Claimed attempts with unknown outcome"
              tone={recovery.uncertain_attempts > 0 ? "danger" : "neutral"}
            />
            <StatCard
              label="Recovery events in window"
              value={formatNumber(recovery.recovery_required_events_in_window)}
              tone="warn"
            />
            <StatCard
              label="Retry requests in window"
              value={formatNumber(recovery.retry_requests_in_window)}
              tone="warn"
            />
            <StatCard
              label="Recovery decisions in window"
              value={formatNumber(recovery.recovery_decisions_in_window)}
              tone="info"
            />
          </div>
          <p className="muted small">
            A claimed attempt whose outcome was never reported stays uncertain and
            requires an explicit operator recovery decision; it is never auto-marked as
            successful.
          </p>
        </Panel>
      </div>

      <Panel title="Analytics availability & interpretation">
        <AvailabilityList
          items={data.availability}
          title="Data sources and derived metrics"
        />
      </Panel>
    </div>
  );
}
