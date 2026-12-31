import { useMemo, useState } from "react";

import type { PageProps } from "../pageTypes";
import { usePolling } from "../usePolling";
import type {
  ActivityList,
  OverviewResponse,
  ThreatReportList,
  ThreatReportRecord,
} from "../types";
import { formatDateTime, formatNumber, humanize, sortedEntries } from "../format";
import { BarList } from "../components/Charts";
import {
  AvailabilityList,
  Badge,
  EmptyState,
  ErrorBanner,
  LoadingState,
  Panel,
  StatCard,
} from "../components/ui";
import {
  ThreatReportDrawer,
  ThreatReportsTable,
} from "../components/ThreatReportsTable";

export function IntelligenceSharingPage({ token, refreshMs }: PageProps) {
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const reports = usePolling<ThreatReportList>(
    "/threat-reports",
    token,
    { limit: 200, search: search || undefined, severity: severity || undefined },
    { intervalMs: refreshMs },
  );
  const activity = usePolling<ActivityList>(
    "/activity",
    token,
    { category: "intelligence", limit: 30 },
    { intervalMs: refreshMs },
  );
  const overview = usePolling<OverviewResponse>("/overview", token, null, {
    intervalMs: refreshMs,
  });
  const detail = usePolling<ThreatReportRecord>(
    selectedId ? `/threat-reports/${encodeURIComponent(selectedId)}` : null,
    token,
    null,
    { intervalMs: refreshMs, enabled: selectedId !== null },
  );

  const originCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const report of reports.data?.items ?? []) {
      counts[report.origin_node_name] = (counts[report.origin_node_name] ?? 0) + 1;
    }
    return counts;
  }, [reports.data]);

  const reportsByNode = useMemo(() => {
    const map = new Map<string, ThreatReportRecord>();
    for (const report of reports.data?.items ?? []) {
      if (!map.has(report.origin_node_name)) {
        map.set(report.origin_node_name, report);
      }
    }
    return map;
  }, [reports.data]);

  const sharingAvailability = (overview.data?.availability ?? []).filter((item) =>
    ["shared_report_delivery_receipts", "rejected_threat_reports"].includes(item.source),
  );

  const error = reports.error ?? activity.error ?? overview.error;
  const errorCode = reports.errorCode ?? activity.errorCode ?? overview.errorCode;

  return (
    <div className="page-stack">
      <div className="page-intro">
        <div>
          <p className="eyebrow">Shared threat intelligence</p>
          <h1>Threat intelligence sharing</h1>
          <p className="muted">
            Trusted signed reports available for pull-based sharing to other agents,
            with origin attribution and verification evidence.
          </p>
        </div>
        {reports.data && (
          <div className="badge-row">
            <Badge tone="ok">{formatNumber(reports.data.trusted_count)} trusted reports</Badge>
            <Badge tone="info">Pull-based sharing</Badge>
          </div>
        )}
      </div>

      {error && (
        <ErrorBanner
          message={error}
          code={errorCode}
          stale={!!(reports.data || activity.data || overview.data)}
          onRetry={() => {
            reports.refresh();
            activity.refresh();
            overview.refresh();
          }}
        />
      )}

      {reports.data && (
        <div className="stat-grid stat-grid-compact">
          <StatCard
            label="Trusted reports available"
            value={formatNumber(reports.data.trusted_count)}
            hint="Verified signed reports stored centrally"
            tone="ok"
          />
          <StatCard
            label="Reporting agents sharing"
            value={formatNumber(Object.keys(originCounts).length)}
            hint="Distinct origins in latest 200 reports"
            tone="info"
          />
          <StatCard
            label="Intelligence events"
            value={activity.data ? formatNumber(activity.data.page.total) : "—"}
            hint={
              activity.error
                ? "Intelligence activity unavailable"
                : activity.data
                  ? "Recorded threat_report.recorded events"
                  : "Loading intelligence events…"
            }
            tone="purple"
          />
          <StatCard
            label="Delivery receipts"
            value="Unavailable"
            unavailableReason="Sharing is pull-based; receivers do not upload read receipts."
            tone="neutral"
          />
        </div>
      )}

      <div className="grid-two">
        <Panel
          title="Reporting agents"
          subtitle="Latest verified reports grouped by origin (up to 200 loaded)"
        >
          {!reports.data ? (
            <LoadingState />
          ) : (
            <BarList
              items={sortedEntries(originCounts).map(([label, value]) => ({
                label,
                value,
                tone: "info",
              }))}
              emptyMessage="No shared reports are available yet."
              showPercent
            />
          )}
          {reportsByNode.size > 0 && (
            <p className="muted small">
              Origins: {Array.from(reportsByNode.keys()).sort().join(", ")}
            </p>
          )}
        </Panel>
        <Panel title="Shared severity mix" subtitle="All stored verified reports">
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
            />
          ) : (
            <LoadingState />
          )}
        </Panel>
      </div>

      <Panel
        title="Shared reports"
        subtitle="Each report was signature-verified on ingest before becoming shareable"
        actions={
          <div className="inline-filters">
            <select
              value={severity}
              aria-label="Severity filter"
              onChange={(event) => setSeverity(event.target.value)}
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <input
              type="search"
              value={searchInput}
              placeholder="Search shared reports…"
              onChange={(event) => setSearchInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") setSearch(searchInput.trim());
              }}
            />
            <button
              type="button"
              className="button button-secondary"
              onClick={() => setSearch(searchInput.trim())}
            >
              Search
            </button>
          </div>
        }
      >
        {!reports.data && !reports.error ? (
          <LoadingState />
        ) : !reports.data ? null : reports.data.items.length === 0 ? (
          <EmptyState
            title="No shared intelligence"
            message="Verified reports submitted by registered agents will appear here."
          />
        ) : (
          <ThreatReportsTable items={reports.data.items} onSelect={setSelectedId} />
        )}
      </Panel>

      <div className="grid-two">
        <Panel
          title="Intelligence sharing timeline"
          subtitle="New report, signature verification and advisory activity"
        >
          {!activity.data && !activity.error ? (
            <LoadingState />
          ) : activity.data?.items.length ? (
            <ul className="compact-timeline">
              {activity.data.items.map((event) => (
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
                    <div className="timeline-meta">
                      <span className="badge badge-neutral">{humanize(event.category)}</span>
                      {event.node_name && (
                        <span className="muted small">Origin {event.node_name}</span>
                      )}
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="empty-inline">
              No intelligence-sharing events recorded. New signed reports will appear
              as they are verified.
            </p>
          )}
        </Panel>
        <Panel title="Sharing coverage & limits">
          <AvailabilityList
            items={
              sharingAvailability.length
                ? sharingAvailability
                : [
                    {
                      source: "shared_report_delivery_receipts",
                      available: false,
                      reason:
                        "Sharing is pull-based; receivers do not upload read receipts, so per-receiver delivery confirmation is not available.",
                    },
                    {
                      source: "rejected_threat_reports",
                      available: false,
                      reason:
                        "Rejected report submissions are rejected at the API boundary and are not persisted by the backend.",
                    },
                  ]
            }
          />
        </Panel>
      </div>

      <ThreatReportDrawer
        open={selectedId !== null}
        detail={detail.data}
        detailError={detail.error}
        loading={detail.status === "loading"}
        onClose={() => setSelectedId(null)}
      />
    </div>
  );
}
