import { useState } from "react";

import type { PageProps } from "../pageTypes";
import { usePolling } from "../usePolling";
import type { ThreatReportList, ThreatReportRecord } from "../types";
import { formatNumber, humanize, sortedEntries } from "../format";
import { BarList } from "../components/Charts";
import {
  Badge,
  EmptyState,
  ErrorBanner,
  LoadingState,
  Pagination,
  Panel,
  StatCard,
} from "../components/ui";
import {
  ThreatReportDrawer,
  ThreatReportsTable,
} from "../components/ThreatReportsTable";

const PAGE_SIZE = 20;

export function ThreatsPage({ token, refreshMs }: PageProps) {
  const [severity, setSeverity] = useState("");
  const [node, setNode] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const params = {
    severity: severity || undefined,
    node: node.trim() || undefined,
    search: search || undefined,
    limit: PAGE_SIZE,
    offset,
  };
  const { data, error, errorCode, refresh } = usePolling<ThreatReportList>(
    "/threat-reports",
    token,
    params,
    { intervalMs: refreshMs },
  );
  const detail = usePolling<ThreatReportRecord>(
    selectedId ? `/threat-reports/${encodeURIComponent(selectedId)}` : null,
    token,
    null,
    { intervalMs: refreshMs, enabled: selectedId !== null },
  );

  const applySearch = () => {
    setSearch(searchInput.trim());
    setOffset(0);
  };

  return (
    <div className="page-stack">
      <div className="page-intro">
        <div>
          <p className="eyebrow">Verified intelligence</p>
          <h1>Threat report monitoring</h1>
          <p className="muted">
            Signed threat reports with live Ed25519 verification status, severity
            and reporting agent attribution.
          </p>
        </div>
        {data && (
          <div className="badge-row">
            <Badge tone="ok">Trusted store: {formatNumber(data.trusted_count)}</Badge>
            <Badge tone="warn">
              Rejected submissions: unavailable
            </Badge>
          </div>
        )}
      </div>

      {data && (
        <>
          <div className="stat-grid stat-grid-compact stat-grid-six">
            <StatCard
              label="Reports in view"
              value={formatNumber(data.page.total)}
              hint={`of ${formatNumber(data.trusted_count)} stored verified reports`}
              tone="info"
            />
            {["critical", "high", "medium", "low"].map((level) => (
              <StatCard
                key={level}
                label={`${humanize(level)} severity`}
                value={formatNumber(data.severity_counts[level] ?? 0)}
                hint="All stored reports by severity"
                tone={level === "critical" || level === "high" ? "danger" : level === "medium" ? "warn" : "info"}
              />
            ))}
            <StatCard
              label="Rejected reports"
              value="Unavailable"
              unavailableReason={data.rejected.reason}
              tone="neutral"
            />
          </div>
          <div className="grid-two">
            <Panel title="Severity distribution">
              <BarList
                items={sortedEntries(data.severity_counts).map(([label, value]) => ({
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
            </Panel>
            <Panel title="Verified vs rejected intelligence">
              <div className="donut-legend standalone">
                <div className="donut-legend-row">
                  <span>Verified reports stored</span>
                  <strong>{formatNumber(data.trusted_count)}</strong>
                </div>
                <div className="donut-legend-row">
                  <span>Rejected submissions</span>
                  <strong>
                    <Badge tone="warn">Unavailable</Badge>
                  </strong>
                </div>
              </div>
              <p className="muted small">
                {data.rejected.reason}
              </p>
            </Panel>
          </div>
        </>
      )}

      <Panel
        title="Filter reports"
        subtitle="Backend filters by reporting agent, severity and free-text search"
      >
        <div className="filter-row">
          <label>
            <span>Severity</span>
            <select
              value={severity}
              onChange={(event) => {
                setSeverity(event.target.value);
                setOffset(0);
              }}
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </label>
          <label>
            <span>Reporting agent</span>
            <input
              value={node}
              placeholder="node-a"
              onChange={(event) => {
                setNode(event.target.value);
                setOffset(0);
              }}
            />
          </label>
          <label className="filter-grow">
            <span>Search</span>
            <input
              type="search"
              value={searchInput}
              placeholder="indicator, title, rule or report ID…"
              onChange={(event) => setSearchInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") applySearch();
              }}
            />
          </label>
          <div className="filter-actions">
            <button type="button" className="button button-primary" onClick={applySearch}>
              Apply
            </button>
            <button
              type="button"
              className="button button-secondary"
              onClick={() => {
                setSeverity("");
                setNode("");
                setSearchInput("");
                setSearch("");
                setOffset(0);
              }}
            >
              Reset
            </button>
          </div>
        </div>
      </Panel>

      {error && (
        <ErrorBanner message={error} code={errorCode} stale={!!data} onRetry={refresh} />
      )}

      <Panel title="Signed threat reports">
        {!data && !error ? (
          <LoadingState />
        ) : !data ? null : data.items.length === 0 ? (
          <EmptyState
            title="No threat reports match"
            message="No verified signed reports were returned for the current filters."
          />
        ) : (
          <>
            <ThreatReportsTable items={data.items} onSelect={setSelectedId} />
            <Pagination page={data.page} onOffset={setOffset} />
          </>
        )}
      </Panel>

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
