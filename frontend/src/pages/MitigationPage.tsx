import { useState } from "react";

import type { PageProps } from "../pageTypes";
import { usePolling } from "../usePolling";
import type { OperationDetail, OperationList } from "../types";
import {
  formatDateTime,
  formatNumber,
  formatRelative,
  humanize,
  shortId,
} from "../format";
import {
  LIFECYCLE_STATE_ORDER,
  lifecycleStateTone,
} from "../dashboardView";
import {
  Badge,
  Drawer,
  EmptyState,
  ErrorBanner,
  JsonDetails,
  KeyValueList,
  LoadingState,
  Pagination,
  Panel,
  StatCard,
  StatusBadge,
} from "../components/ui";

const PAGE_SIZE = 20;

function OperationDetailContent({
  detail,
  error,
  loading,
}: {
  detail: OperationDetail | null;
  error: string | null;
  loading: boolean;
}) {
  if (loading && !detail) return <LoadingState label="Loading operation detail…" />;
  if (error && !detail) return <ErrorBanner message={error} />;
  if (!detail) return <EmptyState message="No operation detail available." />;
  return (
    <div className="drawer-stack">
      {error && <ErrorBanner message={error} stale />}
      <div className="badge-row">
        <StatusBadge value={detail.state} />
        <Badge tone={detail.approval_required ? "warn" : "info"}>
          {humanize(detail.decision_outcome)}
        </Badge>
        {detail.observed_state && (
          <Badge tone="purple">Observed: {humanize(detail.observed_state)}</Badge>
        )}
      </div>
      <KeyValueList
        entries={[
          { label: "Action ID", value: <code>{detail.action_id}</code> },
          { label: "Decision ID", value: <code>{detail.decision_id}</code> },
          { label: "Report ID", value: <code>{detail.report_id}</code> },
          { label: "Node", value: detail.node_name || shortId(detail.node_id) },
          { label: "Threat indicator", value: <code>{detail.threat_indicator}</code> },
          { label: "Action type", value: detail.action_type },
          { label: "Policy version", value: `v${detail.policy_version}` },
          { label: "Approval required", value: detail.approval_required ? "Yes" : "No" },
          { label: "Requested", value: formatDateTime(detail.requested_at) },
          { label: "Updated", value: formatDateTime(detail.updated_at) },
          { label: "Execution started", value: formatDateTime(detail.execution_started_at) },
          { label: "Terminal at", value: formatDateTime(detail.terminal_at) },
          {
            label: "Attempts",
            value: `${detail.retry.attempt_count} / ${detail.retry.max_attempts}`,
          },
          {
            label: "Retry eligible",
            value: detail.retry.retry_eligible ? "Yes" : "No",
          },
          { label: "Next retry", value: formatDateTime(detail.retry.next_retry_at) },
          {
            label: "Last failure",
            value:
              detail.retry.last_failure_code ?? detail.retry.last_failure_class ?? "—",
          },
          {
            label: "Permitted recovery actions",
            value: detail.permitted_recovery_actions.length
              ? detail.permitted_recovery_actions.map(humanize).join(", ")
              : "None",
          },
        ]}
      />

      <h3>Lifecycle transitions</h3>
      {detail.transitions.length === 0 ? (
        <p className="empty-inline">No transitions recorded.</p>
      ) : (
        <ol className="transition-list">
          {detail.transitions.map((transition) => (
            <li key={transition.transition_id}>
              <div className="transition-head">
                <StatusBadge value={transition.new_state} />
                <span className="muted small">
                  {formatDateTime(transition.occurred_at)}
                </span>
              </div>
              <p className="small">
                {transition.previous_state
                  ? `${humanize(transition.previous_state)} → ${humanize(transition.new_state)}`
                  : humanize(transition.new_state)}{" "}
                · {humanize(transition.reason_code)} ·{" "}
                {humanize(transition.actor_type)}
                {transition.actor_id ? ` (${transition.actor_id})` : ""}
              </p>
              {Object.keys(transition.details).length > 0 && (
                <JsonDetails value={transition.details} />
              )}
            </li>
          ))}
        </ol>
      )}

      <h3>Execution attempts</h3>
      {detail.attempts.length === 0 ? (
        <p className="empty-inline">No execution attempts claimed yet.</p>
      ) : (
        <div className="table-wrap" role="region" aria-label="Execution attempts" tabIndex={0}>
          <table className="data-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Status</th>
                <th>Claimed</th>
                <th>Reported</th>
                <th>Failure / block</th>
              </tr>
            </thead>
            <tbody>
              {detail.attempts.map((attempt) => (
                <tr key={attempt.attempt_id}>
                  <td>{attempt.attempt_number}</td>
                  <td>
                    <StatusBadge value={attempt.status} />
                  </td>
                  <td>{formatDateTime(attempt.claimed_at)}</td>
                  <td>{formatDateTime(attempt.reported_at)}</td>
                  <td>
                    {attempt.failure_code ?? attempt.failure_class ?? attempt.block_id ?? "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {Object.keys(detail.observed_details).length > 0 && (
        <>
          <h3>Observed execution evidence</h3>
          <JsonDetails value={detail.observed_details} />
        </>
      )}
      <p className="muted small">
        Read-only lifecycle view. Recovery decisions and retries are performed
        exclusively through authenticated operator APIs/CLI, never from this dashboard.
      </p>
    </div>
  );
}

export function MitigationPage({ token, refreshMs }: PageProps) {
  const [stateFilter, setStateFilter] = useState("");
  const [nodeFilter, setNodeFilter] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const params = {
    state: stateFilter || undefined,
    node: nodeFilter.trim() || undefined,
    search: search || undefined,
    limit: PAGE_SIZE,
    offset,
  };
  const { data, error, errorCode, refresh } = usePolling<OperationList>(
    "/operations",
    token,
    params,
    { intervalMs: refreshMs },
  );
  const detail = usePolling<OperationDetail>(
    selectedId ? `/operations/${encodeURIComponent(selectedId)}` : null,
    token,
    null,
    { intervalMs: refreshMs, enabled: selectedId !== null },
  );

  return (
    <div className="page-stack">
      <div className="page-intro">
        <div>
          <p className="eyebrow">Simulated mitigation lifecycle</p>
          <h1>Mitigation lifecycle monitoring</h1>
          <p className="muted">
            Retries, attempts, recovery-required operations and execution outcomes for
            simulated blocks coordinated by the backend. No real firewall or OS change
            is performed.
          </p>
        </div>
        <div className="badge-row">
          <Badge tone="info">Simulation only</Badge>
          {data && (
            <Badge tone={(data.state_counts.recovery_required ?? 0) > 0 ? "danger" : "ok"}>
              {formatNumber(data.state_counts.recovery_required ?? 0)} recovery required
            </Badge>
          )}
        </div>
      </div>

      {data && (
        <>
          <div className="stat-grid stat-grid-compact">
            <StatCard
              label="Operations in view"
              value={formatNumber(data.page.total)}
              hint={`${formatNumber(Object.values(data.state_counts).reduce((sum, value) => sum + value, 0))} total stored`}
              tone="info"
            />
            <StatCard
              label="Recovery required"
              value={formatNumber(data.state_counts.recovery_required ?? 0)}
              hint="Requires explicit operator recovery decision"
              tone={(data.state_counts.recovery_required ?? 0) > 0 ? "danger" : "ok"}
            />
            <StatCard
              label="Executing"
              value={formatNumber(data.state_counts.executing ?? 0)}
              hint="Claimed by owning agent"
              tone="info"
            />
            <StatCard
              label="Failed"
              value={formatNumber(data.state_counts.failed ?? 0)}
              hint="May be retry-eligible"
              tone={(data.state_counts.failed ?? 0) > 0 ? "warn" : "neutral"}
            />
            <StatCard
              label="Succeeded / recovered"
              value={formatNumber(
                (data.state_counts.succeeded ?? 0) +
                  (data.state_counts.recovered ?? 0),
              )}
              hint="Completed simulated blocks"
              tone="ok"
            />
          </div>
          <Panel
            title="Operation lifecycle states"
            subtitle="Real operation counts across the full backend lifecycle"
          >
            <div className="lifecycle-board">
              {LIFECYCLE_STATE_ORDER.map((state) => {
                const count = data.state_counts[state] ?? 0;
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
        </>
      )}

      <Panel title="Filter operations">
        <div className="filter-row">
          <label>
            <span>Lifecycle state</span>
            <select
              value={stateFilter}
              onChange={(event) => {
                setStateFilter(event.target.value);
                setOffset(0);
              }}
            >
              <option value="">All states</option>
              {[
                "requested",
                "policy_validation",
                "awaiting_approval",
                "approved",
                "rejected",
                "ready",
                "executing",
                "succeeded",
                "failed",
                "cancelled",
                "recovery_required",
                "recovered",
              ].map((state) => (
                <option key={state} value={state}>
                  {humanize(state)}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>Node</span>
            <input
              value={nodeFilter}
              placeholder="node-a"
              onChange={(event) => {
                setNodeFilter(event.target.value);
                setOffset(0);
              }}
            />
          </label>
          <label className="filter-grow">
            <span>Search</span>
            <input
              type="search"
              value={searchInput}
              placeholder="indicator, action ID or node…"
              onChange={(event) => setSearchInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") {
                  setSearch(searchInput.trim());
                  setOffset(0);
                }
              }}
            />
          </label>
          <div className="filter-actions">
            <button
              type="button"
              className="button button-primary"
              onClick={() => {
                setSearch(searchInput.trim());
                setOffset(0);
              }}
            >
              Apply
            </button>
            <button
              type="button"
              className="button button-secondary"
              onClick={() => {
                setStateFilter("");
                setNodeFilter("");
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

      <Panel title="Mitigation operations">
        {!data && !error ? (
          <LoadingState />
        ) : !data ? null : data.items.length === 0 ? (
          <EmptyState
            title="No operations match"
            message="No orchestrated mitigation operations were returned for these filters."
          />
        ) : (
          <>
            <div className="table-wrap" role="region" aria-label="Mitigation operations" tabIndex={0}>
              <table className="data-table data-table-wide">
                <thead>
                  <tr>
                    <th>Operation / indicator</th>
                    <th>Node</th>
                    <th>Decision</th>
                    <th>State</th>
                    <th>Attempts & retry</th>
                    <th>Result</th>
                    <th>Updated</th>
                    <th aria-label="Open details" />
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((operation) => (
                    <tr
                      key={operation.action_id}
                      className="clickable-row"
                      tabIndex={0}
                      aria-label={`Open details for operation ${operation.action_id}`}
                      onClick={() => setSelectedId(operation.action_id)}
                      onKeyDown={(event) => {
                        if (
                          event.target === event.currentTarget &&
                          (event.key === "Enter" || event.key === " ")
                        ) {
                          event.preventDefault();
                          setSelectedId(operation.action_id);
                        }
                      }}
                    >
                      <td>
                        <code>{operation.threat_indicator}</code>
                        <div className="muted small">
                          <span className="id-chip" title={operation.action_id}>
                            {shortId(operation.action_id, 14)}
                          </span>
                        </div>
                      </td>
                      <td>{operation.node_name}</td>
                      <td>
                        <Badge tone={operation.approval_required ? "warn" : "info"}>
                          {humanize(operation.decision_outcome)}
                        </Badge>
                      </td>
                      <td>
                        <StatusBadge value={operation.state} />
                      </td>
                      <td>
                        <div>
                          {operation.retry.attempt_count} / {operation.retry.max_attempts}
                        </div>
                        {operation.retry.retry_eligible && (
                          <Badge tone="warn">Retry eligible</Badge>
                        )}
                        {operation.retry.next_retry_at && (
                          <div className="muted small">
                            Next {formatDateTime(operation.retry.next_retry_at)}
                          </div>
                        )}
                      </td>
                      <td>{operation.result_outcome ? humanize(operation.result_outcome) : "—"}</td>
                      <td>
                        <div>{formatRelative(operation.updated_at)}</div>
                        <div className="muted small">{formatDateTime(operation.updated_at)}</div>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="button button-ghost"
                          onClick={(event) => {
                            event.stopPropagation();
                            setSelectedId(operation.action_id);
                          }}
                        >
                          Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination page={data.page} onOffset={setOffset} />
          </>
        )}
      </Panel>

      <Drawer
        open={selectedId !== null}
        title="Mitigation operation"
        subtitle={selectedId ? shortId(selectedId, 18) : undefined}
        onClose={() => setSelectedId(null)}
      >
        <OperationDetailContent
          detail={detail.data}
          error={detail.error}
          loading={detail.status === "loading"}
        />
      </Drawer>
    </div>
  );
}
