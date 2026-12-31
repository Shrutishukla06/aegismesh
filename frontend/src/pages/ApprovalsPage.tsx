import { useState } from "react";

import type { PageProps } from "../pageTypes";
import { usePolling } from "../usePolling";
import type { ApprovalList, PolicyMonitoring } from "../types";
import { formatDateTime, formatNumber, humanize, sortedEntries } from "../format";
import { BarList, DonutChart, InlineNotice } from "../components/Charts";
import {
  Badge,
  EmptyState,
  ErrorBanner,
  LoadingState,
  Pagination,
  Panel,
  StatCard,
  StatusBadge,
} from "../components/ui";

const PAGE_SIZE = 20;

export function ApprovalsPage({ token, refreshMs }: PageProps) {
  const [status, setStatus] = useState("");
  const [node, setNode] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);

  const { data, error, errorCode, refresh } = usePolling<ApprovalList>(
    "/approvals",
    token,
    {
      status: status || undefined,
      node: node.trim() || undefined,
      search: search || undefined,
      limit: PAGE_SIZE,
      offset,
    },
    { intervalMs: refreshMs },
  );
  const policy = usePolling<PolicyMonitoring>("/policy", token, null, {
    intervalMs: refreshMs,
  });

  return (
    <div className="page-stack">
      <div className="page-intro">
        <div>
          <p className="eyebrow">Approval & kill-switch oversight</p>
          <h1>Approval and kill-switch monitoring</h1>
          <p className="muted">
            Operator approval requests, decision status and per-agent kill-switch state.
            This dashboard is read-only; approve/reject and kill-switch changes remain
            authenticated operator mutations outside the monitoring view.
          </p>
        </div>
        <div className="badge-row">
          <Badge tone="info">Read-only view</Badge>
          {data && (
            <Badge tone={(data.status_counts.pending ?? 0) > 0 ? "warn" : "ok"}>
              {formatNumber(data.status_counts.pending ?? 0)} pending
            </Badge>
          )}
        </div>
      </div>

      {error && (
        <ErrorBanner message={error} code={errorCode} stale={!!data} onRetry={refresh} />
      )}

      {data && (data.status_counts.pending ?? 0) > 0 && (
        <InlineNotice tone="warn">
          <strong>
            {formatNumber(data.status_counts.pending ?? 0)} approval request
            {(data.status_counts.pending ?? 0) === 1 ? "" : "s"} awaiting operator decision.
          </strong>{" "}
          Approve or reject through the authenticated operator API/CLI; this console is
          read-only.
        </InlineNotice>
      )}
      {policy.data && policy.data.kill_switch_enabled_count > 0 && (
        <InlineNotice tone="danger">
          <strong>
            Kill switch enabled on {formatNumber(policy.data.kill_switch_enabled_count)}{" "}
            agent{policy.data.kill_switch_enabled_count === 1 ? "" : "s"}.
          </strong>{" "}
          Mitigation execution is blocked until an operator changes the policy outside
          this dashboard.
        </InlineNotice>
      )}

      {data && (
        <div className="stat-grid stat-grid-compact">
          <StatCard
            label="Pending approvals"
            value={formatNumber(data.status_counts.pending ?? 0)}
            hint="Awaiting operator decision"
            tone={(data.status_counts.pending ?? 0) > 0 ? "warn" : "ok"}
          />
          <StatCard
            label="Approved"
            value={formatNumber(data.status_counts.approved ?? 0)}
            hint="Operator approved requests"
            tone="ok"
          />
          <StatCard
            label="Rejected"
            value={formatNumber(data.status_counts.rejected ?? 0)}
            hint="Operator rejected requests"
            tone="danger"
          />
          {policy.data && (
            <StatCard
              label="Kill switches enabled"
              value={formatNumber(policy.data.kill_switch_enabled_count)}
              hint="Agents blocking mitigation execution"
              tone={policy.data.kill_switch_enabled_count > 0 ? "danger" : "ok"}
            />
          )}
        </div>
      )}

      <div className="grid-two">
        <Panel title="Approval status distribution">
          {data ? (
            <DonutChart
              centerLabel="Approvals"
              items={sortedEntries(data.status_counts).map(([label, value]) => ({
                label,
                value,
                tone: label === "approved" ? "ok" : label === "rejected" ? "danger" : "warn",
              }))}
              emptyMessage="No approval requests have been recorded."
            />
          ) : (
            <LoadingState />
          )}
        </Panel>
        <Panel
          title="Kill-switch state by agent"
          subtitle="Emergency stop policy field from backend node records"
        >
          {policy.data ? (
            <BarList
              items={[
                { label: "Disabled", value: policy.data.nodes.length - policy.data.kill_switch_enabled_count, tone: "ok" },
                { label: "Enabled", value: policy.data.kill_switch_enabled_count, tone: "danger" },
              ]}
              emptyMessage="No agents are present."
            />
          ) : (
            <LoadingState />
          )}
        </Panel>
      </div>

      <Panel title="Filter approvals">
        <div className="filter-row">
          <label>
            <span>Status</span>
            <select
              value={status}
              onChange={(event) => {
                setStatus(event.target.value);
                setOffset(0);
              }}
            >
              <option value="">All statuses</option>
              <option value="pending">Pending</option>
              <option value="approved">Approved</option>
              <option value="rejected">Rejected</option>
            </select>
          </label>
          <label>
            <span>Node</span>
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
                setStatus("");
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

      <Panel title="Approval requests">
        {!data && !error ? (
          <LoadingState />
        ) : !data ? null : data.items.length === 0 ? (
          <EmptyState
            title="No approval requests match"
            message="Approval requests registered by agents in approval mode will appear here."
          />
        ) : (
          <>
            <div className="table-wrap" role="region" aria-label="Approval requests" tabIndex={0}>
              <table className="data-table data-table-wide">
                <thead>
                  <tr>
                    <th>Approval / indicator</th>
                    <th>Node</th>
                    <th>Status</th>
                    <th>Policy version</th>
                    <th>Requested</th>
                    <th>Decided</th>
                    <th>Decided by / reason</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((approval) => (
                    <tr key={approval.action_id}>
                      <td>
                        <code>{approval.threat_indicator}</code>
                        <div className="muted small">
                          <span className="id-chip" title={approval.action_id}>
                            {approval.action_id}
                          </span>
                        </div>
                      </td>
                      <td>{approval.node_name}</td>
                      <td>
                        <StatusBadge value={approval.status} />
                      </td>
                      <td>v{approval.policy_version}</td>
                      <td>{formatDateTime(approval.requested_at)}</td>
                      <td>{formatDateTime(approval.decided_at)}</td>
                      <td>
                        <div>{approval.decided_by ?? "—"}</div>
                        {approval.reason && (
                          <div className="muted small">{approval.reason}</div>
                        )}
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

      <Panel title="Kill switch and agent policy state">
        {!policy.data && !policy.error ? (
          <LoadingState />
        ) : policy.data ? (
          <div className="table-wrap" role="region" aria-label="Kill switch and agent policy state" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Agent</th>
                  <th>Status</th>
                  <th>Mode</th>
                  <th>Kill switch</th>
                  <th>Policy version</th>
                  <th>Pending approvals</th>
                </tr>
              </thead>
              <tbody>
                {policy.data.nodes.map((item) => (
                  <tr key={item.node_id}>
                    <td>
                      <strong>{item.name}</strong>
                    </td>
                    <td>
                      <StatusBadge value={item.status} />
                    </td>
                    <td>
                      <StatusBadge value={item.mode} />
                    </td>
                    <td>
                      <Badge tone={item.kill_switch ? "danger" : "ok"}>
                        {item.kill_switch ? "Enabled" : "Disabled"}
                      </Badge>
                    </td>
                    <td>v{item.policy_version}</td>
                    <td>
                      {data ? (
                        <>
                          {formatNumber(
                            data.items.filter(
                              (approval) =>
                                approval.node_name === item.name &&
                                approval.status === "pending",
                            ).length,
                          )}
                          <span className="muted small"> in current page</span>
                        </>
                      ) : (
                        <span className="muted small">Approvals unavailable</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <ErrorBanner
            message={policy.error ?? "Policy state unavailable."}
            code={policy.errorCode}
            onRetry={policy.refresh}
          />
        )}
      </Panel>
    </div>
  );
}
