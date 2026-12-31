import { useState } from "react";

import type { PageProps } from "../pageTypes";
import { usePolling } from "../usePolling";
import type { AgentDetail, AgentList, AgentRecord } from "../types";
import {
  formatDateTime,
  formatDuration,
  formatNumber,
  formatRelative,
  humanize,
  shortId,
} from "../format";
import {
  Badge,
  Drawer,
  EmptyState,
  ErrorBanner,
  KeyValueList,
  LoadingState,
  Pagination,
  Panel,
  StatusBadge,
} from "../components/ui";

const PAGE_SIZE = 20;

function AgentDetailContent({
  detail,
  error,
  loading,
}: {
  detail: AgentDetail | null;
  error: string | null;
  loading: boolean;
}) {
  if (loading && !detail) return <LoadingState label="Loading agent detail…" />;
  if (error && !detail) return <ErrorBanner message={error} />;
  if (!detail) return <EmptyState message="No agent detail available." />;
  const { agent, policy } = detail;
  return (
    <div className="drawer-stack">
      {error && <ErrorBanner message={error} stale />}
      <div className="badge-row">
        <StatusBadge value={agent.status} />
        <StatusBadge value={agent.health} />
        <StatusBadge value={agent.communication_status} />
        {agent.kill_switch && <Badge tone="danger">Kill switch enabled</Badge>}
      </div>
      <KeyValueList
        entries={[
          { label: "Node ID", value: <code>{agent.node_id}</code> },
          { label: "Hostname", value: agent.hostname ?? "—" },
          { label: "Platform", value: agent.platform ?? "—" },
          { label: "Agent version", value: agent.agent_version ?? "—" },
          { label: "Registered", value: agent.registered ? "Yes" : "No" },
          { label: "Last heartbeat", value: formatDateTime(agent.last_heartbeat_at) },
          {
            label: "Heartbeat age",
            value:
              agent.heartbeat_age_seconds === null
                ? "No heartbeat recorded"
                : formatDuration(agent.heartbeat_age_seconds),
          },
          {
            label: "Uptime reported",
            value:
              agent.uptime_seconds === null
                ? "Not reported"
                : formatDuration(agent.uptime_seconds),
          },
          { label: "Created", value: formatDateTime(agent.created_at) },
          { label: "Key fingerprint", value: <code>{agent.key_fingerprint ?? "—"}</code> },
          { label: "Events", value: formatNumber(agent.events_count) },
          { label: "Detections", value: formatNumber(agent.detections_count) },
          { label: "Threat reports", value: formatNumber(agent.threat_reports_count) },
          { label: "Operations", value: formatNumber(agent.operations_count) },
          {
            label: "Pending approvals",
            value: formatNumber(agent.pending_approvals_count),
          },
        ]}
      />

      <h3>Policy snapshot</h3>
      <KeyValueList
        entries={[
          { label: "Mode", value: <StatusBadge value={policy.mode} /> },
          { label: "Policy version", value: String(policy.version) },
          { label: "Kill switch", value: policy.kill_switch ? "Enabled" : "Disabled" },
          {
            label: "Allowlist",
            value: policy.allowlist.length ? (
              <span className="chip-list">
                {policy.allowlist.map((item) => (
                  <code key={item}>{item}</code>
                ))}
              </span>
            ) : (
              "Empty"
            ),
          },
        ]}
      />

      <h3>Recent agent activity</h3>
      {detail.recent_activity.length === 0 ? (
        <p className="empty-inline">No recorded activity for this agent.</p>
      ) : (
        <ul className="compact-timeline">
          {detail.recent_activity.map((event) => (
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
                <span className="muted small">{event.action}</span>
              </div>
            </li>
          ))}
        </ul>
      )}

      <h3>Recent mitigation operations</h3>
      {detail.recent_operations.length === 0 ? (
        <p className="empty-inline">No mitigation operations for this agent.</p>
      ) : (
        <div className="table-wrap" role="region" aria-label="Recent mitigation operations" tabIndex={0}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Indicator</th>
                <th>State</th>
                <th>Attempts</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              {detail.recent_operations.map((operation) => (
                <tr key={operation.action_id}>
                  <td>{operation.threat_indicator}</td>
                  <td>
                    <StatusBadge value={operation.state} />
                  </td>
                  <td>
                    {operation.retry.attempt_count}/{operation.retry.max_attempts}
                  </td>
                  <td>{formatDateTime(operation.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function AgentsPage({ token, refreshMs }: PageProps) {
  const [status, setStatus] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState("name");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);

  const params = {
    status: status || undefined,
    search: search || undefined,
    sort,
    limit: PAGE_SIZE,
    offset,
  };
  const { data, error, errorCode, refresh } = usePolling<AgentList>(
    "/agents",
    token,
    params,
    { intervalMs: refreshMs },
  );
  const detailPoll = usePolling<AgentDetail>(
    selected ? `/agents/${encodeURIComponent(selected)}` : null,
    token,
    null,
    { intervalMs: refreshMs, enabled: selected !== null },
  );

  const applySearch = () => {
    setSearch(searchInput.trim());
    setOffset(0);
  };

  const rowCounts = (record: AgentRecord) =>
    `${record.detections_count} det / ${record.threat_reports_count} reports / ${record.operations_count} ops`;

  return (
    <div className="page-stack">
      <div className="page-intro">
        <div>
          <p className="eyebrow">Fleet visibility</p>
          <h1>Agent monitoring</h1>
          <p className="muted">
            Registered agents, heartbeat health and communication state derived from
            the backend offline window.
          </p>
        </div>
        {data && (
          <div className="badge-row">
            {Object.entries(data.status_counts).map(([key, value]) => (
              <Badge key={key} tone={key === "online" ? "ok" : key === "revoked" ? "danger" : "warn"}>
                {humanize(key)}: {value}
              </Badge>
            ))}
          </div>
        )}
      </div>

      <Panel
        title="Filter agents"
        subtitle="Search by name, hostname, platform, version or key fingerprint"
      >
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
              <option value="online">Online</option>
              <option value="offline">Offline</option>
              <option value="pending">Pending</option>
              <option value="revoked">Revoked</option>
            </select>
          </label>
          <label>
            <span>Sort</span>
            <select
              value={sort}
              onChange={(event) => {
                setSort(event.target.value);
                setOffset(0);
              }}
            >
              <option value="name">Name</option>
              <option value="status">Status</option>
              <option value="last_heartbeat">Last heartbeat</option>
              <option value="registered">Registered</option>
            </select>
          </label>
          <label className="filter-grow">
            <span>Search</span>
            <input
              type="search"
              value={searchInput}
              placeholder="node-a, hostname, platform…"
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
                setSearchInput("");
                setSearch("");
                setStatus("");
                setSort("name");
                setOffset(0);
              }}
            >
              Reset
            </button>
          </div>
        </div>
      </Panel>

      {error && (
        <ErrorBanner
          message={error}
          code={errorCode}
          stale={!!data}
          onRetry={refresh}
        />
      )}

      <Panel
        title="Registered agents"
        subtitle={data ? `Updated ${formatDateTime(data.generated_at)}` : undefined}
      >
        {!data && !error ? (
          <LoadingState />
        ) : !data ? null : data.items.length === 0 ? (
          <EmptyState
            title="No matching agents"
            message="Adjust the filters or seed/register agents on the backend."
          />
        ) : (
          <>
            <div className="table-wrap" role="region" aria-label="Registered agents" tabIndex={0}>
              <table className="data-table data-table-wide">
                <thead>
                  <tr>
                    <th>Agent</th>
                    <th>Status</th>
                    <th>Health</th>
                    <th>Communication</th>
                    <th>Last heartbeat</th>
                    <th>Policy</th>
                    <th>Activity</th>
                    <th aria-label="Open details" />
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((agent) => (
                    <tr
                      key={agent.node_id}
                      className="clickable-row"
                      tabIndex={0}
                      aria-label={`Open details for agent ${agent.name}`}
                      onClick={() => setSelected(agent.name)}
                      onKeyDown={(event) => {
                        if (
                          event.target === event.currentTarget &&
                          (event.key === "Enter" || event.key === " ")
                        ) {
                          event.preventDefault();
                          setSelected(agent.name);
                        }
                      }}
                    >
                      <td>
                        <strong>{agent.name}</strong>
                        <div className="muted small">
                          {agent.hostname ?? "No hostname"} · {agent.platform ?? "unknown"}
                        </div>
                      </td>
                      <td>
                        <StatusBadge value={agent.status} />
                      </td>
                      <td>
                        <StatusBadge value={agent.health} />
                      </td>
                      <td>
                        <StatusBadge value={agent.communication_status} />
                      </td>
                      <td>
                        <div>{formatRelative(agent.last_heartbeat_at)}</div>
                        <div className="muted small">
                          {formatDateTime(agent.last_heartbeat_at)}
                        </div>
                      </td>
                      <td>
                        <Badge tone={agent.policy_mode === "auto" ? "info" : agent.policy_mode === "approval" ? "purple" : "neutral"}>
                          {humanize(agent.policy_mode)} v{agent.policy_version}
                        </Badge>
                        {agent.kill_switch && (
                          <div>
                            <Badge tone="danger">Kill switch</Badge>
                          </div>
                        )}
                      </td>
                      <td className="small">{rowCounts(agent)}</td>
                      <td>
                        <button
                          type="button"
                          className="button button-ghost"
                          onClick={(event) => {
                            event.stopPropagation();
                            setSelected(agent.name);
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
        open={selected !== null}
        title={selected ? `Agent ${selected}` : "Agent detail"}
        subtitle={selected ? `ID ${shortId(detailPoll.data?.agent.node_id, 16)}` : undefined}
        onClose={() => setSelected(null)}
      >
        <AgentDetailContent
          detail={detailPoll.data}
          error={detailPoll.error}
          loading={detailPoll.status === "loading"}
        />
      </Drawer>
    </div>
  );
}
