import { useMemo, useState } from "react";

import type { PageProps } from "../pageTypes";
import { usePolling } from "../usePolling";
import type { ActivityList } from "../types";
import { formatDateTime, formatNumber, humanize } from "../format";
import { ActivityFeed, categoryTone } from "../components/ActivityTimeline";
import {
  Badge,
  EmptyState,
  ErrorBanner,
  LoadingState,
  Pagination,
  Panel,
} from "../components/ui";

const PAGE_SIZE = 50;

const CATEGORIES = [
  "agents",
  "threats",
  "intelligence",
  "policy",
  "approvals",
  "mitigation",
  "recovery",
  "system",
] as const;

function toIso(value: string): string | undefined {
  if (!value) return undefined;
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return undefined;
  return parsed.toISOString();
}

export function ActivityPage({ token, refreshMs }: PageProps) {
  const [category, setCategory] = useState("");
  const [node, setNode] = useState("");
  const [actorType, setActorType] = useState("");
  const [action, setAction] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [offset, setOffset] = useState(0);

  const params = useMemo(
    () => ({
      category: category || undefined,
      node: node.trim() || undefined,
      actor_type: actorType || undefined,
      action: action.trim() || undefined,
      search: search || undefined,
      occurred_from: toIso(from),
      occurred_to: toIso(to),
      limit: PAGE_SIZE,
      offset,
    }),
    [category, node, actorType, action, search, from, to, offset],
  );

  const { data, error, errorCode, refresh } = usePolling<ActivityList>(
    "/activity",
    token,
    params,
    { intervalMs: refreshMs },
  );

  const applySearch = () => {
    setSearch(searchInput.trim());
    setAction(action.trim());
    setOffset(0);
  };

  const reset = () => {
    setCategory("");
    setNode("");
    setActorType("");
    setAction("");
    setSearchInput("");
    setSearch("");
    setFrom("");
    setTo("");
    setOffset(0);
  };

  const categoryTotal = data
    ? Object.values(data.category_counts).reduce((sum, value) => sum + value, 0)
    : 0;

  return (
    <div className="page-stack">
      <div className="page-intro">
        <div>
          <p className="eyebrow">System activity & audit</p>
          <h1>Activity timeline</h1>
          <p className="muted">
            Audited events for agent registration, threat reports, intelligence
            sharing, policy decisions, approvals, mitigation lifecycle transitions,
            recovery operations and operator actions. Secret-like fields are redacted
            by the backend before they reach this view.
          </p>
        </div>
        {data && data.page.total > 0 && (
          <Badge tone="neutral">{formatNumber(data.page.total)} matching events</Badge>
        )}
      </div>

      {data && (
        <div className="category-chips" role="group" aria-label="Activity categories">
          <button
            type="button"
            className={`chip-button ${category === "" ? "chip-active" : ""}`}
            aria-pressed={category === ""}
            onClick={() => {
              setCategory("");
              setOffset(0);
            }}
          >
            All <span>{formatNumber(categoryTotal)}</span>
          </button>
          {CATEGORIES.map((item) => (
            <button
              key={item}
              type="button"
              className={`chip-button ${category === item ? "chip-active" : ""}`}
              aria-pressed={category === item}
              onClick={() => {
                setCategory(item);
                setOffset(0);
              }}
            >
              <Badge tone={categoryTone(item)}>{humanize(item)}</Badge>
              <span>{formatNumber(data.category_counts[item] ?? 0)}</span>
            </button>
          ))}
        </div>
      )}

      <Panel
        title="Filter timeline"
        subtitle="Filters are applied by the backend across the full audit history"
      >
        <div className="filter-row filter-row-wrap">
          <label>
            <span>Category</span>
            <select
              value={category}
              onChange={(event) => {
                setCategory(event.target.value);
                setOffset(0);
              }}
            >
              <option value="">All categories</option>
              {CATEGORIES.map((item) => (
                <option key={item} value={item}>
                  {humanize(item)}
                </option>
              ))}
            </select>
          </label>
          <label>
            <span>Actor type</span>
            <select
              value={actorType}
              onChange={(event) => {
                setActorType(event.target.value);
                setOffset(0);
              }}
            >
              <option value="">All actors</option>
              <option value="node">Node / agent</option>
              <option value="operator">Operator</option>
              <option value="system">System</option>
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
          <label>
            <span>Action</span>
            <input
              value={action}
              placeholder="node.registered"
              onChange={(event) => setAction(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") applySearch();
              }}
            />
          </label>
          <label className="filter-grow">
            <span>Search</span>
            <input
              type="search"
              value={searchInput}
              placeholder="action, entity ID, actor or details…"
              onChange={(event) => setSearchInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") applySearch();
              }}
            />
          </label>
          <label>
            <span>From (local)</span>
            <input
              type="datetime-local"
              value={from}
              onChange={(event) => {
                setFrom(event.target.value);
                setOffset(0);
              }}
            />
          </label>
          <label>
            <span>To (local)</span>
            <input
              type="datetime-local"
              value={to}
              onChange={(event) => {
                setTo(event.target.value);
                setOffset(0);
              }}
            />
          </label>
          <div className="filter-actions">
            <button type="button" className="button button-primary" onClick={applySearch}>
              Apply
            </button>
            <button type="button" className="button button-secondary" onClick={reset}>
              Reset
            </button>
          </div>
        </div>
      </Panel>

      {error && (
        <ErrorBanner message={error} code={errorCode} stale={!!data} onRetry={refresh} />
      )}

      <Panel
        title="Audit timeline"
        subtitle={data ? `Updated ${formatDateTime(data.generated_at)}` : undefined}
      >
        {!data && !error ? (
          <LoadingState />
        ) : !data ? null : data.items.length === 0 ? (
          <EmptyState
            title="No activity events match"
            message="Adjust the filters or generate activity through agents, policy updates and mitigation requests."
          />
        ) : (
          <>
            <ActivityFeed events={data.items} />
            <Pagination page={data.page} onOffset={setOffset} />
          </>
        )}
      </Panel>
    </div>
  );
}
