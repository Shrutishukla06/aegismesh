import { useState } from "react";

import type { ActivityEvent } from "../types";
import { formatDateTime, humanize } from "../format";
import { Badge, JsonDetails, type BadgeTone } from "./ui";

const CATEGORY_TONES: Record<string, BadgeTone> = {
  agents: "info",
  threats: "danger",
  intelligence: "purple",
  policy: "info",
  approvals: "warn",
  mitigation: "ok",
  recovery: "danger",
  system: "neutral",
};

export function categoryTone(category: string): BadgeTone {
  return CATEGORY_TONES[category] ?? "neutral";
}

export function ActivityFeed({ events }: { events: ActivityEvent[] }) {
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  const toggle = (eventId: string) => {
    setExpanded((current) => {
      const next = new Set(current);
      if (next.has(eventId)) next.delete(eventId);
      else next.add(eventId);
      return next;
    });
  };

  return (
    <ul className="activity-feed">
      {events.map((event) => {
        const hasDetails = Object.keys(event.details).length > 0;
        const isOpen = expanded.has(event.event_id);
        return (
          <li key={event.event_id} className="activity-item">
            <span
              className={`timeline-dot timeline-dot-${event.category}`}
              aria-hidden="true"
            />
            <div className="activity-body">
              <div className="timeline-head">
                <strong>{event.summary}</strong>
                <span className="muted small">{formatDateTime(event.occurred_at)}</span>
              </div>
              <div className="timeline-meta">
                <Badge tone={categoryTone(event.category)}>
                  {humanize(event.category)}
                </Badge>
                <span className="action-chip">{event.action}</span>
                {event.derived && (
                  <Badge
                    tone="warn"
                    title="Inferred from heartbeat freshness; no explicit disconnect event was stored."
                  >
                    Inferred
                  </Badge>
                )}
                {event.node_name && (
                  <span className="muted small">Node {event.node_name}</span>
                )}
                <span className="muted small">
                  Actor {humanize(event.actor_type)}
                  {event.actor_id ? ` (${event.actor_id})` : ""}
                </span>
                <span className="muted small">
                  {humanize(event.entity_type)} {event.entity_id}
                </span>
              </div>
              {hasDetails && (
                <div className="activity-details">
                  <button
                    type="button"
                    className="button button-ghost button-small"
                    onClick={() => toggle(event.event_id)}
                    aria-expanded={isOpen}
                  >
                    {isOpen ? "Hide details" : "Show details"}
                  </button>
                  {isOpen && <JsonDetails value={event.details} />}
                </div>
              )}
            </div>
          </li>
        );
      })}
    </ul>
  );
}
