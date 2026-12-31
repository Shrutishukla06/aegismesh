import { useEffect, useRef, type ReactNode } from "react";

import type { Availability } from "../types";
import { formatNumber, humanize, shortId } from "../format";
import { Icon } from "./icons";

export function Panel({
  title,
  subtitle,
  actions,
  children,
  className = "",
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className}`.trim()}>
      {(title || actions) && (
        <header className="panel-header">
          <div>
            {title && <h2>{title}</h2>}
            {subtitle && <p className="panel-subtitle">{subtitle}</p>}
          </div>
          {actions && <div className="panel-actions">{actions}</div>}
        </header>
      )}
      <div className="panel-body">{children}</div>
    </section>
  );
}

export type BadgeTone =
  | "neutral"
  | "ok"
  | "warn"
  | "danger"
  | "info"
  | "purple";

export function Badge({
  children,
  tone = "neutral",
  title,
}: {
  children: ReactNode;
  tone?: BadgeTone;
  title?: string;
}) {
  return (
    <span className={`badge badge-${tone}`} title={title}>
      {children}
    </span>
  );
}

const STATUS_TONES: Record<string, BadgeTone> = {
  online: "ok",
  healthy: "ok",
  connected: "ok",
  succeeded: "ok",
  recovered: "ok",
  approved: "ok",
  trusted: "ok",
  verified: "ok",
  live: "ok",
  offline: "warn",
  stale: "warn",
  disconnected: "warn",
  pending: "warn",
  awaiting_approval: "warn",
  approval_required: "warn",
  ready: "info",
  executing: "info",
  claimed: "info",
  requested: "info",
  policy_validation: "info",
  approved_state: "ok",
  failed: "danger",
  rejected: "danger",
  revoked: "danger",
  canceled: "neutral",
  cancelled: "neutral",
  recovery_required: "danger",
  uncertain: "danger",
  unregistered: "neutral",
  never_connected: "neutral",
  critical: "danger",
  high: "danger",
  medium: "warn",
  low: "info",
  info_sev: "neutral",
  auto: "info",
  approval_mode: "purple",
  off: "neutral",
};

export function statusTone(value: string | null | undefined): BadgeTone {
  if (!value) return "neutral";
  return STATUS_TONES[value.toLowerCase()] ?? "neutral";
}

export function StatusBadge({
  value,
  tone,
}: {
  value: string | null | undefined;
  tone?: BadgeTone;
}) {
  const normalized = value ?? "unknown";
  return (
    <Badge tone={tone ?? statusTone(normalized)}>
      <span className="status-dot" aria-hidden="true" />
      {humanize(normalized)}
    </Badge>
  );
}

export function StatCard({
  label,
  value,
  hint,
  tone = "neutral",
  unavailableReason,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  tone?: BadgeTone;
  unavailableReason?: string | null;
}) {
  return (
    <article className={`stat-card stat-${tone}`}>
      <span className="stat-label">{label}</span>
      <strong className="stat-value">{value}</strong>
      {unavailableReason ? (
        <span className="stat-unavailable">Unavailable: {unavailableReason}</span>
      ) : (
        hint && <span className="stat-hint">{hint}</span>
      )}
    </article>
  );
}

export function ErrorBanner({
  message,
  code,
  stale,
  onRetry,
}: {
  message: string;
  code?: string | null;
  stale?: boolean;
  onRetry?: () => void;
}) {
  return (
    <div className="error-banner" role="alert">
      <div>
        <strong>
          {stale ? "Showing last successful data (stale)" : "Backend request failed"}
        </strong>
        <p>
          {message}
          {code ? ` [${code}]` : ""}
        </p>
      </div>
      {onRetry && (
        <button type="button" className="button button-secondary" onClick={onRetry}>
          Retry now
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title = "No data",
  message,
}: {
  title?: string;
  message: string;
}) {
  return (
    <div className="empty-state">
      <strong>{title}</strong>
      <p>{message}</p>
    </div>
  );
}

export function LoadingState({ label = "Loading backend data…" }: { label?: string }) {
  return (
    <div className="loading-state" role="status">
      <div className="loading-skeleton" aria-hidden="true">
        <span className="skeleton skeleton-heading" />
        <span className="skeleton skeleton-row" />
        <span className="skeleton skeleton-row skeleton-short" />
        <span className="skeleton skeleton-row skeleton-shorter" />
      </div>
      <span className="loading-label">
        <span className="spinner" aria-hidden="true" />
        {label}
      </span>
    </div>
  );
}

export function AvailabilityList({
  items,
  title = "Data availability",
}: {
  items: Availability[];
  title?: string;
}) {
  if (!items.length) return null;
  return (
    <div className="availability-block">
      <h3>{title}</h3>
      <ul className="availability-list">
        {items.map((item) => (
          <li key={item.source} className={item.available ? "available" : "unavailable"}>
            <Badge tone={item.available ? "ok" : "warn"}>
              {item.available ? "Available" : "Unavailable"}
            </Badge>
            <div>
              <strong>{humanize(item.source)}</strong>
              {item.reason && <p>{item.reason}</p>}
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function Pagination({
  page,
  onOffset,
}: {
  page: { total: number; limit: number; offset: number; has_more: boolean };
  onOffset: (offset: number) => void;
}) {
  const start = page.total === 0 ? 0 : page.offset + 1;
  const end = Math.min(page.offset + page.limit, page.total);
  return (
    <div className="pagination">
      <span>
        Showing {formatNumber(start)}–{formatNumber(end)} of {formatNumber(page.total)}
      </span>
      <div className="pagination-buttons">
        <button
          type="button"
          className="button button-secondary"
          disabled={page.offset <= 0}
          onClick={() => onOffset(Math.max(0, page.offset - page.limit))}
        >
          Previous
        </button>
        <button
          type="button"
          className="button button-secondary"
          disabled={!page.has_more}
          onClick={() => onOffset(page.offset + page.limit)}
        >
          Next
        </button>
      </div>
    </div>
  );
}

export function Drawer({
  open,
  title,
  subtitle,
  onClose,
  children,
}: {
  open: boolean;
  title: ReactNode;
  subtitle?: ReactNode;
  onClose: () => void;
  children: ReactNode;
}) {
  const drawerRef = useRef<HTMLElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    closeRef.current?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onCloseRef.current();
        return;
      }
      if (event.key !== "Tab" || !drawerRef.current) return;
      const focusables = Array.from(
        drawerRef.current.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((element) => element.offsetParent !== null);
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      if (event.shiftKey && (active === first || !drawerRef.current.contains(active))) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && active === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = previousOverflow;
      previousFocus?.focus();
    };
  }, [open]);

  if (!open) return null;
  return (
    <div className="drawer-backdrop" role="presentation" onClick={onClose}>
      <aside
        ref={drawerRef}
        className="drawer"
        role="dialog"
        aria-modal="true"
        aria-label={typeof title === "string" ? title : "Details"}
        onClick={(event) => event.stopPropagation()}
      >
        <header className="drawer-header">
          <div>
            <h2>{title}</h2>
            {subtitle && <p className="panel-subtitle">{subtitle}</p>}
          </div>
          <button
            ref={closeRef}
            type="button"
            className="button button-secondary button-small"
            onClick={onClose}
            aria-label="Close details"
          >
            <Icon name="close" size={14} />
            Close
          </button>
        </header>
        <div className="drawer-body">{children}</div>
      </aside>
    </div>
  );
}

export function KeyValueList({
  entries,
}: {
  entries: Array<{ label: string; value: ReactNode }>;
}) {
  return (
    <dl className="kv-list">
      {entries.map((entry) => (
        <div key={entry.label}>
          <dt>{entry.label}</dt>
          <dd>{entry.value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function IdChip({ value, label }: { value: string | null; label?: string }) {
  return (
    <span className="id-chip" title={value ?? undefined}>
      {label ? `${label}: ` : ""}
      {shortId(value)}
    </span>
  );
}

export function JsonDetails({ value }: { value: Record<string, unknown> }) {
  const text = JSON.stringify(value, null, 2);
  return <pre className="json-block">{text}</pre>;
}
