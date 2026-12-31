import type { DashboardAlert, DashboardSummary } from "./types";

export type PostureTone = "ok" | "warn" | "danger";

export interface PostureSummary {
  label: string;
  tone: PostureTone;
  detail: string;
}

/**
 * Derive a posture label strictly from real backend summary/alert fields.
 * This is presentation logic only; it never invents a metric or score.
 */
export function derivePosture(
  summary: DashboardSummary,
  alerts: DashboardAlert[],
): PostureSummary {
  const criticalAlerts = alerts.filter(
    (alert) => alert.severity.toLowerCase() === "critical",
  ).length;
  const warningAlerts = alerts.filter((alert) =>
    ["warning", "warn", "high"].includes(alert.severity.toLowerCase()),
  ).length;

  if (summary.operations_recovery_required > 0 || criticalAlerts > 0) {
    const parts: string[] = [];
    if (summary.operations_recovery_required > 0) {
      parts.push(
        `${summary.operations_recovery_required} operation${
          summary.operations_recovery_required === 1 ? "" : "s"
        } requiring recovery`,
      );
    }
    if (criticalAlerts > 0) {
      parts.push(`${criticalAlerts} critical alert${criticalAlerts === 1 ? "" : "s"}`);
    }
    return {
      label: "Action required",
      tone: "danger",
      detail: parts.join(" · "),
    };
  }

  if (
    summary.agents_offline > 0 ||
    warningAlerts > 0 ||
    summary.approvals_pending > 0
  ) {
    const parts: string[] = [];
    if (summary.agents_offline > 0) {
      parts.push(`${summary.agents_offline} agent${summary.agents_offline === 1 ? "" : "s"} offline`);
    }
    if (summary.approvals_pending > 0) {
      parts.push(
        `${summary.approvals_pending} pending approval${summary.approvals_pending === 1 ? "" : "s"}`,
      );
    }
    if (warningAlerts > 0) {
      parts.push(`${warningAlerts} warning alert${warningAlerts === 1 ? "" : "s"}`);
    }
    return {
      label: "Review recommended",
      tone: "warn",
      detail: parts.join(" · "),
    };
  }

  return {
    label: "Operational",
    tone: "ok",
    detail:
      alerts.length === 0
        ? "No active alerts from the backend."
        : `${alerts.length} informational alert${alerts.length === 1 ? "" : "s"} for context.`,
  };
}

export const LIFECYCLE_STATE_ORDER = [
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
] as const;

export type LifecycleTone = "ok" | "warn" | "danger" | "info" | "neutral";

export function lifecycleStateTone(state: string): LifecycleTone {
  if (state === "succeeded" || state === "recovered") return "ok";
  if (
    state === "failed" ||
    state === "recovery_required" ||
    state === "rejected"
  ) {
    return "danger";
  }
  if (state === "awaiting_approval" || state === "approved") return "warn";
  if (["ready", "executing", "requested", "policy_validation"].includes(state)) {
    return "info";
  }
  return "neutral";
}
