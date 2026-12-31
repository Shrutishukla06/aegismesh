import { describe, expect, it } from "vitest";

import {
  LIFECYCLE_STATE_ORDER,
  derivePosture,
  lifecycleStateTone,
} from "./dashboardView";
import type { DashboardAlert, DashboardSummary } from "./types";

function summary(overrides: Partial<DashboardSummary> = {}): DashboardSummary {
  return {
    agents_total: 3,
    agents_online: 3,
    agents_offline: 0,
    agents_pending: 0,
    agents_revoked: 0,
    detections_total: 2,
    threat_reports_total: 2,
    threat_reports_verified: 2,
    operations_total: 1,
    operations_awaiting_approval: 0,
    operations_ready: 0,
    operations_executing: 0,
    operations_succeeded: 1,
    operations_failed: 0,
    operations_recovery_required: 0,
    operations_recovered: 0,
    operations_cancelled: 0,
    operations_rejected: 0,
    approvals_pending: 0,
    approvals_approved: 0,
    approvals_rejected: 0,
    kill_switches_enabled: 0,
    ...overrides,
  };
}

function alert(severity: string): DashboardAlert {
  return {
    alert_id: `alert-${severity}`,
    severity,
    kind: "test",
    title: `${severity} alert`,
    message: "Test alert",
    node_name: null,
    action_id: null,
    occurred_at: null,
  };
}

describe("derivePosture", () => {
  it("reports operational when there are no offline agents, pending approvals or alerts", () => {
    const posture = derivePosture(summary(), []);
    expect(posture.tone).toBe("ok");
    expect(posture.label).toBe("Operational");
    expect(posture.detail).toContain("No active alerts");
  });

  it("reports action required for recovery-required operations", () => {
    const posture = derivePosture(summary({ operations_recovery_required: 2 }), []);
    expect(posture.tone).toBe("danger");
    expect(posture.label).toBe("Action required");
    expect(posture.detail).toContain("2 operations requiring recovery");
  });

  it("reports action required for critical alerts", () => {
    const posture = derivePosture(summary(), [alert("critical")]);
    expect(posture.tone).toBe("danger");
    expect(posture.detail).toContain("1 critical alert");
  });

  it("reports review recommended for offline agents, pending approvals or warnings", () => {
    const posture = derivePosture(
      summary({ agents_offline: 1, approvals_pending: 2 }),
      [alert("warning")],
    );
    expect(posture.tone).toBe("warn");
    expect(posture.label).toBe("Review recommended");
    expect(posture.detail).toContain("1 agent offline");
    expect(posture.detail).toContain("2 pending approvals");
    expect(posture.detail).toContain("1 warning alert");
  });

  it("counts informational alerts without escalating posture", () => {
    const posture = derivePosture(summary(), [alert("info"), alert("info")]);
    expect(posture.tone).toBe("ok");
    expect(posture.detail).toContain("2 informational alerts");
  });
});

describe("lifecycle state presentation", () => {
  it("covers every backend lifecycle state exactly once", () => {
    expect(new Set(LIFECYCLE_STATE_ORDER).size).toBe(LIFECYCLE_STATE_ORDER.length);
    expect(LIFECYCLE_STATE_ORDER).toHaveLength(12);
  });

  it("maps lifecycle states to semantic tones", () => {
    expect(lifecycleStateTone("succeeded")).toBe("ok");
    expect(lifecycleStateTone("recovered")).toBe("ok");
    expect(lifecycleStateTone("failed")).toBe("danger");
    expect(lifecycleStateTone("recovery_required")).toBe("danger");
    expect(lifecycleStateTone("rejected")).toBe("danger");
    expect(lifecycleStateTone("awaiting_approval")).toBe("warn");
    expect(lifecycleStateTone("approved")).toBe("warn");
    expect(lifecycleStateTone("ready")).toBe("info");
    expect(lifecycleStateTone("executing")).toBe("info");
    expect(lifecycleStateTone("cancelled")).toBe("neutral");
  });
});
