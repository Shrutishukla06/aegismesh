export interface PageMeta {
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export interface Availability {
  source: string;
  available: boolean;
  reason: string | null;
}

export interface Metric {
  available: boolean;
  value: number | null;
  reason: string | null;
}

export interface DashboardAlert {
  alert_id: string;
  severity: string;
  kind: string;
  title: string;
  message: string;
  node_name: string | null;
  action_id: string | null;
  occurred_at: string | null;
}

export interface ActivityEvent {
  event_id: string;
  occurred_at: string;
  category:
    | "agents"
    | "threats"
    | "intelligence"
    | "policy"
    | "approvals"
    | "mitigation"
    | "recovery"
    | "system";
  action: string;
  source_action: string | null;
  actor_type: string;
  actor_id: string | null;
  entity_type: string;
  entity_id: string;
  node_name: string | null;
  summary: string;
  details: Record<string, unknown>;
  derived: boolean;
}

export interface ActivityList {
  generated_at: string;
  items: ActivityEvent[];
  page: PageMeta;
  category_counts: Record<string, number>;
}

export interface DashboardSummary {
  agents_total: number;
  agents_online: number;
  agents_offline: number;
  agents_pending: number;
  agents_revoked: number;
  detections_total: number;
  threat_reports_total: number;
  threat_reports_verified: number;
  operations_total: number;
  operations_awaiting_approval: number;
  operations_ready: number;
  operations_executing: number;
  operations_succeeded: number;
  operations_failed: number;
  operations_recovery_required: number;
  operations_recovered: number;
  operations_cancelled: number;
  operations_rejected: number;
  approvals_pending: number;
  approvals_approved: number;
  approvals_rejected: number;
  kill_switches_enabled: number;
}

export interface OverviewResponse {
  generated_at: string;
  summary: DashboardSummary;
  alerts: DashboardAlert[];
  policy_modes: Record<string, number>;
  agent_statuses: Record<string, number>;
  mitigation_states: Record<string, number>;
  approval_statuses: Record<string, number>;
  kill_switch: Record<string, number>;
  recent_activity: ActivityEvent[];
  availability: Availability[];
}

export interface AgentRecord {
  node_id: string;
  name: string;
  status: "online" | "offline" | "pending" | "revoked";
  health: "healthy" | "stale" | "unregistered" | "revoked";
  communication_status:
    | "connected"
    | "disconnected"
    | "never_connected"
    | "revoked";
  registered: boolean;
  hostname: string | null;
  platform: string | null;
  agent_version: string | null;
  key_fingerprint: string | null;
  policy_mode: "auto" | "approval" | "off";
  allowlist: string[];
  kill_switch: boolean;
  policy_version: number;
  registered_at: string | null;
  created_at: string;
  last_seen_at: string | null;
  last_heartbeat_at: string | null;
  heartbeat_age_seconds: number | null;
  uptime_seconds: number | null;
  events_count: number;
  detections_count: number;
  threat_reports_count: number;
  operations_count: number;
  pending_approvals_count: number;
  last_activity_at: string | null;
}

export interface AgentList {
  generated_at: string;
  items: AgentRecord[];
  page: PageMeta;
  status_counts: Record<string, number>;
}

export interface PolicySnapshot {
  mode: "auto" | "approval" | "off";
  allowlist: string[];
  kill_switch: boolean;
  version: number;
}

export interface RetryMetadata {
  attempt_count: number;
  max_attempts: number;
  retry_eligible: boolean;
  next_retry_at: string | null;
  backoff_seconds: number | null;
  last_failure_class: string | null;
  last_failure_code: string | null;
}

export interface OperationRecord {
  action_id: string;
  node_id: string;
  node_name: string;
  decision_id: string;
  report_id: string;
  threat_indicator: string;
  action_type: string;
  policy_version: number;
  decision_outcome: "execute" | "approval_required" | "no_action";
  approval_required: boolean;
  state: string;
  result_outcome: string | null;
  current_attempt_id: string | null;
  current_attempt_number: number | null;
  retry: RetryMetadata;
  observed_state: string | null;
  observed_attempt_id: string | null;
  observed_block_id: string | null;
  observed_at: string | null;
  observed_details: Record<string, unknown>;
  requested_at: string;
  updated_at: string;
  execution_started_at: string | null;
  terminal_at: string | null;
  permitted_recovery_actions: string[];
}

export interface OperationAttempt {
  attempt_id: string;
  operation_id: string;
  node_id: string;
  attempt_number: number;
  status: string;
  claimed_at: string;
  finished_at: string | null;
  reported_at: string | null;
  failure_class: string | null;
  failure_code: string | null;
  block_id: string | null;
  details: Record<string, unknown>;
}

export interface LifecycleTransition {
  transition_id: string;
  operation_id: string;
  node_id: string;
  previous_state: string | null;
  new_state: string;
  reason_code: string;
  actor_type: string;
  actor_id: string | null;
  occurred_at: string;
  details: Record<string, unknown>;
}

export interface OperationDetail extends OperationRecord {
  attempts: OperationAttempt[];
  transitions: LifecycleTransition[];
}

export interface AgentDetail {
  agent: AgentRecord;
  policy: PolicySnapshot;
  recent_activity: ActivityEvent[];
  recent_operations: OperationRecord[];
}

export interface ThreatReportRecord {
  report_id: string;
  detection_id: string;
  origin_node_id: string;
  origin_node_name: string;
  threat_indicator: string;
  rule_id: string;
  title: string;
  explanation: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  detected_at: string;
  report_created_at: string;
  received_at: string;
  signature_verified: boolean;
  trusted: boolean;
  verification_basis: string;
  payload_sha256: string;
  key_fingerprint: string | null;
  evidence_count: number;
}

export interface ThreatReportList {
  generated_at: string;
  items: ThreatReportRecord[];
  page: PageMeta;
  severity_counts: Record<string, number>;
  trusted_count: number;
  rejected: Metric;
}

export interface ApprovalRecord {
  action_id: string;
  node_id: string;
  node_name: string;
  decision_id: string;
  report_id: string;
  threat_indicator: string;
  action_type: string;
  policy_version: number;
  status: "pending" | "approved" | "rejected";
  requested_at: string;
  decided_at: string | null;
  decided_by: string | null;
  reason: string | null;
}

export interface ApprovalList {
  generated_at: string;
  items: ApprovalRecord[];
  page: PageMeta;
  status_counts: Record<string, number>;
}

export interface OperationList {
  generated_at: string;
  items: OperationRecord[];
  page: PageMeta;
  state_counts: Record<string, number>;
}

export interface PolicyNode {
  node_id: string;
  name: string;
  status: "online" | "offline" | "pending" | "revoked";
  mode: "auto" | "approval" | "off";
  allowlist: string[];
  kill_switch: boolean;
  policy_version: number;
  heartbeat_age_seconds: number | null;
  last_heartbeat_at: string | null;
}

export interface PolicyMonitoring {
  generated_at: string;
  nodes: PolicyNode[];
  decision_outcomes: Record<string, number>;
  approval_statuses: Record<string, number>;
  blocked_reasons: Record<string, number>;
  kill_switch_enabled_count: number;
  availability: Availability[];
}

export interface TimeBucket {
  bucket_start: string;
  detections: number;
  threat_reports: number;
  blocked_actions: number;
}

export interface AnalyticsResponse {
  generated_at: string;
  window_hours: number;
  window_start: string;
  bucket_seconds: number;
  buckets: TimeBucket[];
  severity_distribution: {
    detections: Record<string, number>;
    threat_reports: Record<string, number>;
  };
  agent_availability: {
    total: number;
    registered: number;
    online: number;
    offline: number;
    pending: number;
    revoked: number;
    availability_percent: number | null;
    available: boolean;
    reason: string | null;
  };
  policy_decisions: {
    decision_outcomes: Record<string, number>;
    blocked_reasons: Record<string, number>;
    available: boolean;
    reason: string | null;
  };
  mitigation: {
    states: Record<string, number>;
    terminal_outcomes: Record<string, number>;
    success_rate_percent: number | null;
    success_rate_available: boolean;
    success_rate_reason: string | null;
    attempts_total: number;
    attempts_by_status: Record<string, number>;
    retries_total: number;
  };
  recovery: {
    current_recovery_required: number;
    recovered_total: number;
    uncertain_attempts: number;
    recovery_required_events_in_window: number;
    retry_requests_in_window: number;
    recovery_decisions_in_window: number;
  };
  availability: Availability[];
}

export interface QueryParams {
  [key: string]: string | number | boolean | undefined | null;
}
