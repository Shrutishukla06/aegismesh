import type { ThreatReportRecord } from "../types";
import { formatDateTime, shortId } from "../format";
import {
  Badge,
  Drawer,
  ErrorBanner,
  KeyValueList,
  LoadingState,
  StatusBadge,
} from "./ui";

export function ThreatReportsTable({
  items,
  onSelect,
}: {
  items: ThreatReportRecord[];
  onSelect: (reportId: string) => void;
}) {
  return (
    <div className="table-wrap" role="region" aria-label="Threat reports" tabIndex={0}>
      <table className="data-table data-table-wide">
        <thead>
          <tr>
            <th>Report</th>
            <th>Origin agent</th>
            <th>Indicator / rule</th>
            <th>Severity</th>
            <th>Signature</th>
            <th>Detected / received</th>
            <th>Evidence</th>
            <th aria-label="Open details" />
          </tr>
        </thead>
        <tbody>
          {items.map((report) => (
            <tr
              key={report.report_id}
              className="clickable-row"
              tabIndex={0}
              aria-label={`Open details for threat report ${report.title}`}
              onClick={() => onSelect(report.report_id)}
              onKeyDown={(event) => {
                if (
                  event.target === event.currentTarget &&
                  (event.key === "Enter" || event.key === " ")
                ) {
                  event.preventDefault();
                  onSelect(report.report_id);
                }
              }}
            >
              <td>
                <strong>{report.title}</strong>
                <div className="muted small">
                  <span className="id-chip" title={report.report_id}>
                    {shortId(report.report_id, 14)}
                  </span>
                </div>
              </td>
              <td>{report.origin_node_name}</td>
              <td>
                <code>{report.threat_indicator}</code>
                <div className="muted small">{report.rule_id}</div>
              </td>
              <td>
                <StatusBadge value={report.severity} />
              </td>
              <td>
                <Badge tone={report.signature_verified ? "ok" : "danger"}>
                  {report.signature_verified ? "Ed25519 verified" : "Not verified"}
                </Badge>
                <div className="muted small">
                  {report.trusted ? "Trusted" : "Untrusted"}
                </div>
              </td>
              <td>
                <div>{formatDateTime(report.detected_at)}</div>
                <div className="muted small">
                  Received {formatDateTime(report.received_at)}
                </div>
              </td>
              <td>{report.evidence_count}</td>
              <td>
                <button
                  type="button"
                  className="button button-ghost"
                  onClick={(event) => {
                    event.stopPropagation();
                    onSelect(report.report_id);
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
  );
}

export function ThreatReportDrawer({
  open,
  detail,
  detailError,
  loading,
  onClose,
}: {
  open: boolean;
  detail: ThreatReportRecord | null;
  detailError: string | null;
  loading: boolean;
  onClose: () => void;
}) {
  return (
    <Drawer
      open={open}
      title={detail?.title ?? "Threat report"}
      subtitle={detail ? `Report ${shortId(detail.report_id, 18)}` : undefined}
      onClose={onClose}
    >
      {loading && !detail ? (
        <LoadingState label="Loading threat report…" />
      ) : detailError && !detail ? (
        <ErrorBanner message={detailError} />
      ) : detail ? (
        <div className="drawer-stack">
          {detailError && <ErrorBanner message={detailError} stale />}
          <div className="badge-row">
            <StatusBadge value={detail.severity} />
            <Badge tone={detail.signature_verified ? "ok" : "danger"}>
              {detail.signature_verified ? "Signature verified" : "Signature not verified"}
            </Badge>
            <Badge tone={detail.trusted ? "ok" : "danger"}>
              {detail.trusted ? "Trusted intelligence" : "Rejected / untrusted"}
            </Badge>
          </div>
          <KeyValueList
            entries={[
              { label: "Report ID", value: <code>{detail.report_id}</code> },
              { label: "Detection ID", value: <code>{detail.detection_id}</code> },
              {
                label: "Reporting agent",
                value: `${detail.origin_node_name} (${detail.origin_node_id})`,
              },
              { label: "Threat indicator", value: <code>{detail.threat_indicator}</code> },
              { label: "Rule", value: detail.rule_id },
              { label: "Severity", value: <StatusBadge value={detail.severity} /> },
              {
                label: "Verification basis",
                value: detail.verification_basis,
              },
              {
                label: "Payload SHA-256",
                value: <code className="wrap-code">{detail.payload_sha256}</code>,
              },
              {
                label: "Key fingerprint",
                value: <code className="wrap-code">{detail.key_fingerprint ?? "—"}</code>,
              },
              {
                label: "Evidence records",
                value: String(detail.evidence_count),
              },
              { label: "Detected at", value: formatDateTime(detail.detected_at) },
              {
                label: "Report created at",
                value: formatDateTime(detail.report_created_at),
              },
              { label: "Received by backend", value: formatDateTime(detail.received_at) },
            ]}
          />
          <h3>Explanation</h3>
          <p className="explanation-text">{detail.explanation}</p>
          <p className="muted small">
            Verification status is evaluated by the backend against the reporting
            agent's Ed25519 key; this view does not perform or override policy or
            signature decisions.
          </p>
        </div>
      ) : null}
    </Drawer>
  );
}
