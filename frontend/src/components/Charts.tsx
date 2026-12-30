import type { ReactNode } from "react";

import { formatNumber, formatShortDate, humanize } from "../format";
import type { TimeBucket } from "../types";

const SERIES_COLORS = {
  detections: "#38bdf8",
  threat_reports: "#f97316",
  blocked_actions: "#f43f5e",
  ok: "#34d399",
  warn: "#fbbf24",
  danger: "#f87171",
  info: "#60a5fa",
  purple: "#c084fc",
  neutral: "#94a3b8",
};

export type ChartTone = keyof typeof SERIES_COLORS;

export function ChartLegend({
  items,
}: {
  items: Array<{ label: string; color: string }>;
}) {
  return (
    <div className="chart-legend">
      {items.map((item) => (
        <span key={item.label}>
          <i style={{ background: item.color }} aria-hidden="true" />
          {item.label}
        </span>
      ))}
    </div>
  );
}

export function TimeSeriesChart({
  buckets,
  bucketSeconds,
  title,
}: {
  buckets: TimeBucket[];
  bucketSeconds: number;
  title?: string;
}) {
  const width = 760;
  const height = 250;
  const padding = { top: 20, right: 20, bottom: 38, left: 42 };
  const plotWidth = width - padding.left - padding.right;
  const plotHeight = height - padding.top - padding.bottom;
  const maxValue = Math.max(
    1,
    ...buckets.flatMap((bucket) => [
      bucket.detections,
      bucket.threat_reports,
      bucket.blocked_actions,
    ]),
  );
  const hasAny = buckets.some(
    (bucket) =>
      bucket.detections > 0 ||
      bucket.threat_reports > 0 ||
      bucket.blocked_actions > 0,
  );
  const count = Math.max(buckets.length, 2);
  const xFor = (index: number) =>
    padding.left + (index / (count - 1)) * plotWidth;
  const yFor = (value: number) =>
    padding.top + plotHeight - (value / maxValue) * plotHeight;

  const linePath = (key: keyof Pick<TimeBucket, "detections" | "threat_reports" | "blocked_actions">) =>
    buckets
      .map((bucket, index) => `${index === 0 ? "M" : "L"}${xFor(index).toFixed(1)},${yFor(bucket[key]).toFixed(1)}`)
      .join(" ");

  const areaPath = (key: keyof Pick<TimeBucket, "detections" | "threat_reports" | "blocked_actions">) => {
    if (!buckets.length) return "";
    const line = linePath(key);
    return `${line} L${xFor(buckets.length - 1).toFixed(1)},${yFor(0).toFixed(1)} L${xFor(0).toFixed(1)},${yFor(0).toFixed(1)} Z`;
  };

  const tickValues = Array.from({ length: 5 }, (_, index) =>
    Math.round((maxValue / 4) * index),
  );
  const labelIndices =
    buckets.length <= 1
      ? [0]
      : Array.from(
          new Set([
            0,
            Math.floor((buckets.length - 1) / 2),
            buckets.length - 1,
          ]),
        );

  const bucketMinutes = Math.round(bucketSeconds / 60);

  return (
    <div className="chart-block">
      {title && <h3>{title}</h3>}
      <ChartLegend
        items={[
          { label: "Detections", color: SERIES_COLORS.detections },
          { label: "Threat reports", color: SERIES_COLORS.threat_reports },
          { label: "Blocked actions", color: SERIES_COLORS.blocked_actions },
        ]}
      />
      {!hasAny && (
        <p className="chart-note">
          No recorded activity in this window. These are real zero values from the
          backend, not missing data.
        </p>
      )}
      <svg
        className="chart-svg"
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="Threat activity over time"
      >
        {tickValues.map((tick) => (
          <g key={tick}>
            <line
              x1={padding.left}
              x2={width - padding.right}
              y1={yFor(tick)}
              y2={yFor(tick)}
              className="chart-grid"
            />
            <text
              x={padding.left - 8}
              y={yFor(tick) + 4}
              textAnchor="end"
              className="chart-axis-label"
            >
              {formatNumber(tick)}
            </text>
          </g>
        ))}
        {buckets.length > 0 && (
          <>
            <path
              d={areaPath("detections")}
              fill={SERIES_COLORS.detections}
              opacity="0.1"
            />
            <path
              d={areaPath("threat_reports")}
              fill={SERIES_COLORS.threat_reports}
              opacity="0.08"
            />
            <path
              d={linePath("detections")}
              fill="none"
              stroke={SERIES_COLORS.detections}
              strokeWidth="2.2"
            />
            <path
              d={linePath("threat_reports")}
              fill="none"
              stroke={SERIES_COLORS.threat_reports}
              strokeWidth="2.2"
            />
            <path
              d={linePath("blocked_actions")}
              fill="none"
              stroke={SERIES_COLORS.blocked_actions}
              strokeWidth="2"
              strokeDasharray="5 4"
            />
          </>
        )}
        {labelIndices.map((index) =>
          buckets[index] ? (
            <text
              key={index}
              x={xFor(index)}
              y={height - 12}
              textAnchor={
                index === 0
                  ? "start"
                  : index === buckets.length - 1
                    ? "end"
                    : "middle"
              }
              className="chart-axis-label"
            >
              {formatShortDate(buckets[index].bucket_start)}
            </text>
          ) : null,
        )}
      </svg>
      <p className="chart-footnote">
        Bucket size: {bucketMinutes >= 60 ? `${bucketMinutes / 60}h` : `${bucketMinutes}m`}
      </p>
    </div>
  );
}

export interface BarDatum {
  label: string;
  value: number;
  tone?: ChartTone;
}

export function BarList({
  items,
  emptyMessage = "No recorded values.",
  showPercent = false,
  maxOverride,
}: {
  items: BarDatum[];
  emptyMessage?: string;
  showPercent?: boolean;
  maxOverride?: number;
}) {
  const total = items.reduce((sum, item) => sum + item.value, 0);
  const max = Math.max(
    1,
    maxOverride ?? 0,
    ...items.map((item) => item.value),
  );
  if (!items.length) {
    return <p className="chart-note">{emptyMessage}</p>;
  }
  return (
    <div className="bar-list">
      {total === 0 && <p className="chart-note">{emptyMessage}</p>}
      {items.map((item) => {
        const width = `${Math.max(0, Math.min(100, (item.value / max) * 100))}%`;
        const percent = total > 0 ? (item.value / total) * 100 : 0;
        return (
          <div className="bar-row" key={item.label}>
            <div className="bar-row-head">
              <span>{humanize(item.label)}</span>
              <strong>
                {formatNumber(item.value)}
                {showPercent && total > 0 ? ` (${percent.toFixed(0)}%)` : ""}
              </strong>
            </div>
            <div className="bar-track" aria-hidden="true">
              <div
                className="bar-fill"
                style={{
                  width,
                  background: SERIES_COLORS[item.tone ?? "info"],
                }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export interface DonutDatum {
  label: string;
  value: number;
  tone?: ChartTone;
}

export function DonutChart({
  items,
  centerLabel = "Total",
  emptyMessage = "No recorded values.",
}: {
  items: DonutDatum[];
  centerLabel?: string;
  emptyMessage?: string;
}) {
  const filtered = items.filter((item) => item.value > 0);
  const total = filtered.reduce((sum, item) => sum + item.value, 0);
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  return (
    <div className="donut-wrap">
      <div className="donut-figure">
        <svg viewBox="0 0 140 140" role="img" aria-label={`${centerLabel} distribution`}>
          <circle
            cx="70"
            cy="70"
            r={radius}
            fill="none"
            stroke="rgba(148,163,184,0.16)"
            strokeWidth="16"
          />
          {total > 0 &&
            filtered.map((item) => {
              const fraction = item.value / total;
              const dash = fraction * circumference;
              const segment = (
                <circle
                  key={item.label}
                  cx="70"
                  cy="70"
                  r={radius}
                  fill="none"
                  stroke={SERIES_COLORS[item.tone ?? "info"]}
                  strokeWidth="16"
                  strokeDasharray={`${dash} ${circumference - dash}`}
                  strokeDashoffset={-offset}
                  transform="rotate(-90 70 70)"
                />
              );
              offset += dash;
              return segment;
            })}
          <text x="70" y="66" textAnchor="middle" className="donut-total">
            {formatNumber(total)}
          </text>
          <text x="70" y="84" textAnchor="middle" className="donut-center-label">
            {centerLabel}
          </text>
        </svg>
      </div>
      <div className="donut-legend">
        {total === 0 ? (
          <p className="chart-note">{emptyMessage}</p>
        ) : (
          items.map((item) => (
            <div key={item.label} className="donut-legend-row">
              <span>
                <i
                  style={{
                    background: SERIES_COLORS[item.tone ?? "info"],
                  }}
                  aria-hidden="true"
                />
                {humanize(item.label)}
              </span>
              <strong>
                {formatNumber(item.value)}
                {total > 0 ? ` · ${((item.value / total) * 100).toFixed(0)}%` : ""}
              </strong>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export function InlineNotice({
  children,
  tone = "info",
}: {
  children: ReactNode;
  tone?: "info" | "warn" | "danger";
}) {
  return <div className={`inline-notice notice-${tone}`}>{children}</div>;
}
