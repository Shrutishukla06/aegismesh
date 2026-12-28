"""Explainable, threshold-based detection rules over extracted flows.

Each rule returns full :class:`~aegis_contracts.DetectionReport` records with a
unique ID, the observing source, severity, timestamp, an explanation that
states the observed values and thresholds, and the contributing flow evidence.
No confidence score is produced: a rule either matched its documented
condition or it did not.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta, timezone

from aegis_contracts import (
    DetectionEngine,
    DetectionReport,
    DetectionSeverity,
    FlowRecord,
)

MAX_EVIDENCE_FLOWS = 25

PORT_SCAN_WINDOW_SECONDS = 10.0
PORT_SCAN_MIN_DISTINCT_PORTS = 15

SYN_SCAN_WINDOW_SECONDS = 10.0
SYN_SCAN_MIN_SYN_ONLY_FLOWS = 10
SYN_SCAN_MIN_DISTINCT_PORTS = 8
SYN_SCAN_MIN_SYN_ONLY_RATIO = 0.8

SSH_BRUTE_WINDOW_SECONDS = 60.0
SSH_BRUTE_MIN_ATTEMPTS = 10

HIGH_RATE_WINDOW_SECONDS = 10.0
HIGH_RATE_MIN_ATTEMPTS = 25


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _sorted(flows: Iterable[FlowRecord]) -> list[FlowRecord]:
    return sorted(flows, key=lambda flow: (flow.start_time, flow.flow_id))


def _window_end(start: datetime, seconds: float) -> datetime:
    return start + timedelta(seconds=seconds)


def _best_scan_window(
    flows: list[FlowRecord],
    *,
    window_seconds: float,
    score_fn: Callable[[list[FlowRecord]], tuple[float, ...]],
) -> tuple[list[FlowRecord], tuple[float, ...]] | None:
    """Return the highest-scoring sliding window (earliest wins ties)."""

    ordered = _sorted(flows)
    best_window: list[FlowRecord] | None = None
    best_score: tuple[float, ...] | None = None
    for left, first in enumerate(ordered):
        end = _window_end(first.start_time, window_seconds)
        window: list[FlowRecord] = []
        for candidate in ordered[left:]:
            if candidate.start_time > end:
                break
            window.append(candidate)
        score = score_fn(window)
        if best_score is None or score > best_score:
            best_window = window
            best_score = score
    if best_window is None or best_score is None:
        return None
    return best_window, best_score


def _new_detection(
    *,
    rule_id: str,
    title: str,
    explanation: str,
    severity: DetectionSeverity,
    source_ip: str,
    destination_ip: str,
    evidence: list[FlowRecord],
    details: dict[str, str | int | float | bool | None],
    clock: Callable[[], datetime],
) -> DetectionReport:
    return DetectionReport(
        detection_id=uuid.uuid4(),
        engine=DetectionEngine.RULE,
        rule_id=rule_id,
        title=title,
        explanation=explanation,
        severity=severity,
        informational=False,
        source_ip=source_ip,
        destination_ip=destination_ip,
        detected_at=clock(),
        evidence=evidence[:MAX_EVIDENCE_FLOWS],
        details=details,
    )


def detect_port_scan(
    flows: list[FlowRecord], *, clock: Callable[[], datetime] = _utcnow
) -> list[DetectionReport]:
    """Many distinct destination ports on one target within 10 seconds."""

    groups: dict[tuple[str, str], list[FlowRecord]] = defaultdict(list)
    for flow in flows:
        if flow.protocol == "tcp":
            groups[(flow.source_ip, flow.destination_ip)].append(flow)

    detections: list[DetectionReport] = []
    for (source_ip, destination_ip), group in sorted(groups.items()):
        result = _best_scan_window(
            group,
            window_seconds=PORT_SCAN_WINDOW_SECONDS,
            score_fn=lambda window: (len({flow.destination_port for flow in window}),),
        )
        if result is None:
            continue
        window, score = result
        distinct_ports = len({flow.destination_port for flow in window})
        if distinct_ports < PORT_SCAN_MIN_DISTINCT_PORTS:
            continue
        detections.append(
            _new_detection(
                rule_id="port_scan",
                title="TCP port scan detected",
                explanation=(
                    f"Source {source_ip} contacted or attempted {distinct_ports} distinct "
                    f"TCP destination ports on {destination_ip} within a "
                    f"{PORT_SCAN_WINDOW_SECONDS:g}-second window "
                    f"(threshold: at least {PORT_SCAN_MIN_DISTINCT_PORTS} distinct ports). "
                    "This pattern is consistent with a port scan."
                ),
                severity=DetectionSeverity.MEDIUM,
                source_ip=source_ip,
                destination_ip=destination_ip,
                evidence=window,
                details={
                    "observed_distinct_ports": distinct_ports,
                    "threshold_distinct_ports": PORT_SCAN_MIN_DISTINCT_PORTS,
                    "observed_flows_in_window": len(window),
                    "window_seconds": PORT_SCAN_WINDOW_SECONDS,
                },
                clock=clock,
            )
        )
    return detections


def detect_syn_scan(
    flows: list[FlowRecord], *, clock: Callable[[], datetime] = _utcnow
) -> list[DetectionReport]:
    """Unanswered SYN-only flows to many ports: half-open SYN scan pattern."""

    groups: dict[tuple[str, str], list[FlowRecord]] = defaultdict(list)
    for flow in flows:
        if flow.protocol == "tcp":
            groups[(flow.source_ip, flow.destination_ip)].append(flow)

    def is_syn_only(flow: FlowRecord) -> bool:
        return (
            flow.syn_count >= 1
            and flow.reverse_packet_count == 0
            and flow.syn_ack_count == 0
        )

    detections: list[DetectionReport] = []
    for (source_ip, destination_ip), group in sorted(groups.items()):
        def score(window: list[FlowRecord]) -> tuple[float, ...]:
            unanswered = [flow for flow in window if is_syn_only(flow)]
            general_ports = len({flow.destination_port for flow in unanswered})
            return (len(unanswered), general_ports)

        result = _best_scan_window(
            group, window_seconds=SYN_SCAN_WINDOW_SECONDS, score_fn=score
        )
        if result is None:
            continue
        window, _ = result
        syn_only = [flow for flow in window if is_syn_only(flow)]
        syn_only_ports = len({flow.destination_port for flow in syn_only})
        ratio = len(syn_only) / len(window) if window else 0.0
        if (
            len(syn_only) < SYN_SCAN_MIN_SYN_ONLY_FLOWS
            or syn_only_ports < SYN_SCAN_MIN_DISTINCT_PORTS
            or ratio < SYN_SCAN_MIN_SYN_ONLY_RATIO
        ):
            continue
        detections.append(
            _new_detection(
                rule_id="syn_scan",
                title="Suspicious SYN scan activity detected",
                explanation=(
                    f"Source {source_ip} sent {len(syn_only)} unanswered SYN-only TCP flows "
                    f"to {syn_only_ports} distinct destination ports on {destination_ip} "
                    f"within a {SYN_SCAN_WINDOW_SECONDS:g}-second window "
                    f"({ratio:.0%} of {len(window)} TCP flows in the window were SYN-only; "
                    f"thresholds: at least {SYN_SCAN_MIN_SYN_ONLY_FLOWS} SYN-only flows, "
                    f"{SYN_SCAN_MIN_DISTINCT_PORTS} ports and "
                    f"{SYN_SCAN_MIN_SYN_ONLY_RATIO:.0%} SYN-only). "
                    "This is consistent with SYN scanning or suspicious SYN activity."
                ),
                severity=DetectionSeverity.HIGH,
                source_ip=source_ip,
                destination_ip=destination_ip,
                evidence=syn_only,
                details={
                    "observed_syn_only_flows": len(syn_only),
                    "observed_distinct_ports": syn_only_ports,
                    "observed_tcp_flows_in_window": len(window),
                    "observed_syn_only_ratio": round(ratio, 4),
                    "threshold_syn_only_flows": SYN_SCAN_MIN_SYN_ONLY_FLOWS,
                    "threshold_distinct_ports": SYN_SCAN_MIN_DISTINCT_PORTS,
                    "threshold_syn_only_ratio": SYN_SCAN_MIN_SYN_ONLY_RATIO,
                    "window_seconds": SYN_SCAN_WINDOW_SECONDS,
                },
                clock=clock,
            )
        )
    return detections


def detect_ssh_bruteforce(
    flows: list[FlowRecord], *, clock: Callable[[], datetime] = _utcnow
) -> list[DetectionReport]:
    """Repeated SSH connection attempts from one source to one target."""

    groups: dict[tuple[str, str], list[FlowRecord]] = defaultdict(list)
    for flow in flows:
        if flow.protocol == "tcp" and flow.destination_port == 22 and flow.syn_count >= 1:
            groups[(flow.source_ip, flow.destination_ip)].append(flow)

    detections: list[DetectionReport] = []
    for (source_ip, destination_ip), group in sorted(groups.items()):
        result = _best_scan_window(
            group,
            window_seconds=SSH_BRUTE_WINDOW_SECONDS,
            score_fn=lambda window: (float(len(window)),),
        )
        if result is None:
            continue
        window, score = result
        attempts = int(score[0])
        if attempts < SSH_BRUTE_MIN_ATTEMPTS:
            continue
        detections.append(
            _new_detection(
                rule_id="ssh_bruteforce",
                title="SSH brute-force pattern detected",
                explanation=(
                    f"Source {source_ip} made {attempts} TCP connection attempts to SSH "
                    f"(port 22) on {destination_ip} within a "
                    f"{SSH_BRUTE_WINDOW_SECONDS:g}-second window "
                    f"(threshold: at least {SSH_BRUTE_MIN_ATTEMPTS} attempts). "
                    "Repeated SSH connection attempts from one source are consistent "
                    "with an SSH brute-force attempt; traffic contents are not inspected."
                ),
                severity=DetectionSeverity.HIGH,
                source_ip=source_ip,
                destination_ip=destination_ip,
                evidence=window,
                details={
                    "observed_ssh_attempts": attempts,
                    "threshold_ssh_attempts": SSH_BRUTE_MIN_ATTEMPTS,
                    "window_seconds": SSH_BRUTE_WINDOW_SECONDS,
                },
                clock=clock,
            )
        )
    return detections


def detect_high_connection_rate(
    flows: list[FlowRecord], *, clock: Callable[[], datetime] = _utcnow
) -> list[DetectionReport]:
    """A source initiating a large number of TCP connections in 10 seconds."""

    groups: dict[str, list[FlowRecord]] = defaultdict(list)
    for flow in flows:
        if flow.protocol == "tcp" and flow.syn_count >= 1:
            groups[flow.source_ip].append(flow)

    detections: list[DetectionReport] = []
    for source_ip, group in sorted(groups.items()):
        result = _best_scan_window(
            group,
            window_seconds=HIGH_RATE_WINDOW_SECONDS,
            score_fn=lambda window: (float(len(window)),),
        )
        if result is None:
            continue
        window, score = result
        attempts = int(score[0])
        if attempts < HIGH_RATE_MIN_ATTEMPTS:
            continue
        destinations = sorted({flow.destination_ip for flow in window})
        distinct_ports = len({flow.destination_port for flow in window})
        detections.append(
            _new_detection(
                rule_id="high_connection_rate",
                title="Unusually high TCP connection rate",
                explanation=(
                    f"Source {source_ip} initiated {attempts} TCP connection attempts in a "
                    f"{HIGH_RATE_WINDOW_SECONDS:g}-second window "
                    f"(threshold: at least {HIGH_RATE_MIN_ATTEMPTS}), touching "
                    f"{len(destinations)} destination host(s) and {distinct_ports} port(s). "
                    "A high connection rate can indicate scanning, a flood, or an intense "
                    "but legitimate client, so it is reported separately from port scanning."
                ),
                severity=DetectionSeverity.MEDIUM,
                source_ip=source_ip,
                destination_ip=destinations[0],
                evidence=window,
                details={
                    "observed_connection_attempts": attempts,
                    "threshold_connection_attempts": HIGH_RATE_MIN_ATTEMPTS,
                    "observed_destination_hosts": len(destinations),
                    "observed_destination_ports": distinct_ports,
                    "window_seconds": HIGH_RATE_WINDOW_SECONDS,
                },
                clock=clock,
            )
        )
    return detections


RULE_DETECTORS: tuple[Callable[..., list[DetectionReport]], ...] = (
    detect_port_scan,
    detect_syn_scan,
    detect_ssh_bruteforce,
    detect_high_connection_rate,
)


def detect_rules(
    flows: list[FlowRecord], *, clock: Callable[[], datetime] = _utcnow
) -> list[DetectionReport]:
    """Run every M2 rule in a stable order and return all matches."""

    detections: list[DetectionReport] = []
    for detector in RULE_DETECTORS:
        detections.extend(detector(flows, clock=clock))
    return detections
