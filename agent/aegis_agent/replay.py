"""PCAP replay pipeline: extract flows, run detectors, submit detections."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from aegis_contracts import DetectionRecord, DetectionReport, FlowRecord

from aegis_agent.client import BackendClient
from aegis_agent.flows import FlowExtractionResult, extract_pcap_flows
from aegis_agent.pcap import PcapStats
from aegis_agent.rules import detect_rules


class AnomalyScorer(Protocol):
    """ML detector interface kept separate from the rule engine."""

    def detect(
        self, flows: list[FlowRecord], *, clock=...
    ) -> list[DetectionReport]: ...


@dataclass(frozen=True)
class PcapAnalysis:
    pcap_path: str
    stats: PcapStats
    flows: list[FlowRecord]
    rule_detections: list[DetectionReport]
    ml_detections: list[DetectionReport]


@dataclass
class ReplayResult:
    analysis: PcapAnalysis
    accepted: list[DetectionRecord] = field(default_factory=list)
    duplicates: int = 0

    @property
    def detections(self) -> list[DetectionReport]:
        return self.analysis.rule_detections + self.analysis.ml_detections


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def analyze_pcap(
    pcap_path: Path | str,
    *,
    anomaly_detector: AnomalyScorer | None = None,
    clock=_utcnow,
) -> PcapAnalysis:
    """Extract flows and run rule detection, plus optional ML scoring."""

    extracted: FlowExtractionResult = extract_pcap_flows(pcap_path)
    rule_detections = detect_rules(extracted.flows, clock=clock)
    ml_detections: list[DetectionReport] = []
    if anomaly_detector is not None:
        ml_detections = anomaly_detector.detect(extracted.flows, clock=clock)
    return PcapAnalysis(
        pcap_path=str(pcap_path),
        stats=extracted.stats,
        flows=extracted.flows,
        rule_detections=rule_detections,
        ml_detections=ml_detections,
    )


def replay_pcap(
    client: BackendClient,
    pcap_path: Path | str,
    *,
    anomaly_detector: AnomalyScorer | None = None,
    clock=_utcnow,
) -> ReplayResult:
    """Analyze a capture and submit every detection under this agent's key."""

    analysis = analyze_pcap(
        pcap_path, anomaly_detector=anomaly_detector, clock=clock
    )
    result = ReplayResult(analysis=analysis)
    for detection in analysis.rule_detections + analysis.ml_detections:
        response = client.submit_detection(detection)
        result.accepted.append(response.detection)
        if response.duplicate:
            result.duplicates += 1
    return result
