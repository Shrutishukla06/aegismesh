"""Agent-side creation and signing of actionable threat reports.

Only actionable rule detections owned by the local agent are eligible. ML
anomalies and informational findings are rejected before any signing happens.
The local Ed25519 private key is used only to sign the canonical unsigned
payload and is never included in a report, sent to the backend or logged.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from uuid import UUID, uuid4

from pydantic import ValidationError

from aegis_contracts import (
    ML_ANOMALY_RULE_ID,
    DetectionEngine,
    DetectionRecord,
    DetectionReport,
    DetectionSeverity,
    SignedThreatReport,
    ThreatReportPayload,
    ThreatReportRecord,
    encode_public_key,
    load_private_key_pem,
    sign_threat_payload,
)

from aegis_agent.identity import AgentIdentity
from aegis_agent.local_state import LocalState


class ThreatReportError(ValueError):
    """A detection cannot be reported or a local report cannot be signed."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def is_actionable_detection(detection: DetectionReport) -> bool:
    """Return True only for non-informational rule detections."""

    return (
        detection.engine == DetectionEngine.RULE
        and not detection.informational
        and detection.severity != DetectionSeverity.INFO
        and detection.rule_id != ML_ANOMALY_RULE_ID
    )


def _require_eligible_detection(
    detection: DetectionRecord, identity: AgentIdentity
) -> None:
    if not isinstance(detection, DetectionRecord):
        raise ThreatReportError(
            "Only persisted detections with node ownership can be reported."
        )
    if detection.node_id != identity.node_id or detection.node_name != identity.name:
        raise ThreatReportError(
            "Refusing to sign a detection that belongs to another node."
        )
    if not is_actionable_detection(detection):
        raise ThreatReportError(
            "Only actionable rule detections can be reported; ML anomalies and "
            "informational findings are excluded."
        )


def build_threat_report_payload(
    detection: DetectionRecord,
    identity: AgentIdentity,
    *,
    report_id: UUID | None = None,
    clock: Callable[[], datetime] = _utcnow,
) -> ThreatReportPayload:
    """Build a validated unsigned report from one owned actionable detection."""

    _require_eligible_detection(detection, identity)
    try:
        return ThreatReportPayload(
            report_id=report_id or uuid4(),
            detection_id=detection.detection_id,
            origin_node_id=identity.node_id,
            origin_node_name=identity.name,
            engine="rule",
            threat_indicator=detection.source_ip,
            rule_id=detection.rule_id,
            title=detection.title,
            explanation=detection.explanation,
            severity=detection.severity,
            detected_at=detection.detected_at,
            evidence=list(detection.evidence),
            report_created_at=clock(),
        )
    except ValidationError as exc:
        raise ThreatReportError(
            "Detection cannot be converted into a valid threat report."
        ) from exc


def create_signed_threat_report(
    detection: DetectionRecord,
    identity: AgentIdentity,
    *,
    report_id: UUID | None = None,
    clock: Callable[[], datetime] = _utcnow,
) -> SignedThreatReport:
    """Create, hash and sign a threat report with the agent's private key."""

    payload = build_threat_report_payload(
        detection, identity, report_id=report_id, clock=clock
    )
    try:
        private_key = load_private_key_pem(identity.private_key_pem.encode("ascii"))
    except Exception as exc:
        raise ThreatReportError(
            "Local private key cannot be loaded for signing."
        ) from exc
    if encode_public_key(private_key.public_key()) != identity.public_key:
        raise ThreatReportError(
            "Local private key does not match the agent's registered public key."
        )
    return sign_threat_payload(private_key, payload)


def report_state_key(detection_id: UUID) -> str:
    return f"threat_report:{detection_id}"


def get_or_create_signed_report(
    detection: DetectionRecord,
    identity: AgentIdentity,
    state: LocalState | None = None,
    *,
    clock: Callable[[], datetime] = _utcnow,
) -> tuple[SignedThreatReport, bool]:
    """Reuse a locally stored signed report for this detection, or create one.

    Returns ``(report, created)``. Reusing the exact signed bytes makes retries
    after a timeout or dropped response idempotent on the backend.
    """

    _require_eligible_detection(detection, identity)
    key = report_state_key(detection.detection_id)
    if state is not None:
        stored_raw = state.get_json(key)
        if stored_raw is not None:
            try:
                stored = SignedThreatReport.model_validate(stored_raw)
            except ValidationError as exc:
                raise ThreatReportError(
                    "Stored signed threat report is invalid; refusing to replace it silently."
                ) from exc
            if (
                stored.detection_id != detection.detection_id
                or stored.origin_node_id != identity.node_id
                or stored.origin_node_name != identity.name
            ):
                raise ThreatReportError(
                    "Stored signed threat report does not match this agent or detection."
                )
            return stored, False

    report = create_signed_threat_report(detection, identity, clock=clock)
    if state is not None:
        state.set_json(key, report.model_dump(mode="json"))
    return report, True


def signed_report_from_record(record: ThreatReportRecord) -> SignedThreatReport:
    """Rebuild the signed wire report from a stored backend record."""

    return SignedThreatReport.model_validate(
        {name: getattr(record, name) for name in SignedThreatReport.model_fields}
    )
