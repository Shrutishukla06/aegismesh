"""Shared canonicalization, hashing and signing helpers for threat reports."""

from __future__ import annotations

import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aegis_contracts.canonical import canonical_json_bytes
from aegis_contracts.crypto import sign_bytes, verify_bytes
from aegis_contracts.models import (
    SignedThreatReport,
    ThreatReportPayload,
)


def unsigned_threat_payload(payload: ThreatReportPayload) -> ThreatReportPayload:
    """Return a payload containing only unsigned report fields.

    Passing a :class:`SignedThreatReport` (or record subclass) strips the hash,
    signature and any storage-only fields so they can never leak into the
    canonical bytes that are hashed and signed.
    """

    return ThreatReportPayload.model_validate(
        {name: getattr(payload, name) for name in ThreatReportPayload.model_fields}
    )


def canonical_threat_payload_bytes(payload: ThreatReportPayload) -> bytes:
    """Return canonical UTF-8 JSON bytes for a report's unsigned payload."""

    unsigned = unsigned_threat_payload(payload)
    return canonical_json_bytes(unsigned)


def threat_payload_sha256(payload: ThreatReportPayload) -> str:
    """Return the lowercase hex SHA-256 digest of the canonical payload."""

    return hashlib.sha256(canonical_threat_payload_bytes(payload)).hexdigest()


def hash_matches(report: SignedThreatReport) -> bool:
    """Return True when ``payload_sha256`` matches the canonical payload."""

    expected = threat_payload_sha256(report)
    return hmac.compare_digest(report.payload_sha256, expected)


def signature_matches(
    report: SignedThreatReport, public_key: Ed25519PublicKey
) -> bool:
    """Return True when ``signature`` verifies over the canonical payload."""

    return verify_bytes(public_key, canonical_threat_payload_bytes(report), report.signature)


def sign_threat_payload(
    private_key: Ed25519PrivateKey, payload: ThreatReportPayload
) -> SignedThreatReport:
    """Hash and Ed25519-sign an unsigned threat report payload."""

    unsigned = unsigned_threat_payload(payload)
    canonical = canonical_threat_payload_bytes(unsigned)
    digest = hashlib.sha256(canonical).hexdigest()
    signature = sign_bytes(private_key, canonical)
    document = unsigned.model_dump(mode="python")
    document["payload_sha256"] = digest
    document["signature"] = signature
    return SignedThreatReport.model_validate(document)
