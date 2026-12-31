"""M5 agent tests for threat-intelligence sharing and independent verification."""

from __future__ import annotations

import base64
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote

import httpx
import pytest

from aegis_agent import cli as cli_module
from aegis_agent import intel as intel_module
from aegis_agent.client import (
    BackendClient,
    BackendHTTPError,
    BackendProtocolError,
    TransientBackendError,
)
from aegis_agent.identity import (
    AgentIdentity,
    SeedFile,
    create_identity_from_seed,
    identity_path,
    resolve_identity,
    save_identity,
)
from aegis_agent.intel import (
    IntelStore,
    intel_db_path,
    parse_report_envelope,
    parse_report_record,
    sync_intel,
    verify_report,
)
from aegis_agent.local_state import LocalState
from aegis_agent.reports import create_signed_threat_report
from aegis_agent.runtime import AgentRuntime
from aegis_contracts import (
    ML_ANOMALY_RULE_ID,
    DetectionEngine,
    DetectionReport,
    DetectionSeverity,
    FlowRecord,
    NodePublicIdentity,
    ThreatReportPayload,
    ThreatReportRecord,
    encode_public_key,
    generate_ed25519_private_key,
    public_key_fingerprint,
    sign_threat_payload,
    threat_payload_sha256,
)


# ---------------------------------------------------------------------------
# Fixture data helpers
# ---------------------------------------------------------------------------


def _at(second: int) -> datetime:
    return datetime(2026, 1, 1, 0, 0, second, tzinfo=timezone.utc)


def _parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _flow() -> dict:
    return {
        "flow_id": "a" * 24,
        "source_ip": "203.0.113.50",
        "destination_ip": "198.51.100.20",
        "source_port": 40000,
        "destination_port": 21,
        "protocol": "tcp",
        "start_time": "2026-01-01T00:00:00Z",
        "end_time": "2026-01-01T00:00:00.003Z",
        "duration_seconds": 0.003,
        "packet_count": 4,
        "forward_packet_count": 3,
        "reverse_packet_count": 1,
        "byte_count": 160,
        "forward_byte_count": 120,
        "reverse_byte_count": 40,
        "syn_count": 1,
        "syn_ack_count": 1,
        "ack_count": 2,
        "fin_count": 0,
        "rst_count": 1,
        "psh_count": 0,
        "urg_count": 0,
        "packet_rate": 4.0,
        "byte_rate": 160.0,
    }


def _make_origin(
    name: str = "node-author", *, registered: bool = True
) -> tuple[object, NodePublicIdentity]:
    private_key = generate_ed25519_private_key()
    public_key = private_key.public_key()
    identity = NodePublicIdentity(
        node_id=uuid.uuid4(),
        name=name,
        public_key=encode_public_key(public_key) if registered else None,
        key_fingerprint=public_key_fingerprint(public_key) if registered else None,
        registered=registered,
    )
    return private_key, identity


def _payload_dict(
    origin: NodePublicIdentity,
    *,
    report_id: uuid.UUID | None = None,
    **overrides: object,
) -> dict:
    data: dict[str, object] = {
        "schema_version": 1,
        "report_id": str(report_id or uuid.uuid4()),
        "detection_id": str(uuid.uuid4()),
        "origin_node_id": str(origin.node_id),
        "origin_node_name": origin.name,
        "engine": "rule",
        "threat_indicator": "203.0.113.50",
        "rule_id": "port_scan",
        "title": "TCP port scan detected",
        "explanation": "Source contacted 20 distinct destination ports in 10 seconds.",
        "severity": "medium",
        "detected_at": "2026-01-01T00:00:05Z",
        "evidence": [_flow()],
        "report_created_at": "2026-01-01T00:00:06Z",
    }
    data.update(overrides)
    return data


def _signed_dict(
    private_key,
    origin: NodePublicIdentity,
    *,
    received_at: datetime | None = None,
    report_id: uuid.UUID | None = None,
    **overrides: object,
) -> dict:
    """Build a valid shared-report JSON document with a storage envelope."""

    payload = ThreatReportPayload.model_validate(
        _payload_dict(origin, report_id=report_id, **overrides)
    )
    signed = sign_threat_payload(private_key, payload)
    document = signed.model_dump(mode="json")
    document["received_at"] = (received_at or _at(0)).isoformat()
    return document


def _record_key(item: dict) -> tuple[datetime, uuid.UUID]:
    return _parse_iso(item["received_at"]), uuid.UUID(item["report_id"])


def _parse_cursor_key(
    cursor: dict | None,
) -> tuple[datetime, uuid.UUID] | None:
    if cursor is None:
        return None
    return _parse_iso(cursor["received_at"]), uuid.UUID(cursor["report_id"])


def _identity(name: str = "node-b") -> AgentIdentity:
    return create_identity_from_seed(
        SeedFile(
            name=name,
            node_id=uuid.uuid4(),
            backend_url="http://backend",
            api_key="test-api-key",
        )
    )


def _write_identity(
    state_root: Path, name: str = "node-a", *, registered: bool = True
) -> AgentIdentity:
    identity = _identity(name)
    if registered:
        identity = identity.model_copy(
            update={"registered": True, "registered_at": "2026-01-01T00:00:00Z"}
        )
    save_identity(identity_path(state_root, name), identity)
    return identity


def _db_state(state_root: Path, name: str) -> dict[str, object]:
    path = intel_db_path(state_root, name)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    try:
        received = [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM received_intelligence ORDER BY report_id"
            )
        ]
        rejected = [
            dict(row)
            for row in connection.execute(
                "SELECT * FROM rejected_reports ORDER BY report_id"
            )
        ]
        cursor_row = connection.execute(
            "SELECT value FROM sync_state WHERE key = 'cursor'"
        ).fetchone()
    finally:
        connection.close()
    cursor = json.loads(cursor_row["value"]) if cursor_row is not None else None
    return {"received": received, "rejected": rejected, "cursor": cursor}


# ---------------------------------------------------------------------------
# Fake backend for deterministic agent-side edge cases
# ---------------------------------------------------------------------------


class _FakeIntelBackend:
    """Minimal cursor-aware backend serving raw shared-report JSON."""

    def __init__(
        self,
        items: list[dict] | None = None,
        identities: dict[str, NodePublicIdentity] | None = None,
    ) -> None:
        self.items = list(items or [])
        self.identities = dict(identities or {})
        self.list_calls: list[dict[str, str]] = []
        self.identity_calls: list[str] = []
        self.list_error_sequence: list[int | None] = []
        self.identity_error_sequence: dict[str, list[int | None]] = {}
        self.ignore_cursor = False

    @staticmethod
    def _error(status: int) -> httpx.Response:
        codes = {
            401: "invalid_api_key",
            403: "node_revoked",
            404: "node_not_found",
            500: "internal_error",
            503: "service_unavailable",
        }
        return httpx.Response(
            status,
            json={
                "error": {
                    "code": codes.get(status, "http_error"),
                    "message": "fake backend error",
                }
            },
        )

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path == "/api/v1/agent/threat-reports":
            params = {key: str(value) for key, value in request.url.params.items()}
            self.list_calls.append(params)
            if self.list_error_sequence:
                status = self.list_error_sequence.pop(0)
                if status is not None:
                    return self._error(status)
            ordered = sorted(self.items, key=_record_key)
            after_received_at = params.get("after_received_at")
            after_id = params.get("after_id")
            if (
                not self.ignore_cursor
                and after_received_at is not None
                and after_id is not None
            ):
                cursor = (_parse_iso(after_received_at), uuid.UUID(after_id))
                ordered = [item for item in ordered if _record_key(item) > cursor]
            limit = int(params.get("limit", "100"))
            return httpx.Response(200, json=ordered[:limit])

        prefix = "/api/v1/agent/nodes/"
        suffix = "/identity"
        if (
            request.method == "GET"
            and path.startswith(prefix)
            and path.endswith(suffix)
        ):
            name = unquote(path[len(prefix) : -len(suffix)])
            self.identity_calls.append(name)
            errors = self.identity_error_sequence.get(name)
            if errors:
                status = errors.pop(0)
                if status is not None:
                    return self._error(status)
            identity = self.identities.get(name)
            if identity is None:
                return self._error(404)
            body = (
                identity.model_dump(mode="json")
                if isinstance(identity, NodePublicIdentity)
                else identity
            )
            return httpx.Response(200, json=body)

        return self._error(404)


@contextmanager
def _client_for(backend: _FakeIntelBackend):
    http_client = httpx.Client(
        transport=httpx.MockTransport(backend.handle), base_url="http://backend"
    )
    client = BackendClient("http://backend", "test-api-key", http_client=http_client)
    try:
        yield client
    finally:
        client.close()
        http_client.close()


def _install_cli_transport(monkeypatch, handler) -> None:
    def factory(backend_url, api_key, *, timeout=5.0, **_kwargs):
        http_client = httpx.Client(
            transport=httpx.MockTransport(handler), base_url=backend_url
        )
        return BackendClient(
            backend_url, api_key, timeout=timeout, http_client=http_client
        )

    monkeypatch.setattr(cli_module, "BackendClient", factory)


def _install_cli_backend(monkeypatch, backend: _FakeIntelBackend) -> None:
    _install_cli_transport(monkeypatch, backend.handle)


@pytest.fixture
def restore_logging():
    import logging

    root = logging.getLogger()
    handlers = list(root.handlers)
    level = root.level
    httpx_level = logging.getLogger("httpx").level
    httpcore_level = logging.getLogger("httpcore").level
    try:
        yield
    finally:
        root.handlers = handlers
        root.setLevel(level)
        logging.getLogger("httpx").setLevel(httpx_level)
        logging.getLogger("httpcore").setLevel(httpcore_level)


# ---------------------------------------------------------------------------
# Independent verification matrix
# ---------------------------------------------------------------------------


def test_parse_report_record_classifies_schema_and_non_actionable_findings() -> None:
    private_key, origin = _make_origin("node-a")
    valid = _signed_dict(private_key, origin, received_at=_at(0))

    record, reason, details = parse_report_record(valid)
    assert record is not None
    assert reason == "" and details == ""
    assert record.report_id == uuid.UUID(valid["report_id"])

    missing_title = dict(valid)
    missing_title.pop("title")
    record, reason, details = parse_report_record(missing_title)
    assert record is None
    assert reason == "schema_invalid"
    assert "title" in details

    bad_severity = dict(valid)
    bad_severity["severity"] = "catastrophic"
    assert parse_report_record(bad_severity)[:2] == (None, "schema_invalid")

    non_dict = parse_report_record(["not", "an", "object"])
    assert non_dict[:2] == (None, "schema_invalid")

    ml_finding = dict(valid)
    ml_finding.update(
        {
            "engine": "ml",
            "rule_id": ML_ANOMALY_RULE_ID,
            "severity": "info",
        }
    )
    assert parse_report_record(ml_finding)[:2] == (None, "not_actionable")

    informational = dict(valid)
    informational["severity"] = "info"
    assert parse_report_record(informational)[:2] == (None, "not_actionable")

    ml_rule = dict(valid)
    ml_rule["rule_id"] = ML_ANOMALY_RULE_ID
    assert parse_report_record(ml_rule)[:2] == (None, "not_actionable")

    envelope_id, envelope_time = parse_report_envelope(
        {"report_id": valid["report_id"], "received_at": "2026-01-01T05:30:00+05:30"}
    )
    assert envelope_id == uuid.UUID(valid["report_id"])
    assert envelope_time == _at(0)

    with pytest.raises(BackendProtocolError):
        parse_report_envelope("not-an-object")
    with pytest.raises(BackendProtocolError):
        parse_report_envelope({"report_id": "not-a-uuid", "received_at": "bad"})


def test_verify_report_independent_verification_matrix() -> None:
    private_key, origin = _make_origin("node-a")
    raw = _signed_dict(private_key, origin, received_at=_at(0))
    record = ThreatReportRecord.model_validate(raw)
    assert verify_report(record, origin) == (
        True,
        True,
        "verified",
        "Report independently verified.",
    )

    # Payload tampering without updating the hash.
    tampered_raw = dict(raw)
    tampered_raw["title"] = "Tampered title"
    tampered = ThreatReportRecord.model_validate(tampered_raw)
    valid, permanent, reason, _ = verify_report(tampered, origin)
    assert (valid, permanent, reason) == (False, True, "payload_hash_mismatch")

    # Recomputing the hash without the private key still fails the signature.
    tampered_payload = ThreatReportPayload.model_validate(
        {name: tampered_raw[name] for name in ThreatReportPayload.model_fields}
    )
    rehashed_raw = dict(tampered_raw)
    rehashed_raw["payload_sha256"] = threat_payload_sha256(tampered_payload)
    rehashed = ThreatReportRecord.model_validate(rehashed_raw)
    assert verify_report(rehashed, origin)[:3] == (
        False,
        True,
        "invalid_signature",
    )

    # Malformed / wrong signature bytes.
    bad_signature_raw = dict(raw)
    bad_signature_raw["signature"] = base64.b64encode(b"\x00" * 64).decode("ascii")
    bad_signature = ThreatReportRecord.model_validate(bad_signature_raw)
    assert verify_report(bad_signature, origin)[:3] == (
        False,
        True,
        "invalid_signature",
    )

    for malformed_signature in (
        "not-base64 at all!",
        base64.b64encode(b"\x00" * 63).decode("ascii"),
        base64.b64encode(b"\x00" * 65).decode("ascii"),
        "sig\u00e9nature",
    ):
        malformed_raw = dict(raw)
        malformed_raw["signature"] = malformed_signature
        malformed = ThreatReportRecord.model_validate(malformed_raw)
        assert verify_report(malformed, origin)[:3] == (
            False,
            True,
            "invalid_signature",
        )

    # A different valid key on the origin identity cannot verify this signature.
    other_key = generate_ed25519_private_key()
    other_public = encode_public_key(other_key.public_key())
    other_origin = origin.model_copy(
        update={
            "public_key": other_public,
            "key_fingerprint": public_key_fingerprint(other_key.public_key()),
        }
    )
    assert verify_report(record, other_origin)[:3] == (
        False,
        True,
        "invalid_signature",
    )

    malformed_key_origin = origin.model_copy(update={"public_key": "not-base64!!"})
    assert verify_report(record, malformed_key_origin)[:3] == (
        False,
        True,
        "origin_key_invalid",
    )

    wrong_fingerprint_origin = origin.model_copy(
        update={"key_fingerprint": "0" * 64}
    )
    assert verify_report(record, wrong_fingerprint_origin)[:3] == (
        False,
        True,
        "fingerprint_mismatch",
    )

    unregistered_origin = origin.model_copy(
        update={
            "registered": False,
            "public_key": None,
            "key_fingerprint": None,
        }
    )
    assert verify_report(record, unregistered_origin)[:3] == (
        False,
        True,
        "origin_not_registered",
    )

    wrong_node_origin = origin.model_copy(update={"node_id": uuid.uuid4()})
    assert verify_report(record, wrong_node_origin)[:3] == (
        False,
        True,
        "origin_identity_mismatch",
    )
    wrong_name_origin = origin.model_copy(update={"name": "node-other"})
    assert verify_report(record, wrong_name_origin)[:3] == (
        False,
        True,
        "origin_identity_mismatch",
    )

    unsupported_schema = record.model_copy(update={"schema_version": 2})
    assert verify_report(unsupported_schema, origin)[:3] == (
        False,
        True,
        "schema_invalid",
    )


def test_intel_store_verified_insert_is_idempotent_and_cursor_roundtrip(
    tmp_path: Path,
) -> None:
    private_key, origin = _make_origin("node-a")
    record = ThreatReportRecord.model_validate(
        _signed_dict(private_key, origin, received_at=_at(0))
    )
    path = intel_db_path(tmp_path, "node-a")
    store = IntelStore(path)
    try:
        assert store.store_verified(record, origin) is True
        assert store.store_verified(record, origin) is False
        assert store.is_verified(record.report_id) is True
        assert store.get_cursor() == (None, None)
        store.record_rejection(uuid.uuid4(), "schema_invalid", "bad")
        assert store.is_rejected(record.report_id) is False
    finally:
        store.close()

    state = _db_state(tmp_path, "node-a")
    received = state["received"]
    rejected = state["rejected"]
    assert len(received) == 1
    assert received[0]["origin_public_key"] == origin.public_key
    assert received[0]["key_fingerprint"] == origin.key_fingerprint
    assert rejected[0]["retry_count"] == 1


def test_intel_store_cursor_normalizes_offsets_and_ignores_corrupt_values(
    tmp_path: Path,
) -> None:
    path = intel_db_path(tmp_path, "node-a")
    report_id = uuid.uuid4()
    valid_cursor = json.dumps(
        {"received_at": "2026-01-01T05:30:00+05:30", "report_id": str(report_id)}
    )

    def write_cursor(value: str) -> None:
        connection = sqlite3.connect(path)
        try:
            with connection:
                connection.execute(
                    """
                    INSERT INTO sync_state (key, value) VALUES ('cursor', ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value
                    """,
                    (value,),
                )
        finally:
            connection.close()

    store = IntelStore(path)
    try:
        store.set_cursor(_at(50), report_id)
        reopened = IntelStore(path)
        try:
            assert reopened.get_cursor() == (_at(50), report_id)
        finally:
            reopened.close()
    finally:
        store.close()

    write_cursor(valid_cursor)
    store = IntelStore(path)
    try:
        assert store.get_cursor() == (_at(0), report_id)
    finally:
        store.close()

    write_cursor(
        json.dumps(
            {"received_at": "2026-01-01T00:00:00", "report_id": str(report_id)}
        )
    )
    store = IntelStore(path)
    try:
        cursor_time, cursor_id = store.get_cursor()
        assert cursor_time == _at(0)
        assert cursor_time is not None and cursor_time.tzinfo is not None
        assert cursor_id == report_id
    finally:
        store.close()

    for corrupt in (
        "not-json",
        json.dumps(["not", "a", "dict"]),
        json.dumps({"received_at": 123, "report_id": str(report_id)}),
        json.dumps({"received_at": "not-a-date", "report_id": str(report_id)}),
        json.dumps({"received_at": "2026-01-01T00:00:00+00:00", "report_id": "bad"}),
    ):
        write_cursor(corrupt)
        store = IntelStore(path)
        try:
            assert store.get_cursor() == (None, None)
        finally:
            store.close()


# ---------------------------------------------------------------------------
# Synchronization behavior against controlled backends
# ---------------------------------------------------------------------------


def test_sync_intel_quarantines_invalid_records_and_keeps_processing(
    tmp_path: Path,
) -> None:
    state_root = tmp_path / "agents"
    receiver = _identity("node-receiver")

    key_valid, origin_valid = _make_origin("node-valid")
    key_schema, origin_schema = _make_origin("node-schema")
    key_hash, origin_hash = _make_origin("node-hash")
    key_sig, origin_sig = _make_origin("node-sig")
    key_ml, origin_ml = _make_origin("node-ml")
    key_info, origin_info = _make_origin("node-info")
    key_mismatch, origin_mismatch = _make_origin("node-mismatch")
    key_fp, origin_fp = _make_origin("node-fp")
    key_badkey, origin_badkey = _make_origin("node-badkey")
    key_unknown, origin_unknown = _make_origin("node-unknown")
    key_unreg, origin_unreg = _make_origin("node-unreg", registered=False)

    expected_rejections: dict[str, str] = {}

    schema_bad = _signed_dict(key_schema, origin_schema, received_at=_at(1))
    schema_bad.pop("title")
    expected_rejections[schema_bad["report_id"]] = "schema_invalid"

    hash_bad = _signed_dict(key_hash, origin_hash, received_at=_at(2))
    hash_bad["title"] = "Tampered after signing"
    expected_rejections[hash_bad["report_id"]] = "payload_hash_mismatch"

    signature_bad = _signed_dict(key_sig, origin_sig, received_at=_at(3))
    signature_bad["signature"] = base64.b64encode(b"\x00" * 64).decode("ascii")
    expected_rejections[signature_bad["report_id"]] = "invalid_signature"

    malformed_signature_bad = _signed_dict(
        key_sig, origin_sig, received_at=_at(4)
    )
    malformed_signature_bad["signature"] = "not-base64 at all!"
    expected_rejections[malformed_signature_bad["report_id"]] = "invalid_signature"

    ml_bad = _signed_dict(key_ml, origin_ml, received_at=_at(4))
    ml_bad.update(
        {"engine": "ml", "rule_id": ML_ANOMALY_RULE_ID, "severity": "info"}
    )
    expected_rejections[ml_bad["report_id"]] = "not_actionable"

    info_bad = _signed_dict(key_info, origin_info, received_at=_at(5))
    info_bad["severity"] = "info"
    expected_rejections[info_bad["report_id"]] = "not_actionable"

    mismatch_bad = _signed_dict(key_mismatch, origin_mismatch, received_at=_at(6))
    expected_rejections[mismatch_bad["report_id"]] = "origin_identity_mismatch"

    fp_bad = _signed_dict(key_fp, origin_fp, received_at=_at(7))
    expected_rejections[fp_bad["report_id"]] = "fingerprint_mismatch"

    badkey_bad = _signed_dict(key_badkey, origin_badkey, received_at=_at(8))
    expected_rejections[badkey_bad["report_id"]] = "origin_key_invalid"

    unknown_bad = _signed_dict(key_unknown, origin_unknown, received_at=_at(9))
    expected_rejections[unknown_bad["report_id"]] = "origin_not_registered"

    unreg_bad = _signed_dict(key_unreg, origin_unreg, received_at=_at(10))
    expected_rejections[unreg_bad["report_id"]] = "origin_not_registered"

    valid = _signed_dict(key_valid, origin_valid, received_at=_at(11))

    items = [
        schema_bad,
        hash_bad,
        signature_bad,
        malformed_signature_bad,
        ml_bad,
        info_bad,
        mismatch_bad,
        fp_bad,
        badkey_bad,
        unknown_bad,
        unreg_bad,
        valid,
    ]
    backend = _FakeIntelBackend(
        items,
        {
            origin_valid.name: origin_valid,
            origin_hash.name: origin_hash,
            origin_sig.name: origin_sig,
            origin_mismatch.name: origin_mismatch.model_copy(
                update={"node_id": uuid.uuid4()}
            ),
            origin_fp.name: origin_fp.model_copy(
                update={"key_fingerprint": "0" * 64}
            ),
            origin_badkey.name: origin_badkey.model_copy(
                update={"public_key": "not-base64!!"}
            ),
            origin_unreg.name: origin_unreg,
        },
    )

    with _client_for(backend) as client:
        result = sync_intel(receiver, client, state_root, page_size=3)

    assert result == {
        "pages": 4,
        "received": 1,
        "rejected": len(expected_rejections),
        "complete": True,
    }
    state = _db_state(state_root, receiver.name)
    assert [row["report_id"] for row in state["received"]] == [valid["report_id"]]
    rejected_map = {
        row["report_id"]: row["reason_code"] for row in state["rejected"]
    }
    assert rejected_map == expected_rejections
    assert all(row["retry_count"] == 1 for row in state["rejected"])
    assert _parse_cursor_key(state["cursor"]) == _record_key(valid)

    # Re-running the same sync is idempotent and does not re-count old rows.
    with _client_for(backend) as client:
        second = sync_intel(receiver, client, state_root, page_size=3)
    assert second == {"pages": 0, "received": 0, "rejected": 0, "complete": True}
    assert _db_state(state_root, receiver.name) == state


def test_sync_intel_conflicting_duplicate_report_id_is_skipped_not_overwritten(
    tmp_path: Path,
) -> None:
    state_root = tmp_path / "agents"
    receiver = _identity("node-receiver")
    key, origin = _make_origin("node-a")
    report_id = uuid.uuid4()
    first = _signed_dict(
        key,
        origin,
        received_at=_at(0),
        report_id=report_id,
        title="First trusted title",
    )
    conflicting = _signed_dict(
        key,
        origin,
        received_at=_at(1),
        report_id=report_id,
        title="Conflicting second title",
    )
    backend = _FakeIntelBackend([first, conflicting], {origin.name: origin})

    with _client_for(backend) as client:
        result = sync_intel(receiver, client, state_root)

    assert result == {"pages": 1, "received": 1, "rejected": 0, "complete": True}
    state = _db_state(state_root, receiver.name)
    assert len(state["received"]) == 1
    stored = state["received"][0]
    assert stored["report_id"] == str(report_id)
    assert json.loads(stored["raw_record_json"])["title"] == "First trusted title"
    # The cursor still advances past both envelopes so sync cannot stall.
    assert _parse_cursor_key(state["cursor"]) == _record_key(conflicting)

    with _client_for(backend) as client:
        again = sync_intel(receiver, client, state_root)
    assert again == {"pages": 0, "received": 0, "rejected": 0, "complete": True}
    assert _db_state(state_root, receiver.name) == state


def test_sync_intel_transient_list_failure_preserves_cursor_and_catches_up(
    tmp_path: Path,
) -> None:
    state_root = tmp_path / "agents"
    receiver = _identity("node-receiver")
    key, origin = _make_origin("node-a")
    reports = [
        _signed_dict(key, origin, received_at=_at(index)) for index in range(3)
    ]
    backend = _FakeIntelBackend(reports, {origin.name: origin})
    # First call returns page 1; second call (page 2) fails transiently.
    backend.list_error_sequence = [None, 503]

    with _client_for(backend) as client:
        with pytest.raises(TransientBackendError):
            sync_intel(receiver, client, state_root, page_size=2)

    state = _db_state(state_root, receiver.name)
    assert {row["report_id"] for row in state["received"]} == {
        reports[0]["report_id"],
        reports[1]["report_id"],
    }
    assert state["rejected"] == []
    assert _parse_cursor_key(state["cursor"]) == _record_key(reports[1])
    # Page 2 was requested with the durable cursor from page 1.
    assert "after_received_at" not in backend.list_calls[0]
    assert backend.list_calls[1]["after_id"] == reports[1]["report_id"]

    with _client_for(backend) as client:
        result = sync_intel(receiver, client, state_root, page_size=2)
    assert result == {"pages": 1, "received": 1, "rejected": 0, "complete": True}
    state = _db_state(state_root, receiver.name)
    assert {row["report_id"] for row in state["received"]} == {
        report["report_id"] for report in reports
    }
    assert _parse_cursor_key(state["cursor"]) == _record_key(reports[2])

    # Caught up: another sync does no work and stays idempotent.
    with _client_for(backend) as client:
        assert sync_intel(receiver, client, state_root, page_size=2) == {
            "pages": 0,
            "received": 0,
            "rejected": 0,
            "complete": True,
        }


def test_sync_intel_transient_identity_failure_does_not_advance_page_cursor(
    tmp_path: Path,
) -> None:
    state_root = tmp_path / "agents"
    receiver = _identity("node-receiver")
    key_a, origin_a = _make_origin("node-a")
    key_b, origin_b = _make_origin("node-b")
    first = _signed_dict(key_a, origin_a, received_at=_at(0))
    second = _signed_dict(key_b, origin_b, received_at=_at(1))
    backend = _FakeIntelBackend(
        [first, second],
        {origin_a.name: origin_a, origin_b.name: origin_b},
    )
    backend.identity_error_sequence[origin_b.name] = [503]

    with _client_for(backend) as client:
        with pytest.raises(TransientBackendError):
            sync_intel(receiver, client, state_root, page_size=5)

    state = _db_state(state_root, receiver.name)
    assert [row["report_id"] for row in state["received"]] == [first["report_id"]]
    assert state["rejected"] == []
    assert state["cursor"] is None

    with _client_for(backend) as client:
        result = sync_intel(receiver, client, state_root, page_size=5)
    assert result["received"] == 1
    assert result["rejected"] == 0
    assert result["complete"] is True
    state = _db_state(state_root, receiver.name)
    assert {row["report_id"] for row in state["received"]} == {
        first["report_id"],
        second["report_id"],
    }
    assert _parse_cursor_key(state["cursor"]) == _record_key(second)


def test_sync_intel_auth_failure_is_fatal_and_does_not_advance_cursor(
    tmp_path: Path,
) -> None:
    state_root = tmp_path / "agents"
    receiver = _identity("node-receiver")
    key, origin = _make_origin("node-a")
    report = _signed_dict(key, origin, received_at=_at(0))
    backend = _FakeIntelBackend([report], {origin.name: origin})
    backend.identity_error_sequence[origin.name] = [401]

    with _client_for(backend) as client:
        with pytest.raises(BackendHTTPError) as excinfo:
            sync_intel(receiver, client, state_root)
    assert excinfo.value.status_code == 401

    state = _db_state(state_root, receiver.name)
    assert state["received"] == []
    assert state["rejected"] == []
    assert state["cursor"] is None


def test_sync_intel_rejects_malformed_pages_without_advancing_cursor(
    tmp_path: Path,
) -> None:
    state_root = tmp_path / "agents"
    receiver = _identity("node-receiver")

    def run_with_payload(payload) -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=payload)

        http_client = httpx.Client(
            transport=httpx.MockTransport(handler), base_url="http://backend"
        )
        client = BackendClient(
            "http://backend", "test-api-key", http_client=http_client
        )
        try:
            with pytest.raises(BackendProtocolError):
                sync_intel(receiver, client, state_root)
        finally:
            client.close()
            http_client.close()
        state = _db_state(state_root, receiver.name)
        assert state["received"] == []
        assert state["rejected"] == []
        assert state["cursor"] is None

    run_with_payload({"not": "a list"})
    run_with_payload(["not-an-object"])
    run_with_payload([{"title": "missing cursor envelope"}])

    key, origin = _make_origin("node-a")
    later = _signed_dict(key, origin, received_at=_at(1))
    earlier = _signed_dict(key, origin, received_at=_at(0))

    def out_of_order(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/identity"):
            return httpx.Response(200, json=origin.model_dump(mode="json"))
        return httpx.Response(200, json=[later, earlier])

    http_client = httpx.Client(
        transport=httpx.MockTransport(out_of_order), base_url="http://backend"
    )
    client = BackendClient("http://backend", "test-api-key", http_client=http_client)
    try:
        with pytest.raises(BackendProtocolError):
            sync_intel(receiver, client, state_root)
    finally:
        client.close()
        http_client.close()
    assert _db_state(state_root, receiver.name)["cursor"] is None

    # A backend that repeats a page at/before the supplied cursor is rejected,
    # and the cursor stays at the last safely committed page.
    reports = [
        _signed_dict(key, origin, received_at=_at(index)) for index in range(3)
    ]
    backend = _FakeIntelBackend(reports, {origin.name: origin})
    backend.ignore_cursor = True
    with _client_for(backend) as client:
        with pytest.raises(BackendProtocolError):
            sync_intel(receiver, client, state_root, page_size=2)
    state = _db_state(state_root, receiver.name)
    assert _parse_cursor_key(state["cursor"]) == _record_key(reports[1])


# ---------------------------------------------------------------------------
# Agent client cursor formatting and URL quoting
# ---------------------------------------------------------------------------


def test_client_raw_fetch_sends_utc_cursor_and_quotes_identity_names() -> None:
    seen: list[httpx.Request] = []
    origin_body = NodePublicIdentity(
        node_id=uuid.uuid4(),
        name="node a/b",
        public_key=None,
        key_fingerprint=None,
        registered=False,
    ).model_dump(mode="json")

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/api/v1/agent/threat-reports":
            return httpx.Response(200, json=[{"raw": True}])
        return httpx.Response(200, json=origin_body)

    http_client = httpx.Client(
        transport=httpx.MockTransport(handler), base_url="http://backend"
    )
    client = BackendClient("http://backend", "test-api-key", http_client=http_client)
    try:
        cursor_id = uuid.uuid4()
        cursor_time = datetime(
            2026,
            1,
            1,
            6,
            30,
            tzinfo=timezone(timedelta(hours=5, minutes=30)),
        )
        raw = client.list_shared_threat_reports_raw(
            after_received_at=cursor_time,
            after_id=cursor_id,
            limit=7,
        )
        assert raw == [{"raw": True}]
        params = seen[-1].url.params
        assert params["after_received_at"] == "2026-01-01T01:00:00+00:00"
        assert params["after_id"] == str(cursor_id)
        assert params["limit"] == "7"

        client.list_shared_threat_reports_raw(
            after_received_at=datetime(2026, 1, 1, 1, 0),
            after_id=cursor_id,
        )
        assert (
            seen[-1].url.params["after_received_at"]
            == "2026-01-01T01:00:00+00:00"
        )

        # The strict list helper still validates every item.
        with pytest.raises(BackendProtocolError):
            client.list_shared_threat_reports()

        identity = client.get_node_public_identity("node a/b")
        assert identity.name == "node a/b"
        assert b"node%20a%2Fb" in seen[-1].url.raw_path
    finally:
        client.close()
        http_client.close()


# ---------------------------------------------------------------------------
# CLI behavior
# ---------------------------------------------------------------------------


def test_cli_parser_supports_all_commands() -> None:
    parser = cli_module.build_parser()
    for argv in (
        ["run", "--name", "node-a"],
        ["replay", "--name", "node-a", "--pcap", "dummy.pcap"],
        ["train-ml"],
        ["report", "--name", "node-a"],
        ["sync-intel", "--name", "node-a"],
        ["show", "--name", "node-a"],
    ):
        args = parser.parse_args(argv)
        assert callable(args.handler)


def test_cli_show_reports_non_secret_identity_summary(
    tmp_path: Path, capsys
) -> None:
    state_root = tmp_path / "agents"
    identity = _write_identity(state_root, "node-a")

    code = cli_module.main(
        ["show", "--name", "node-a", "--state-root", str(state_root)]
    )
    assert code == 0
    captured = capsys.readouterr()
    summary = json.loads(captured.out)
    assert summary["name"] == "node-a"
    assert summary["node_id"] == str(identity.node_id)
    assert summary["public_key"] == identity.public_key
    assert summary["key_fingerprint"] == identity.key_fingerprint
    assert summary["registered"] is True
    for forbidden in ("api_key", "private_key_pem", "private_key"):
        assert forbidden not in summary
    assert identity.api_key not in captured.out
    assert identity.private_key_pem not in captured.out
    assert "PRIVATE KEY" not in captured.out

    missing = cli_module.main(
        ["show", "--name", "ghost", "--state-root", str(state_root)]
    )
    assert missing == 2
    assert "Cannot show identity" in capsys.readouterr().err


def test_cli_sync_intel_prints_summary_and_returns_zero(
    tmp_path: Path, monkeypatch, capsys, restore_logging
) -> None:
    state_root = tmp_path / "agents"
    _write_identity(state_root, "node-a")

    key, origin = _make_origin("node-author")
    schema_bad = _signed_dict(key, origin, received_at=_at(0))
    schema_bad.pop("title")
    valid = _signed_dict(key, origin, received_at=_at(1))
    backend = _FakeIntelBackend([schema_bad, valid], {origin.name: origin})
    _install_cli_backend(monkeypatch, backend)

    code = cli_module.main(
        [
            "sync-intel",
            "--name",
            "node-a",
            "--state-root",
            str(state_root),
            "--log-level",
            "ERROR",
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "1 received, 1 rejected, 1 page(s) processed" in out
    state = _db_state(state_root, "node-a")
    assert [row["report_id"] for row in state["received"]] == [valid["report_id"]]
    assert [row["reason_code"] for row in state["rejected"]] == ["schema_invalid"]


@pytest.mark.parametrize(
    ("status", "expected_code"),
    [(503, 2), (401, 1), (403, 1)],
)
def test_cli_sync_intel_maps_backend_failures_to_exit_codes(
    tmp_path: Path,
    monkeypatch,
    capsys,
    restore_logging,
    status: int,
    expected_code: int,
) -> None:
    state_root = tmp_path / "agents"
    _write_identity(state_root, "node-a")

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status,
            json={
                "error": {
                    "code": "fake_error",
                    "message": "fake backend failure",
                }
            },
        )

    _install_cli_transport(monkeypatch, handler)
    code = cli_module.main(
        [
            "sync-intel",
            "--name",
            "node-a",
            "--state-root",
            str(state_root),
            "--log-level",
            "ERROR",
        ]
    )
    assert code == expected_code
    capsys.readouterr()
    state = _db_state(state_root, "node-a")
    assert state["received"] == []
    assert state["rejected"] == []
    assert state["cursor"] is None


def test_cli_sync_intel_protocol_error_and_incomplete_result_return_one(
    tmp_path: Path, monkeypatch, capsys, restore_logging
) -> None:
    state_root = tmp_path / "agents"
    _write_identity(state_root, "node-a")

    def bad_shape(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"not": "a list"})

    _install_cli_transport(monkeypatch, bad_shape)
    code = cli_module.main(
        [
            "sync-intel",
            "--name",
            "node-a",
            "--state-root",
            str(state_root),
            "--log-level",
            "ERROR",
        ]
    )
    assert code == 1
    capsys.readouterr()

    monkeypatch.setattr(
        intel_module,
        "sync_intel",
        lambda *_args, **_kwargs: {
            "pages": 1,
            "received": 0,
            "rejected": 0,
            "complete": False,
        },
    )
    incomplete_code = cli_module.main(
        [
            "sync-intel",
            "--name",
            "node-a",
            "--state-root",
            str(state_root),
            "--log-level",
            "ERROR",
        ]
    )
    assert incomplete_code == 1
    capsys.readouterr()


# ---------------------------------------------------------------------------
# Real backend end-to-end synchronization with three independent agents
# ---------------------------------------------------------------------------


def _registered_agent(backend, state_root: Path, name: str):
    test_client, _settings, seeds = backend
    identity, id_path, _ = resolve_identity(
        state_root, name, seed_file=Path(seeds[name]["seed_file"])
    )
    state = LocalState(id_path.parent / "state.sqlite3")
    try:
        runtime = AgentRuntime(
            identity=identity,
            identity_path=id_path,
            state=state,
            client=BackendClient(
                "http://testserver", identity.api_key, http_client=test_client
            ),
            hostname="test-host",
            platform_name="test-os",
        )
        runtime.step()
    finally:
        state.close()
    registered = identity.model_copy(deep=True)
    backend_client = BackendClient(
        "http://testserver", registered.api_key, http_client=test_client
    )
    return registered, id_path, backend_client


def _submit_real_report(client: BackendClient, identity: AgentIdentity):
    detection = DetectionReport(
        detection_id=uuid.uuid4(),
        engine=DetectionEngine.RULE,
        rule_id="port_scan",
        title="TCP port scan detected",
        explanation="Source contacted 20 distinct destination ports in 10 seconds.",
        severity=DetectionSeverity.MEDIUM,
        informational=False,
        source_ip="203.0.113.50",
        destination_ip="198.51.100.20",
        detected_at=datetime(2026, 1, 1, 0, 0, 5, tzinfo=timezone.utc),
        evidence=[FlowRecord.model_validate(_flow())],
        details={"observed_distinct_ports": 20},
    )
    client.submit_detection(detection)
    record = next(
        item
        for item in client.list_detections(node=identity.name, limit=500)
        if item.detection_id == detection.detection_id
    )
    signed = create_signed_threat_report(record, identity)
    return client.submit_threat_report(signed).report


def test_three_agent_sync_end_to_end_self_exclusion_restart_and_idempotency(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    identity_a, _path_a, client_a = _registered_agent(backend, state_root, "node-a")
    identity_b, _path_b, client_b = _registered_agent(backend, state_root, "node-b")
    identity_c, _path_c, client_c = _registered_agent(backend, state_root, "node-c")

    first = _submit_real_report(client_a, identity_a)
    second = _submit_real_report(client_a, identity_a)
    expected_ab = sorted(
        [first, second],
        key=lambda record: (record.received_at, record.report_id),
    )

    # B syncs across two pages and persists only independently verified rows.
    result_b = sync_intel(identity_b, client_b, state_root, page_size=1)
    assert result_b == {"pages": 2, "received": 2, "rejected": 0, "complete": True}
    state_b = _db_state(state_root, "node-b")
    assert [row["report_id"] for row in state_b["received"]] == sorted(
        str(record.report_id) for record in expected_ab
    )
    assert state_b["rejected"] == []
    assert _parse_cursor_key(state_b["cursor"]) == (
        expected_ab[-1].received_at.astimezone(timezone.utc),
        expected_ab[-1].report_id,
    )
    for row in state_b["received"]:
        assert row["origin_node_id"] == str(identity_a.node_id)
        assert row["origin_node_name"] == "node-a"
        assert row["origin_public_key"] == identity_a.public_key
        assert row["key_fingerprint"] == identity_a.key_fingerprint
        stored_record = ThreatReportRecord.model_validate_json(
            row["raw_record_json"]
        )
        origin = client_b.get_node_public_identity("node-a")
        assert verify_report(stored_record, origin)[0] is True

    # Re-running sync after reopening the store does not duplicate rows.
    result_b_again = sync_intel(identity_b, client_b, state_root, page_size=1)
    assert result_b_again == {
        "pages": 0,
        "received": 0,
        "rejected": 0,
        "complete": True,
    }
    assert len(_db_state(state_root, "node-b")["received"]) == 2

    # Self-exclusion is enforced server-side: A receives none of its own reports.
    result_a = sync_intel(identity_a, client_a, state_root, page_size=1)
    assert result_a == {"pages": 0, "received": 0, "rejected": 0, "complete": True}
    assert _db_state(state_root, "node-a")["received"] == []

    # C independently receives both reports as well.
    result_c = sync_intel(identity_c, client_c, state_root, page_size=1)
    assert result_c["received"] == 2
    assert result_c["rejected"] == 0
    assert result_c["complete"] is True
    assert len(_db_state(state_root, "node-c")["received"]) == 2

    # A new report from C is picked up by B from its saved cursor, and the
    # cursor persists across a fresh store/client (restart recovery).
    third = _submit_real_report(client_c, identity_c)
    result_b_third = sync_intel(identity_b, client_b, state_root, page_size=1)
    assert result_b_third == {
        "pages": 1,
        "received": 1,
        "rejected": 0,
        "complete": True,
    }
    state_b = _db_state(state_root, "node-b")
    assert len(state_b["received"]) == 3
    assert _parse_cursor_key(state_b["cursor"]) == (
        third.received_at.astimezone(timezone.utc),
        third.report_id,
    )

    store = IntelStore(intel_db_path(state_root, "node-b"))
    try:
        cursor_time, cursor_id = store.get_cursor()
    finally:
        store.close()
    assert cursor_time == third.received_at.astimezone(timezone.utc)
    assert cursor_id == third.report_id
