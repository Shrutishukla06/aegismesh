"""Phase 3 adversarial agent tests: hostile backend replies, corrupt local
files/options and credential non-disclosure."""

from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from pathlib import Path

import httpx
import pytest

from aegis_agent import cli as cli_module
from aegis_agent.client import (
    BackendClient,
    BackendHTTPError,
    BackendProtocolError,
    TransientBackendError,
)
from aegis_agent.identity import (
    IdentityError,
    create_identity_from_seed,
    identity_path,
    load_identity,
    load_seed_file,
    resolve_identity,
    save_identity,
)
from aegis_agent.intel import IntelStore, intel_db_path
from aegis_agent.local_state import LocalState
from aegis_agent.mitigation import MitigationStore, mitigation_db_path
from aegis_agent.runtime import AgentRuntime
from aegis_contracts import (
    AgentRegisterRequest,
    encode_public_key,
    generate_ed25519_private_key,
)

SECRET_MARKER = "PHASE3-SECRET-MARKER-9f3a1c"


@pytest.fixture
def restore_logging():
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


def _register_payload() -> AgentRegisterRequest:
    return AgentRegisterRequest(
        public_key=encode_public_key(generate_ed25519_private_key().public_key()),
        hostname="test-host",
        platform="test-os",
        agent_version="0.1.0",
    )


def _client(
    handler,
    *,
    api_key: str = SECRET_MARKER,
) -> tuple[BackendClient, list[httpx.Request]]:
    seen: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    transport = httpx.MockTransport(wrapped)
    http_client = httpx.Client(transport=transport, base_url="http://backend")
    return (
        BackendClient("http://backend", api_key, http_client=http_client),
        seen,
    )


# ---------------------------------------------------------------------------
# Hostile backend replies and client-side secret non-disclosure
# ---------------------------------------------------------------------------


def test_client_maps_hostile_replies_and_never_leaks_api_key() -> None:
    # Transport failure: only the exception type is surfaced, never headers,
    # URL userinfo or the underlying request object with the bearer token.
    def transport_failure(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(
            "connection refused for http://user:pass@backend/api", request=request
        )

    client, _ = _client(transport_failure)
    with pytest.raises(TransientBackendError) as excinfo:
        client.register(_register_payload())
    message = f"{excinfo.value!s} {excinfo.value!r}"
    assert "transport error" in message
    assert SECRET_MARKER not in message
    assert "pass" not in message

    # A request body limit error is a permanent client error, not a transient
    # outage: it must not be retried forever by the runtime loop.
    client, _ = _client(
        lambda request: httpx.Response(
            413,
            json={
                "error": {
                    "code": "request_body_too_large",
                    "message": "Request body exceeds the configured size limit.",
                }
            },
        )
    )
    with pytest.raises(BackendHTTPError) as excinfo:
        client.register(_register_payload())
    assert excinfo.value.status_code == 413
    assert excinfo.value.code == "request_body_too_large"
    assert SECRET_MARKER not in str(excinfo.value)

    # Malformed, non-JSON and hostile-shape error bodies degrade to a stable
    # generic error without raising a parser exception or echoing the raw body.
    hostile_bodies = (
        b"",
        b"{not-json",
        b"[]",
        b"null",
        b'{"error": null}',
        b'{"error": "string-error"}',
        b'{"error": {"code": 123, "message": ["not", "text"]}}',
        b'{"error": {"code": "", "message": ""}}',
        (
            '{"error": {"code": "bad_request", "message": "echo"}}'
        ).encode("utf-8"),
    )
    for body in hostile_bodies:
        client, _ = _client(
            lambda request, raw=body: httpx.Response(
                400, content=raw, headers={"content-type": "application/json"}
            )
        )
        with pytest.raises(BackendHTTPError) as excinfo:
            client.register(_register_payload())
        assert excinfo.value.status_code == 400
        assert excinfo.value.code in {"http_error", "bad_request"}
        assert SECRET_MARKER not in str(excinfo.value)
        assert not any(SECRET_MARKER in part for part in excinfo.value.args)

    # Redirect responses are neither followed blindly nor treated as success.
    client, _ = _client(
        lambda request: httpx.Response(
            302,
            headers={"Location": "http://attacker.invalid/steal"},
        )
    )
    with pytest.raises(BackendProtocolError, match="unexpected HTTP 302") as excinfo:
        client.register(_register_payload())
    assert "attacker.invalid" not in str(excinfo.value)

    # Retryable status messages are discarded; only status/code surfaces.
    client, _ = _client(
        lambda request: httpx.Response(
            503,
            json={
                "error": {
                    "code": "service_unavailable",
                    "message": "backend down " + SECRET_MARKER,
                }
            },
        )
    )
    with pytest.raises(TransientBackendError) as excinfo:
        client.register(_register_payload())
    assert "503" in str(excinfo.value)
    assert SECRET_MARKER not in str(excinfo.value)

    # Success responses with the wrong JSON shape/type/schema fail closed.
    malformed_successes = (
        (b"", "register"),
        (b"not json", "register"),
        (b"[]", "register"),
        (b"{}", "register"),
        (b'{"unexpected": true}', "register"),
        (b'"just-a-string"', "policy"),
        (b"[]", "policy"),
        (b'{"mode": "root", "allowlist": [], "kill_switch": false, "version": 1}', "policy"),
        (b'{"mode": "auto", "allowlist": ["bad"], "kill_switch": false, "version": 1}', "policy"),
        (b"{}", "shared_reports"),
        (b'{"items": []}', "shared_reports"),
        (b"{}", "identity"),
        (b"[]", "identity"),
        (b"{}", "operations"),
        (b"null", "approvals"),
    )
    for raw, operation in malformed_successes:
        client, _ = _client(
            lambda request, content=raw: httpx.Response(
                200,
                content=content,
                headers={"content-type": "application/json"},
            )
        )
        with pytest.raises(BackendProtocolError) as excinfo:
            if operation == "register":
                client.register(_register_payload())
            elif operation == "policy":
                client.get_policy()
            elif operation == "shared_reports":
                client.list_shared_threat_reports_raw()
            elif operation == "identity":
                client.get_node_public_identity("node-a")
            elif operation == "operations":
                client.list_operations()
            else:
                client.list_approvals()
        assert SECRET_MARKER not in str(excinfo.value)
        assert SECRET_MARKER not in repr(excinfo.value)

    # Every request carried the bearer key but never exposed it in URL/path.
    client, seen = _client(lambda request: httpx.Response(200, json=[]))
    assert client.list_shared_threat_reports_raw() == []
    assert seen[0].headers["Authorization"] == f"Bearer {SECRET_MARKER}"
    assert SECRET_MARKER not in str(seen[0].url)
    client.close()


# ---------------------------------------------------------------------------
# Corrupt, oversized and hostile local identity/seed files
# ---------------------------------------------------------------------------


def test_corrupt_oversized_and_hostile_local_files_fail_closed(
    backend, tmp_path: Path
) -> None:
    state_root = tmp_path / "agents"
    seed_path = Path(backend[2]["node-a"]["seed_file"])
    original_seed = seed_path.read_text(encoding="utf-8")

    # Invalid UTF-8 and oversized seed files raise a clean IdentityError and
    # never echo file contents or create a partial identity.
    bad_seed_dir = tmp_path / "bad-seeds"
    bad_seed_dir.mkdir()
    invalid_utf8 = bad_seed_dir / "invalid-utf8.json"
    invalid_utf8.write_bytes(b"\xff\xfe\x00" + SECRET_MARKER.encode("ascii"))
    with pytest.raises(IdentityError) as excinfo:
        load_seed_file(invalid_utf8)
    assert SECRET_MARKER not in str(excinfo.value)
    with pytest.raises(IdentityError):
        resolve_identity(state_root, "node-a", seed_file=invalid_utf8)
    assert not identity_path(state_root, "node-a").exists()

    oversized = bad_seed_dir / "oversized.json"
    oversized.write_text(
        json.dumps({**json.loads(original_seed), "padding": "x" * (70 * 1024)}),
        encoding="utf-8",
    )
    with pytest.raises(IdentityError, match="too large"):
        load_seed_file(oversized)

    hostile_seed_documents = (
        b"",
        b"{not json",
        b"null",
        b"[]",
        b"{}",
        b'{"schema_version": 1}',
        json.dumps({**json.loads(original_seed), "schema_version": 2}).encode(),
        json.dumps({**json.loads(original_seed), "name": "../evil"}).encode(),
        json.dumps(
            {**json.loads(original_seed), "backend_url": "javascript:alert(1)"}
        ).encode(),
        json.dumps({**json.loads(original_seed), "backend_url": "file:///etc/passwd"}).encode(),
        json.dumps({**json.loads(original_seed), "api_key": "   "}).encode(),
        json.dumps({**json.loads(original_seed), "extra": SECRET_MARKER}).encode(),
        json.dumps({**json.loads(original_seed), "node_id": "not-a-uuid"}).encode(),
    )
    for index, document in enumerate(hostile_seed_documents):
        path = bad_seed_dir / f"hostile-{index}.json"
        path.write_bytes(document)
        with pytest.raises(IdentityError) as excinfo:
            load_seed_file(path)
        assert SECRET_MARKER not in str(excinfo.value)

    # Existing identity files get the same treatment: invalid encoding, huge
    # content and wrong types fail closed and are never silently replaced.
    identity, path, _created = resolve_identity(
        state_root, "node-a", seed_file=seed_path
    )
    original_bytes = path.read_bytes()

    path.write_bytes(b"\xff\xfe" + SECRET_MARKER.encode("ascii"))
    with pytest.raises(IdentityError) as excinfo:
        load_identity(path)
    assert SECRET_MARKER not in str(excinfo.value)
    assert path.read_bytes().startswith(b"\xff\xfe")

    path.write_text(
        path.read_text(encoding="utf-8", errors="ignore") + " " * (70 * 1024),
        encoding="utf-8",
    )
    with pytest.raises(IdentityError, match="too large"):
        load_identity(path)
    path.write_bytes(original_bytes)

    document = json.loads(original_bytes)
    for corruption in (
        {"schema_version": 9},
        {"name": "../evil"},
        {"node_id": "not-a-uuid"},
        {"api_key": None},
        {"public_key": "not-a-key"},
        {"private_key_pem": "not-a-pem"},
        {"key_fingerprint": "0" * 64},
        {"extra": "unexpected"},
        {"registered": None},
    ):
        corrupted = {**document, **corruption}
        path.write_text(json.dumps(corrupted), encoding="utf-8")
        with pytest.raises(IdentityError) as excinfo:
            load_identity(path)
        assert SECRET_MARKER not in str(excinfo.value)
        assert document["private_key_pem"] not in str(excinfo.value)
        # The broken file is left untouched rather than overwritten with a new key.
        assert json.loads(path.read_text(encoding="utf-8")) == corrupted
    path.write_bytes(original_bytes)

    # A directory where the identity file is expected is an identity error too.
    directory_identity = tmp_path / "directory-identity"
    directory_identity.mkdir()
    with pytest.raises(IdentityError):
        load_identity(directory_identity)

    # Hostile agent names never escape the state root or create directories.
    for bad_name in (
        "",
        "a",
        "A",
        "../escape",
        "..\\escape",
        "node/a",
        "node-a;rm",
        "a" * 33,
        "node a",
    ):
        with pytest.raises(IdentityError, match="Agent name"):
            resolve_identity(state_root, bad_name, seed_file=seed_path)
    assert not (tmp_path / "escape").exists()
    assert not (state_root / "escape").exists()

    # CLI surfaces corrupt files as a clean non-zero result, not a traceback,
    # and does not print file contents.
    cli_identity = identity_path(state_root, "cli-broken")
    cli_identity.parent.mkdir(parents=True, exist_ok=True)
    cli_identity.write_bytes(b"\xff\xfe" + SECRET_MARKER.encode("ascii"))
    code = cli_module.main(
        ["show", "--name", "cli-broken", "--state-root", str(state_root)]
    )
    assert code == 2

    # Keep the imported identity in use so the fixture construction is explicit.
    assert identity.name == "node-a"
    assert load_identity(path) == identity


# ---------------------------------------------------------------------------
# Corrupt SQLite stores fail closed
# ---------------------------------------------------------------------------


def test_corrupt_sqlite_local_stores_fail_closed(tmp_path: Path) -> None:
    root = tmp_path / "agent"
    root.mkdir()
    garbage = b"this is not a sqlite database" + SECRET_MARKER.encode("ascii")

    state_path = root / "state.sqlite3"
    state_path.write_bytes(garbage)
    with pytest.raises(sqlite3.DatabaseError):
        LocalState(state_path)

    intel_path = intel_db_path(tmp_path, "node-a")
    intel_path.parent.mkdir(parents=True, exist_ok=True)
    intel_path.write_bytes(garbage)
    with pytest.raises(sqlite3.DatabaseError):
        IntelStore(intel_path)

    mitigation_path = mitigation_db_path(tmp_path, "node-a")
    mitigation_path.write_bytes(garbage)
    with pytest.raises(sqlite3.DatabaseError):
        MitigationStore(mitigation_path)


# ---------------------------------------------------------------------------
# CLI option validation and log/state secret redaction
# ---------------------------------------------------------------------------


def test_cli_parser_rejects_non_finite_timeouts_and_bad_limits() -> None:
    parser = cli_module.build_parser()
    for bad in ("nan", "NaN", "inf", "+inf", "-inf", "1e309", "0", "-0.5", "abc"):
        with pytest.raises(SystemExit) as excinfo:
            parser.parse_args(["run", "--name", "node-a", "--timeout", bad])
        assert excinfo.value.code == 2
        with pytest.raises(SystemExit):
            parser.parse_args(
                ["sync-intel", "--name", "node-a", "--timeout", bad]
            )
        with pytest.raises(SystemExit):
            parser.parse_args(
                ["mitigate", "--name", "node-a", "--timeout", bad]
            )
        with pytest.raises(SystemExit):
            parser.parse_args(
                ["train-ml", "--contamination", bad]
            )
    for bad_limit in ("0", "-1", "501", "999999", "abc"):
        with pytest.raises(SystemExit):
            parser.parse_args(["report", "--name", "node-a", "--limit", bad_limit])
    for valid_limit in ("1", "500"):
        args = parser.parse_args(["report", "--name", "node-a", "--limit", valid_limit])
        assert args.limit == int(valid_limit)


def test_fatal_runtime_errors_do_not_log_api_key_or_private_key(
    backend, tmp_path: Path, caplog
) -> None:
    _test_client, _settings, seeds = backend
    state_root = tmp_path / "agents"
    identity, id_path, _created = resolve_identity(
        state_root, "node-a", seed_file=Path(seeds["node-a"]["seed_file"])
    )
    # Rotate the local bearer key to a known marker that the real backend rejects.
    identity = identity.model_copy(update={"api_key": SECRET_MARKER})
    save_identity(id_path, identity)
    state = LocalState(id_path.parent / "state.sqlite3")
    backend_client = BackendClient(
        "http://testserver", identity.api_key, http_client=_test_client
    )
    runtime = AgentRuntime(
        identity=identity,
        identity_path=id_path,
        state=state,
        client=backend_client,
        hostname="test-host",
        platform_name="test-os",
    )
    caplog.set_level(logging.DEBUG)
    try:
        exit_code = runtime.run()
        last_error = state.get_json("last_error")
    finally:
        state.close()
    assert exit_code == 1
    assert "invalid_api_key" in (last_error or "")
    combined = "\n".join(
        [caplog.text, str(last_error), repr(identity), str(identity)]
    )
    assert SECRET_MARKER not in caplog.text
    assert SECRET_MARKER not in str(last_error)
    assert identity.private_key_pem not in combined
    assert "BEGIN PRIVATE KEY" not in combined


def test_cli_show_and_sync_errors_do_not_echo_secrets(
    backend, tmp_path: Path, monkeypatch, capsys, restore_logging
) -> None:
    state_root = tmp_path / "agents"
    identity, id_path, _created = resolve_identity(
        state_root,
        "node-a",
        seed_file=Path(backend[2]["node-a"]["seed_file"]),
    )
    # A malformed local response path must not leak credentials either.
    original_private_key = identity.private_key_pem

    def hostile_transport(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400,
            json={
                "error": {
                    "code": "bad_request",
                    "message": "invalid request body",
                }
            },
        )

    original_client = httpx.Client

    def client_factory(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(hostile_transport)
        return original_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", client_factory)
    code = cli_module.main(
        [
            "sync-intel",
            "--name",
            "node-a",
            "--state-root",
            str(state_root),
            "--log-level",
            "DEBUG",
        ]
    )
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert code == 1
    assert identity.api_key not in output
    assert original_private_key not in output
    assert "BEGIN PRIVATE KEY" not in output
    # No local identity was rewritten or replaced on the failed command.
    assert load_identity(id_path).public_key == identity.public_key
