from __future__ import annotations

import json
from pathlib import Path
from uuid import UUID

import pytest

from aegis_agent.identity import (
    IdentityError,
    create_identity_from_seed,
    identity_path,
    load_identity,
    load_seed_file,
    resolve_identity,
    validate_identity,
)
from aegis_agent.local_state import LocalState


def _seed_path(backend, name: str) -> Path:
    return Path(backend[2][name]["seed_file"])


def test_identity_is_created_privately_and_reused_without_seed(backend, tmp_path: Path) -> None:
    state_root = tmp_path / "agents"
    seed_path = _seed_path(backend, "node-a")

    identity, path, created = resolve_identity(
        state_root, "node-a", seed_file=seed_path
    )

    assert created is True
    assert path == identity_path(state_root, "node-a")
    assert path.exists()
    assert identity.name == "node-a"
    assert identity.node_id == UUID(str(backend[2]["node-a"]["node_id"]))
    assert identity.api_key == backend[2]["node-a"]["api_key"]
    assert identity.backend_url == "http://testserver"
    assert identity.registered is False
    assert identity.registered_at is None
    assert len(identity.key_fingerprint) == 64
    validate_identity(identity)

    # Local-only file holds both credentials, but object reprs hide secrets.
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored["api_key"] == identity.api_key
    assert "BEGIN PRIVATE KEY" in stored["private_key_pem"]
    assert identity.api_key not in repr(identity)
    assert "BEGIN PRIVATE KEY" not in repr(identity)
    assert identity.api_key not in str(identity)
    assert "BEGIN PRIVATE KEY" not in str(identity)

    # On the next run no seed file is needed and no new key is generated.
    reloaded, same_path, created_again = resolve_identity(
        state_root, "node-a", seed_file=None
    )
    assert created_again is False
    assert same_path == path
    assert reloaded.node_id == identity.node_id
    assert reloaded.public_key == identity.public_key
    assert reloaded.private_key_pem == identity.private_key_pem
    assert reloaded.key_fingerprint == identity.key_fingerprint

    # A different seed file cannot overwrite an existing local identity.
    untouched, _, _ = resolve_identity(
        state_root, "node-a", seed_file=_seed_path(backend, "node-b")
    )
    assert untouched.node_id == identity.node_id
    assert untouched.public_key == identity.public_key


def test_identity_creation_errors_leave_no_partial_identity(backend, tmp_path: Path) -> None:
    state_root = tmp_path / "agents"

    with pytest.raises(IdentityError, match="No local identity"):
        resolve_identity(state_root, "node-a")
    assert not identity_path(state_root, "node-a").exists()

    with pytest.raises(IdentityError, match="Seed file belongs to agent"):
        resolve_identity(state_root, "node-a", seed_file=_seed_path(backend, "node-b"))
    assert not identity_path(state_root, "node-a").exists()

    with pytest.raises(IdentityError, match="Seed file not found"):
        resolve_identity(state_root, "node-a", seed_file=tmp_path / "missing.json")
    assert not identity_path(state_root, "node-a").exists()

    with pytest.raises(IdentityError, match="Agent name"):
        resolve_identity(state_root, "Bad Name!", seed_file=_seed_path(backend, "node-a"))
    assert not identity_path(state_root, "bad-name").exists()


def test_corrupt_identity_is_rejected_not_silently_replaced(backend, tmp_path: Path) -> None:
    state_root = tmp_path / "agents"
    seed_path = _seed_path(backend, "node-a")
    identity, path, _ = resolve_identity(state_root, "node-a", seed_file=seed_path)

    # Replace the private key with a different valid key: the public half no
    # longer matches, so the file must be treated as corrupt.
    other_seed = load_seed_file(_seed_path(backend, "node-b"))
    other = create_identity_from_seed(other_seed)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["private_key_pem"] = other.private_key_pem
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(IdentityError, match="corrupt"):
        load_identity(path)
    with pytest.raises(IdentityError, match="corrupt"):
        resolve_identity(state_root, "node-a", seed_file=seed_path)

    # The file was not replaced with a newly generated identity.
    still_broken = json.loads(path.read_text(encoding="utf-8"))
    assert still_broken["private_key_pem"] == other.private_key_pem
    assert still_broken["public_key"] == identity.public_key


def test_local_state_survives_reopen(tmp_path: Path) -> None:
    path = tmp_path / "agent" / "state.sqlite3"
    with LocalState(path) as state:
        assert state.get_json("missing", {"default": True}) == {"default": True}
        state.set_json("cached_policy", {"mode": "auto", "version": 2})
        state.set_json("heartbeat_count", 1)

    with LocalState(path) as reopened:
        assert reopened.get_json("cached_policy") == {"mode": "auto", "version": 2}
        assert reopened.get_json("heartbeat_count") == 1
        reopened.set_json("heartbeat_count", 2)

    with LocalState(path) as again:
        assert again.get_json("heartbeat_count") == 2
