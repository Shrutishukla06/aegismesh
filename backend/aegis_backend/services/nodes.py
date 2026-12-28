"""Node identity, registration, heartbeat and demo-seed services."""

from __future__ import annotations

import hmac
import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from aegis_backend.config import Settings
from aegis_backend.errors import APIError
from aegis_backend.models import Node
from aegis_backend.security import api_key_prefix, generate_api_key, hash_api_key
from aegis_backend.services.audit import record_event
from aegis_backend.time_utils import as_utc, utcnow
from aegis_contracts import (
    AgentRegisterRequest,
    HeartbeatRequest,
    KillSwitchRequest,
    PolicyMode,
    PolicySnapshot,
    PolicyUpdateRequest,
    decode_public_key,
    encode_public_key,
    public_key_fingerprint,
)


@dataclass(frozen=True)
class DemoNodeSpec:
    name: str
    mode: PolicyMode
    allowlist: tuple[str, ...] = ()


# These policies make the later collaboration demo show three different
# outcomes for the same threat: block, allowlist, and ask the operator.
DEMO_NODES: tuple[DemoNodeSpec, ...] = (
    DemoNodeSpec("node-a", PolicyMode.AUTO),
    DemoNodeSpec("node-b", PolicyMode.AUTO, ("203.0.113.10/32",)),
    DemoNodeSpec("node-c", PolicyMode.APPROVAL),
)


@dataclass(frozen=True)
class SeedResult:
    name: str
    node_id: UUID
    created: bool
    seed_file: Path
    seed_written: bool
    key_rotated: bool = False
    warning: str | None = None


def policy_snapshot(node: Node) -> PolicySnapshot:
    return PolicySnapshot(
        mode=PolicyMode(node.mode),
        allowlist=list(node.allowlist_json or []),
        kill_switch=bool(node.kill_switch),
        version=node.policy_version,
    )


def update_node_policy(
    session: Session,
    node: Node,
    payload: PolicyUpdateRequest,
    *,
    actor_id: str = "operator",
) -> tuple[PolicySnapshot, bool]:
    """Apply one optimistically concurrent policy update and audit it atomically.

    Returns ``(snapshot, changed)``. A version mismatch or invalid result is
    rejected before any field is mutated. Replaying the same values with the
    current version is a read-only no-op.
    """

    current = policy_snapshot(node)
    if payload.expected_version != current.version:
        raise APIError(
            409,
            "policy_version_conflict",
            "Policy version does not match the current version.",
            details={"current_version": current.version},
        )

    target_mode = payload.mode if payload.mode is not None else current.mode
    target_allowlist = (
        payload.allowlist if payload.allowlist is not None else list(current.allowlist)
    )
    target_kill_switch = (
        payload.kill_switch if payload.kill_switch is not None else current.kill_switch
    )
    try:
        validated = PolicySnapshot(
            mode=target_mode,
            allowlist=target_allowlist,
            kill_switch=target_kill_switch,
            version=current.version,
        )
    except ValidationError as exc:
        raise APIError(
            422,
            "invalid_policy",
            "The requested policy update is invalid.",
        ) from exc

    if (
        validated.mode == current.mode
        and validated.allowlist == current.allowlist
        and validated.kill_switch == current.kill_switch
    ):
        return current, False

    node.mode = validated.mode.value
    node.allowlist_json = list(validated.allowlist)
    node.kill_switch = validated.kill_switch
    node.policy_version = current.version + 1
    record_event(
        session,
        actor_type="operator",
        actor_id=actor_id[:64],
        action="node.policy_updated",
        entity_type="node",
        entity_id=str(node.id),
        details={
            "node_name": node.name,
            "previous_version": current.version,
            "version": node.policy_version,
            "previous_mode": current.mode.value,
            "mode": validated.mode.value,
            "previous_allowlist": list(current.allowlist),
            "allowlist": list(validated.allowlist),
            "previous_kill_switch": current.kill_switch,
            "kill_switch": validated.kill_switch,
        },
    )
    session.flush()
    return policy_snapshot(node), True


def set_node_kill_switch(
    session: Session,
    node: Node,
    payload: KillSwitchRequest,
    *,
    actor_id: str = "operator",
) -> tuple[PolicySnapshot, bool]:
    """Enable or disable the emergency kill switch as a versioned audited change."""

    current = policy_snapshot(node)
    if payload.expected_version != current.version:
        raise APIError(
            409,
            "policy_version_conflict",
            "Policy version does not match the current version.",
            details={"current_version": current.version},
        )
    if payload.enabled == current.kill_switch:
        return current, False

    node.kill_switch = payload.enabled
    node.policy_version = current.version + 1
    record_event(
        session,
        actor_type="operator",
        actor_id=actor_id[:64],
        action=(
            "node.kill_switch_enabled"
            if payload.enabled
            else "node.kill_switch_disabled"
        ),
        entity_type="node",
        entity_id=str(node.id),
        details={
            "node_name": node.name,
            "previous_version": current.version,
            "version": node.policy_version,
            "previous_kill_switch": current.kill_switch,
            "kill_switch": payload.enabled,
        },
    )
    session.flush()
    return policy_snapshot(node), True


def get_node_public_identity(session: Session, name: str) -> Node:
    node = session.scalar(select(Node).where(Node.name == name))
    if node is None:
        raise APIError(404, "node_not_found", "The requested node was not found.")
    return node


def node_status(node: Node, offline_after_seconds: int, now: datetime | None = None) -> str:
    if node.revoked_at is not None:
        return "revoked"
    if node.public_key is None or node.registered_at is None:
        return "pending"
    if node.last_heartbeat_at is None:
        return "offline"
    reference = utcnow() if now is None else now
    age = (as_utc(reference) - as_utc(node.last_heartbeat_at)).total_seconds()
    return "online" if age <= offline_after_seconds else "offline"


def register_node(
    session: Session,
    node: Node,
    payload: AgentRegisterRequest,
    *,
    now: datetime | None = None,
) -> bool:
    """Bind a node's Ed25519 public key once.

    Returns True when this call performed the first registration, False for an
    idempotent replay by the same node and key. A different key for an already
    registered node is rejected: an API key holder must not be able to silently
    replace the signing identity.
    """

    timestamp = utcnow() if now is None else now
    try:
        decoded_key = decode_public_key(payload.public_key)
    except ValueError as exc:
        raise APIError(422, "invalid_public_key", str(exc)) from exc

    normalized_public_key = encode_public_key(decoded_key)
    fingerprint = public_key_fingerprint(decoded_key)

    registered_now = False
    if node.public_key is None:
        duplicate = session.scalar(
            select(Node).where(
                Node.key_fingerprint == fingerprint,
                Node.id != node.id,
            )
        )
        if duplicate is not None:
            raise APIError(
                409,
                "key_already_registered",
                "This public key is already registered to another node.",
            )
        node.public_key = normalized_public_key
        node.key_fingerprint = fingerprint
        node.registered_at = timestamp
        registered_now = True
    elif not hmac.compare_digest(node.public_key, normalized_public_key):
        raise APIError(
            409,
            "public_key_mismatch",
            "This node is already registered with a different public key.",
        )

    node.hostname = payload.hostname
    node.platform = payload.platform
    node.agent_version = payload.agent_version
    node.last_seen_at = timestamp

    if registered_now:
        record_event(
            session,
            actor_type="node",
            actor_id=str(node.id),
            action="node.registered",
            entity_type="node",
            entity_id=str(node.id),
            details={
                "name": node.name,
                "key_fingerprint": fingerprint,
                "hostname": payload.hostname,
                "platform": payload.platform,
                "agent_version": payload.agent_version,
            },
        )
    return registered_now


def touch_heartbeat(
    session: Session,
    node: Node,
    payload: HeartbeatRequest,
    *,
    now: datetime | None = None,
) -> datetime:
    """Update liveness and runtime metadata for a registered node."""

    if node.public_key is None or node.registered_at is None:
        raise APIError(
            409,
            "node_not_registered",
            "Register the node's public key before sending heartbeats.",
        )

    timestamp = utcnow() if now is None else now
    node.hostname = payload.hostname
    node.platform = payload.platform
    node.agent_version = payload.agent_version
    node.last_seen_at = timestamp
    node.last_heartbeat_at = timestamp

    # Reassign a new dict so SQLAlchemy detects the JSON column change.
    runtime_info = dict(node.runtime_info or {})
    runtime_info.update(
        {
            "uptime_seconds": payload.uptime_seconds,
            "client_sent_at": payload.sent_at.isoformat(),
            "last_heartbeat_received_at": timestamp.isoformat(),
        }
    )
    node.runtime_info = runtime_info
    return timestamp


def _write_private_json(path: Path, document: dict[str, object]) -> None:
    """Atomically write a local-only credential/seed file with best-effort 0600."""

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        # Windows does not map POSIX mode bits fully; runtime/ is also ignored
        # by git, so this is defence in depth for Linux/macOS teammates.
        try:
            os.chmod(temporary_path, 0o600)
        except OSError:  # pragma: no cover - best effort on unusual filesystems
            pass
        os.replace(temporary_path, path)
        try:
            os.chmod(path, 0o600)
        except OSError:  # pragma: no cover
            pass
    finally:
        if temporary_path.exists():
            temporary_path.unlink(missing_ok=True)


def _read_matching_seed(
    seed_path: Path,
    node: Node,
) -> dict[str, object] | None:
    if not seed_path.exists():
        return None
    try:
        data = json.loads(seed_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("node_id") != str(node.id) or data.get("name") != node.name:
        return None
    api_key = data.get("api_key")
    if not isinstance(api_key, str) or not api_key:
        return None
    return data


def seed_demo_nodes(
    session: Session,
    seed_dir: Path,
    backend_url: str,
    specs: tuple[DemoNodeSpec, ...] = DEMO_NODES,
) -> list[SeedResult]:
    """Create the three demo nodes and one-time local seed files.

    This is idempotent for an intact runtime directory. If a node row exists
    but its seed file is missing, an unregistered node gets a fresh API key;
    a registered node is left untouched with a warning because its agent
    already holds the only usable credential in its local identity file.
    """

    results: list[SeedResult] = []
    seed_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(seed_dir, 0o700)
    except OSError:
        pass
    base_url = backend_url.rstrip("/")

    for spec in specs:
        node = session.scalar(select(Node).where(Node.name == spec.name))
        seed_path = seed_dir / f"{spec.name}.json"

        if node is None:
            api_key = generate_api_key()
            node = Node(
                name=spec.name,
                api_key_hash=hash_api_key(api_key),
                api_key_prefix=api_key_prefix(api_key),
                mode=spec.mode.value,
                allowlist_json=list(spec.allowlist),
                kill_switch=False,
                policy_version=1,
                runtime_info={},
            )
            session.add(node)
            session.flush()  # assign the UUID before writing the seed file
            _write_private_json(
                seed_path,
                {
                    "schema_version": 1,
                    "name": node.name,
                    "node_id": str(node.id),
                    "backend_url": base_url,
                    "api_key": api_key,
                },
            )
            record_event(
                session,
                actor_type="system",
                actor_id="seed-nodes",
                action="node.seeded",
                entity_type="node",
                entity_id=str(node.id),
                details={
                    "name": node.name,
                    "mode": spec.mode.value,
                    "allowlist": list(spec.allowlist),
                    "seed_file": seed_path.name,
                },
            )
            results.append(
                SeedResult(
                    name=node.name,
                    node_id=node.id,
                    created=True,
                    seed_file=seed_path,
                    seed_written=True,
                )
            )
            continue

        existing_seed = _read_matching_seed(seed_path, node)
        if existing_seed is not None:
            results.append(
                SeedResult(
                    name=node.name,
                    node_id=node.id,
                    created=False,
                    seed_file=seed_path,
                    seed_written=False,
                )
            )
            continue

        # Seed file is missing, corrupt, or belongs to a different database.
        if node.registered_at is None and node.public_key is None:
            api_key = generate_api_key()
            node.api_key_hash = hash_api_key(api_key)
            node.api_key_prefix = api_key_prefix(api_key)
            _write_private_json(
                seed_path,
                {
                    "schema_version": 1,
                    "name": node.name,
                    "node_id": str(node.id),
                    "backend_url": base_url,
                    "api_key": api_key,
                },
            )
            record_event(
                session,
                actor_type="system",
                actor_id="seed-nodes",
                action="node.seed_rotated",
                entity_type="node",
                entity_id=str(node.id),
                details={"name": node.name, "seed_file": seed_path.name},
            )
            results.append(
                SeedResult(
                    name=node.name,
                    node_id=node.id,
                    created=False,
                    seed_file=seed_path,
                    seed_written=True,
                    key_rotated=True,
                )
            )
        else:
            results.append(
                SeedResult(
                    name=node.name,
                    node_id=node.id,
                    created=False,
                    seed_file=seed_path,
                    seed_written=False,
                    warning=(
                        "seed file is missing or does not match this node; "
                        "the registered node was left unchanged"
                    ),
                )
            )

    return results
