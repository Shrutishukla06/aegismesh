"""Agent identity, local credential persistence and seed-file loading.

Each agent owns an Ed25519 private key generated on this machine. The private
key never leaves the agent's local identity file; the backend only ever sees
the public key during registration.
"""

from __future__ import annotations

import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aegis_contracts import (
    encode_public_key,
    generate_ed25519_private_key,
    load_private_key_pem,
    public_key_fingerprint,
    serialize_private_key_pem,
)

_AGENT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
# Identity and seed documents are tiny JSON files. Bounding the read prevents a
# corrupt or hostile local file from forcing unbounded memory use.
_MAX_LOCAL_DOCUMENT_BYTES = 64 * 1024


class IdentityError(ValueError):
    """Raised when local identity or seed material is missing or invalid."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def validate_agent_name(name: str) -> str:
    if not _AGENT_NAME_RE.fullmatch(name):
        raise IdentityError(
            "Agent name must be 2-32 characters: lowercase letters, digits and hyphens, "
            "starting with a letter or digit."
        )
    return name


def normalize_backend_url(url: str) -> str:
    value = url.strip().rstrip("/")
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise IdentityError("Backend URL must be an absolute http:// or https:// URL.")
    return value


class SeedFile(BaseModel):
    """One-time enrollment material written by the backend seed command."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    name: str
    node_id: UUID
    backend_url: str
    api_key: str


class AgentIdentity(BaseModel):
    """Persistent local identity. Secret fields are excluded from repr."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    name: str
    node_id: UUID
    backend_url: str
    api_key: str = Field(repr=False)
    public_key: str
    private_key_pem: str = Field(repr=False)
    key_fingerprint: str
    registered: bool = False
    registered_at: str | None = None
    created_at: str


def _write_private_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    file_descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        try:
            os.chmod(temporary_path, 0o600)
        except OSError:  # best effort; Windows uses ACLs rather than POSIX mode bits
            pass
        os.replace(temporary_path, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    finally:
        if temporary_path.exists():
            temporary_path.unlink(missing_ok=True)


def _read_local_document(path: Path, *, label: str) -> str:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise IdentityError(f"Cannot read {label}: {path}") from exc
    if size > _MAX_LOCAL_DOCUMENT_BYTES:
        raise IdentityError(f"{label.capitalize()} is too large: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise IdentityError(f"Cannot read {label}: {path}") from exc


def load_seed_file(path: Path) -> SeedFile:
    raw = _read_local_document(path, label="seed file")
    try:
        seed = SeedFile.model_validate_json(raw)
    except ValidationError as exc:
        raise IdentityError(f"Seed file is invalid: {path}") from exc
    try:
        validate_agent_name(seed.name)
        seed.backend_url = normalize_backend_url(seed.backend_url)
    except IdentityError as exc:
        raise IdentityError(f"Seed file is invalid: {exc}") from exc
    if not seed.api_key.strip():
        raise IdentityError("Seed file API key is empty.")
    return seed


def validate_identity(identity: AgentIdentity) -> None:
    """Check invariants and prove the stored private key matches the public key."""

    try:
        validate_agent_name(identity.name)
        identity.backend_url = normalize_backend_url(identity.backend_url)
        private_key = load_private_key_pem(identity.private_key_pem.encode("ascii"))
        public_key = private_key.public_key()
        derived_public = encode_public_key(public_key)
        derived_fingerprint = public_key_fingerprint(public_key)
    except IdentityError:
        raise
    except Exception as exc:
        raise IdentityError("Local identity is corrupt: private key cannot be loaded.") from exc

    if derived_public != identity.public_key:
        raise IdentityError("Local identity is corrupt: public key does not match private key.")
    if derived_fingerprint != identity.key_fingerprint:
        raise IdentityError("Local identity is corrupt: key fingerprint does not match.")


def create_identity_from_seed(seed: SeedFile, *, backend_url: str | None = None) -> AgentIdentity:
    private_key = generate_ed25519_private_key()
    public_key = private_key.public_key()
    return AgentIdentity(
        name=seed.name,
        node_id=seed.node_id,
        backend_url=normalize_backend_url(backend_url or seed.backend_url),
        api_key=seed.api_key,
        public_key=encode_public_key(public_key),
        private_key_pem=serialize_private_key_pem(private_key).decode("ascii"),
        key_fingerprint=public_key_fingerprint(public_key),
        registered=False,
        registered_at=None,
        created_at=utc_now_iso(),
    )


def identity_path(state_root: Path, name: str) -> Path:
    validate_agent_name(name)
    return state_root / name / "identity.json"


def save_identity(path: Path, identity: AgentIdentity) -> None:
    validate_identity(identity)
    _write_private_text(path, identity.model_dump_json(indent=2) + "\n")


def load_identity(path: Path) -> AgentIdentity:
    raw = _read_local_document(path, label="local identity")
    try:
        identity = AgentIdentity.model_validate_json(raw)
    except ValidationError as exc:
        raise IdentityError(f"Local identity is invalid: {path}") from exc
    validate_identity(identity)
    return identity


def resolve_identity(
    state_root: Path,
    name: str,
    *,
    seed_file: Path | None = None,
    backend_url: str | None = None,
) -> tuple[AgentIdentity, Path, bool]:
    """Load an existing identity or create one from a seed file.

    Returns ``(identity, identity_file, created)``. Existing identities are
    never overwritten by a seed file or by a newly generated key.
    """

    validate_agent_name(name)
    path = identity_path(state_root, name)
    if path.exists():
        identity = load_identity(path)
        if identity.name != name:
            raise IdentityError("Local identity name does not match the requested agent name.")
        if backend_url is not None and normalize_backend_url(backend_url) != identity.backend_url:
            raise IdentityError(
                "--backend-url does not match the backend URL stored in the local identity."
            )
        return identity, path, False

    if seed_file is None:
        raise IdentityError(
            f"No local identity found at {path}. Provide --seed-file on first run."
        )
    if not seed_file.exists():
        raise IdentityError(f"Seed file not found: {seed_file}")
    seed = load_seed_file(seed_file)
    if seed.name != name:
        raise IdentityError(
            f"Seed file belongs to agent '{seed.name}', not the requested agent '{name}'."
        )
    identity = create_identity_from_seed(seed, backend_url=backend_url)
    save_identity(path, identity)
    return identity, path, True
