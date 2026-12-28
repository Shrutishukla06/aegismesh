"""Shared wire contracts and cryptographic identity helpers for AegisMesh."""

from aegis_contracts.crypto import (
    decode_public_key,
    encode_public_key,
    generate_ed25519_private_key,
    load_private_key_pem,
    public_key_fingerprint,
    serialize_private_key_pem,
)
from aegis_contracts.models import (
    AgentRegisterRequest,
    AgentRegisterResponse,
    HealthResponse,
    HeartbeatRequest,
    HeartbeatResponse,
    PolicyMode,
    PolicySnapshot,
)

__all__ = [
    "AgentRegisterRequest",
    "AgentRegisterResponse",
    "HealthResponse",
    "HeartbeatRequest",
    "HeartbeatResponse",
    "PolicyMode",
    "PolicySnapshot",
    "decode_public_key",
    "encode_public_key",
    "generate_ed25519_private_key",
    "load_private_key_pem",
    "public_key_fingerprint",
    "serialize_private_key_pem",
]
