"""Ed25519 identity, signing and verification helpers.

M1 uses these functions to create a node key pair, register its public half and
compute a stable SHA-256 fingerprint. M4 reuses the same registered keys to
sign and verify canonical threat-report payloads.
"""

from __future__ import annotations

import base64
import binascii
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


def generate_ed25519_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def encode_public_key(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def decode_public_key(encoded: str) -> Ed25519PublicKey:
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("public_key must be valid base64") from exc
    if len(raw) != 32:
        raise ValueError("public_key must encode exactly 32 bytes")
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise ValueError("public_key is not a valid Ed25519 key") from exc


def public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()


def serialize_private_key_pem(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_key_pem(data: bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("private key is not an Ed25519 key")
    return key


def sign_bytes(private_key: Ed25519PrivateKey, message: bytes) -> str:
    """Sign raw message bytes and return a base64 Ed25519 signature."""

    return base64.b64encode(private_key.sign(message)).decode("ascii")


def verify_bytes(public_key: Ed25519PublicKey, message: bytes, signature: str) -> bool:
    """Verify a base64 Ed25519 signature over raw bytes.

    Malformed encodings, wrong lengths and invalid signatures all return False.
    """

    if not isinstance(signature, str):
        return False
    try:
        raw = base64.b64decode(signature.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return False
    if len(raw) != 64:
        return False
    try:
        public_key.verify(raw, message)
    except (InvalidSignature, ValueError):
        return False
    return True
