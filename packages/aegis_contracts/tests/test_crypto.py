from __future__ import annotations

import base64
import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from aegis_contracts import (
    decode_public_key,
    encode_public_key,
    generate_ed25519_private_key,
    load_private_key_pem,
    public_key_fingerprint,
    serialize_private_key_pem,
)


def test_public_key_round_trip_and_sha256_fingerprint() -> None:
    public_key = generate_ed25519_private_key().public_key()
    encoded = encode_public_key(public_key)

    assert len(base64.b64decode(encoded)) == 32
    assert encode_public_key(decode_public_key(encoded)) == encoded
    assert public_key_fingerprint(public_key) == hashlib.sha256(
        base64.b64decode(encoded)
    ).hexdigest()


def test_private_key_pem_round_trip() -> None:
    private_key = generate_ed25519_private_key()
    pem = serialize_private_key_pem(private_key)

    loaded = load_private_key_pem(pem)

    assert encode_public_key(loaded.public_key()) == encode_public_key(private_key.public_key())


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "not base64 at all!",
        base64.b64encode(b"too-short").decode("ascii"),
        base64.b64encode(b"x" * 33).decode("ascii"),
    ],
)
def test_invalid_encoded_public_key_is_rejected(invalid: str) -> None:
    with pytest.raises(ValueError):
        decode_public_key(invalid)


def test_non_ed25519_or_public_pem_is_rejected_as_private_key() -> None:
    public_pem = generate_ed25519_private_key().public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with pytest.raises(ValueError):
        load_private_key_pem(public_pem)

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with pytest.raises(ValueError):
        load_private_key_pem(rsa_pem)
