"""Credential generation and verification helpers.

Node API keys are random 256-bit values, not user-chosen passwords. A fast
SHA-256 hash is therefore sufficient at rest; password-style KDFs are not
needed for high-entropy tokens. Comparisons use constant-time equality.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets


def generate_api_key() -> str:
    return secrets.token_urlsafe(32)


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def verify_api_key(api_key: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_api_key(api_key), expected_hash)


def api_key_prefix(api_key: str) -> str:
    """Short, non-secret prefix to correlate credentials without storing them."""
    return api_key[:8]
