"""Envelope encryption and keyed hashes.

Each user gets a random 256-bit data key (DEK). The DEK is stored only in wrapped form,
encrypted with the master key from the environment. Sensitive fields are encrypted with
the user's DEK using AES-256-GCM. Values we must look up without storing them (UTR, VPA,
phone number) are stored as HMAC-SHA256 under a separate key.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_VERSION = 1


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s)


def new_data_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def _seal(key: bytes, plaintext: bytes, aad: bytes) -> str:
    nonce = os.urandom(12)
    return _b64(nonce + AESGCM(key).encrypt(nonce, plaintext, aad))


def _open(key: bytes, token: str, aad: bytes) -> bytes:
    raw = _unb64(token)
    return AESGCM(key).decrypt(raw[:12], raw[12:], aad)


def wrap_key(master_key: bytes, dek: bytes, user_id: str) -> str:
    return _seal(master_key, dek, f"dek:{user_id}".encode())


def unwrap_key(master_key: bytes, wrapped: str, user_id: str) -> bytes:
    return _open(master_key, wrapped, f"dek:{user_id}".encode())


def encrypt_field(dek: bytes, value: str | None, field: str) -> str | None:
    """Encrypt one field. The field name is bound in, so a value can't be swapped into another column."""
    if value is None:
        return None
    return _seal(dek, value.encode(), field.encode())


def decrypt_field(dek: bytes, token: str | None, field: str) -> str | None:
    if token is None:
        return None
    return _open(dek, token, field.encode()).decode()


def keyed_hash(hmac_key: bytes, purpose: str, value: str) -> str:
    """Stable lookup hash, e.g. keyed_hash(k, 'utr', '600000000001'). Purpose keeps hashes separate."""
    normalized = " ".join(value.lower().split())
    return hmac.new(hmac_key, f"{purpose}:{normalized}".encode(), hashlib.sha256).hexdigest()
