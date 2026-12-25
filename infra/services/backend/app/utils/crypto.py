"""AES-GCM at-rest encryption for sensitive privacy columns.

Holds an in-memory keyring keyed by `key_id`. Each key is a 32-byte AES-256 key.
Keys are loaded from `PRIVACY_KEYS_JSON` (a JSON map of key_id -> base64) at
process start, with a `default` key auto-generated for dev runs.

Cryptographic shredding (PDPL retention): `KeyRing.shred(key_id)` removes the
key from the registry. Rows whose envelope references a shredded key can never
be decrypted again — the data is effectively destroyed even if the ciphertext
remains on disk.
"""

import base64
import json
import os
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_ENVELOPE_VERSION = "v1"


class KeyShreddedError(Exception):
    """Raised when a caller tries to use a key that has been shredded or never existed."""


class KeyRing:
    def __init__(self) -> None:
        self._keys: dict[str, bytes] = {}
        self._shredded: set[str] = set()
        self._load_from_env()

    def _load_from_env(self) -> None:
        raw = os.getenv("PRIVACY_KEYS_JSON", "").strip()
        if raw:
            try:
                payload = json.loads(raw)
                for kid, b64 in payload.items():
                    self._keys[kid] = base64.b64decode(b64)
            except (ValueError, TypeError):
                # Malformed env var — fall through to the default-key fallback below.
                pass
        if "default" not in self._keys:
            # Dev fallback so local runs work without configuration. Production
            # must override via PRIVACY_KEYS_JSON to keep keys stable across restarts.
            self._keys["default"] = AESGCM.generate_key(bit_length=256)

    def get(self, key_id: str) -> bytes:
        if key_id in self._shredded:
            raise KeyShreddedError(key_id)
        if key_id not in self._keys:
            raise KeyShreddedError(key_id)
        return self._keys[key_id]

    def add(self, key_id: str, key_bytes: bytes) -> None:
        if len(key_bytes) != 32:
            raise ValueError("AES-256 keys must be exactly 32 bytes")
        self._keys[key_id] = key_bytes
        self._shredded.discard(key_id)

    def shred(self, key_id: str) -> bool:
        """Remove `key_id` from the active set; rows encrypted with it become unrecoverable."""
        if key_id == "default":
            raise ValueError("Refusing to shred the default key")
        existed = key_id in self._keys
        self._keys.pop(key_id, None)
        self._shredded.add(key_id)
        return existed

    def list_active(self) -> list[str]:
        return sorted(self._keys.keys())

    def list_shredded(self) -> list[str]:
        return sorted(self._shredded)


_ring: Optional[KeyRing] = None


def get_keyring() -> KeyRing:
    global _ring
    if _ring is None:
        _ring = KeyRing()
    return _ring


def _is_envelope(value: Any) -> bool:
    return isinstance(value, dict) and value.get("_enc") == _ENVELOPE_VERSION


def encrypt_dict(value: Optional[dict], *, key_id: str = "default") -> Optional[dict]:
    """Wrap a dict in an AES-GCM envelope using the named key."""
    if value is None:
        return None
    if _is_envelope(value):
        return value  # already encrypted, idempotent
    keyring = get_keyring()
    key = keyring.get(key_id)
    aes = AESGCM(key)
    nonce = os.urandom(12)
    plaintext = json.dumps(value, default=str).encode("utf-8")
    ct = aes.encrypt(nonce, plaintext, associated_data=key_id.encode("utf-8"))
    return {
        "_enc": _ENVELOPE_VERSION,
        "key_id": key_id,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
    }


def decrypt_dict(envelope: Any) -> Optional[dict]:
    """Decrypt an envelope produced by `encrypt_dict`. Plaintext rows are returned as-is.

    Returns `{"_shredded": True, "key_id": ...}` if the envelope's key has been
    cryptographically shredded — the data is gone, but the column shape is preserved
    so downstream code doesn't crash.
    """
    if envelope is None:
        return None
    if not _is_envelope(envelope):
        return envelope  # legacy plaintext row
    keyring = get_keyring()
    try:
        key = keyring.get(envelope["key_id"])
    except KeyShreddedError:
        return {"_shredded": True, "key_id": envelope["key_id"]}
    aes = AESGCM(key)
    nonce = base64.b64decode(envelope["nonce"])
    ct = base64.b64decode(envelope["ct"])
    try:
        pt = aes.decrypt(nonce, ct, associated_data=envelope["key_id"].encode("utf-8"))
    except Exception:
        return {"_corrupt": True, "key_id": envelope["key_id"]}
    return json.loads(pt.decode("utf-8"))
