"""TOTP (RFC 6238) MFA helpers.

Secrets live AES-GCM encrypted on the User row via EncryptedJSON. Backup codes
are stored as a list of SHA-256 hashes — the plaintext is shown to the user
exactly once at enrollment time and never persisted.
"""

import base64
import hashlib
import io
import secrets

import pyotp
import qrcode

ISSUER = "CyberTwin"
BACKUP_CODE_COUNT = 8
BACKUP_CODE_BYTES = 5  # 10 hex chars per code


def generate_secret() -> str:
    return pyotp.random_base32()


def otpauth_url(secret: str, account: str) -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(name=account, issuer_name=ISSUER)


def qr_png_base64(otpauth: str) -> str:
    img = qrcode.make(otpauth)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def verify_totp(secret: str, code: str) -> bool:
    if not secret or not code:
        return False
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)


def _hash_backup(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def generate_backup_codes() -> tuple[list[str], list[str]]:
    """Return (plaintext_codes, hashed_codes). Plaintext is shown once."""
    plaintext = [secrets.token_hex(BACKUP_CODE_BYTES) for _ in range(BACKUP_CODE_COUNT)]
    return plaintext, [_hash_backup(c) for c in plaintext]


def consume_backup_code(hashed_codes: list[str], submitted: str) -> tuple[bool, list[str]]:
    """If `submitted` matches one of `hashed_codes`, return (True, remaining_without_it)."""
    target = _hash_backup(submitted.strip().lower())
    if target in hashed_codes:
        remaining = [h for h in hashed_codes if h != target]
        return True, remaining
    return False, hashed_codes
