"""Deterministic HMAC-SHA256 tokens for PII fields.

Same input + scope always yields the same token, so audit/access logs can
correlate by tokenized identifier without ever storing raw PII (email, IP,
device serial, ...).

Tokens are NOT reversible — they're a one-way fingerprint, not a cipher.
"""

import hashlib
import hmac
import os


_PREFIX = "tok_"


def _secret() -> bytes:
    return os.getenv("PRIVACY_TOKEN_SECRET", "dev-token-secret-change-me").encode("utf-8")


def tokenize(value: str, *, scope: str = "default") -> str:
    """Return a stable token for `value` namespaced by `scope`."""
    if value is None or value == "":
        return ""
    digest = hmac.new(
        _secret(),
        scope.encode("utf-8") + b"|" + value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:24]
    return _PREFIX + digest


def is_token(value: object) -> bool:
    return isinstance(value, str) and value.startswith(_PREFIX)
