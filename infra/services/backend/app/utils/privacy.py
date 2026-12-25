"""Reusable privacy hooks for other routers (telemetry, alerts, devices, ...).

Two helpers:
  * `require_consent(purpose)` — FastAPI dependency that 403s when the caller
    has no active consent for the given purpose.
  * `audit_access(...)` — convenience wrapper that records both an audit_log
    and a data_access_log entry for a personal-data read/export.

Both helpers are no-ops for the dev-bypass synthetic user (id=0) so local
dashboard work isn't blocked by consent gating.
"""

from typing import Optional

from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.schemas.privacy import DataAccessCreate
from app.services import privacy_service
from app.utils.dependencies import get_current_user
from app.utils.tokenization import tokenize


# Metadata keys whose values are PII and must be tokenized before reaching D4.
# Mapping is `key -> tokenization scope`; the scope namespaces tokens so the
# same email tokenized as "email" never collides with the same string scoped
# under e.g. "username".
_PII_FIELDS: dict[str, str] = {
    "email": "email",
    "user_email": "email",
    "ip": "ip",
    "ip_address": "ip",
    "client_ip": "ip",
    "phone": "phone",
    "phone_number": "phone",
    "mac": "mac",
    "mac_address": "mac",
    "serial": "device_serial",
    "device_serial": "device_serial",
    "username": "username",
}


def _tokenize_pii(metadata: Optional[dict]) -> Optional[dict]:
    """Return a shallow copy of `metadata` with known PII values tokenized.

    Tokens are deterministic, so `tokenize("a@b.com", scope="email")` always
    yields the same value — audit queries can still group by user/IP without
    storing raw PII at rest.
    """
    if not metadata:
        return metadata
    out = dict(metadata)
    for key, scope in _PII_FIELDS.items():
        if key in out and isinstance(out[key], str) and out[key]:
            out[key] = tokenize(out[key], scope=scope)
    return out


def require_consent(purpose: str):
    """FastAPI dependency that enforces an active consent for `purpose`."""

    def _checker(
        db: Session = Depends(get_db),
        current_user=Depends(get_current_user),
    ):
        if current_user.id == 0:
            return current_user  # dev bypass
        if not privacy_service.has_active_consent(db, current_user.id, purpose):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Consent required for purpose '{purpose}'",
            )
        return current_user

    return _checker


def audit_access(
    db: Session,
    *,
    user_id: int,
    resource: str,
    purpose: str,
    action: str = "data.read",
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    outcome: str = "success",
    metadata: Optional[dict] = None,
    forensic_hold: bool = False,
) -> None:
    """Write both an audit_log entry and a data_access_log entry for a read/export.

    Pass `forensic_hold=True` when the access touches data that must be retained
    under PDPL Article 16 (security/forensics) — those rows survive subject
    erasure.

    Kept best-effort: failures here must never break the originating request, so
    we swallow exceptions after logging-as-side-effect.
    """
    if user_id == 0:
        return
    safe_metadata = _tokenize_pii(metadata)
    try:
        privacy_service.record_audit(
            db,
            user_id=user_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            metadata=safe_metadata,
            commit=False,
            forensic_hold=forensic_hold,
        )
        privacy_service.record_data_access(
            db,
            user_id,
            DataAccessCreate(
                resource=resource,
                purpose=purpose,
                outcome=outcome,
                metadata_json=safe_metadata,
            ),
            forensic_hold=forensic_hold,
        )
    except Exception:
        db.rollback()
