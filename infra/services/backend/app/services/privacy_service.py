"""Service layer for the Privacy & Audit module (D4 / Process 1.8).

All write paths produce an audit_log row so privacy actions are themselves auditable.
"""

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from app.models.privacy import (
    AuditLog,
    ConsentRecord,
    DataAccessLog,
    PrivacyPreference,
)
from app.models.user import User
from app.schemas.privacy import (
    ConsentCreate,
    ConsentUpdate,
    DataAccessCreate,
    PreferenceUpdate,
)
from app.utils.security import verify_password


# -------- Audit helper (used everywhere) --------

def record_audit(
    db: Session,
    *,
    user_id: int,
    action: str,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    metadata: Optional[dict] = None,
    commit: bool = True,
    forensic_hold: bool = False,
) -> AuditLog:
    entry = AuditLog(
        user_id=user_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        metadata_json=metadata,
        forensic_hold=forensic_hold,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    return entry


# -------- Consent --------

def list_consents(db: Session, user_id: int) -> list[ConsentRecord]:
    return (
        db.query(ConsentRecord)
        .filter(ConsentRecord.user_id == user_id)
        .order_by(ConsentRecord.purpose)
        .all()
    )


def get_consent(db: Session, consent_id: int) -> Optional[ConsentRecord]:
    return db.query(ConsentRecord).filter(ConsentRecord.id == consent_id).first()


def get_consent_for_purpose(
    db: Session, user_id: int, purpose: str
) -> Optional[ConsentRecord]:
    return (
        db.query(ConsentRecord)
        .filter(ConsentRecord.user_id == user_id, ConsentRecord.purpose == purpose)
        .order_by(ConsentRecord.granted_at.desc())
        .first()
    )


def upsert_consent(
    db: Session, user_id: int, payload: ConsentCreate
) -> ConsentRecord:
    """Create-or-replace by (user_id, purpose). Latest grant wins."""
    existing = get_consent_for_purpose(db, user_id, payload.purpose)
    if existing is not None:
        existing.legal_basis = payload.legal_basis
        existing.tier = payload.tier
        existing.scope_json = payload.scope_json
        existing.expires_at = payload.expires_at
        existing.granted = 1
        existing.granted_at = datetime.now(timezone.utc)
        existing.revoked_at = None
        db.commit()
        db.refresh(existing)
        record_audit(
            db,
            user_id=user_id,
            action="consent.grant",
            target_type="consent",
            target_id=str(existing.id),
            metadata={"purpose": payload.purpose, "tier": payload.tier},
        )
        return existing

    record = ConsentRecord(
        user_id=user_id,
        purpose=payload.purpose,
        legal_basis=payload.legal_basis,
        tier=payload.tier,
        scope_json=payload.scope_json,
        expires_at=payload.expires_at,
        granted=1,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    record_audit(
        db,
        user_id=user_id,
        action="consent.grant",
        target_type="consent",
        target_id=str(record.id),
        metadata={"purpose": payload.purpose, "tier": payload.tier},
    )
    return record


def update_consent(
    db: Session, consent: ConsentRecord, payload: ConsentUpdate
) -> ConsentRecord:
    if payload.granted is not None:
        consent.granted = 1 if payload.granted else 0
        if payload.granted:
            consent.revoked_at = None
            consent.granted_at = datetime.now(timezone.utc)
        else:
            consent.revoked_at = datetime.now(timezone.utc)
    if payload.scope_json is not None:
        consent.scope_json = payload.scope_json
    if payload.expires_at is not None:
        consent.expires_at = payload.expires_at
    db.commit()
    db.refresh(consent)
    record_audit(
        db,
        user_id=consent.user_id,
        action="consent.update",
        target_type="consent",
        target_id=str(consent.id),
        metadata={"purpose": consent.purpose, "granted": bool(consent.granted)},
    )
    return consent


def revoke_consent(db: Session, consent: ConsentRecord) -> ConsentRecord:
    consent.granted = 0
    consent.revoked_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(consent)
    record_audit(
        db,
        user_id=consent.user_id,
        action="consent.revoke",
        target_type="consent",
        target_id=str(consent.id),
        metadata={"purpose": consent.purpose},
    )
    return consent


def has_active_consent(db: Session, user_id: int, purpose: str) -> bool:
    """Used by other modules before processing a purpose-restricted resource."""
    record = get_consent_for_purpose(db, user_id, purpose)
    if record is None:
        return False
    if not record.granted:
        return False
    if record.expires_at is not None:
        # SQLite returns naive datetimes; Postgres with timezone=True returns aware.
        # Normalize to UTC-aware so the comparison works on both backends.
        expires = record.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires < datetime.now(timezone.utc):
            return False
    return True


# -------- Preferences --------

def upsert_preference(
    db: Session, payload: PreferenceUpdate, actor_user_id: int
) -> PrivacyPreference:
    existing = (
        db.query(PrivacyPreference)
        .filter(PrivacyPreference.consent_id == payload.consent_id)
        .first()
    )
    if existing is not None:
        existing.preference_json = payload.preference_json
        existing.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(existing)
        record_audit(
            db,
            user_id=actor_user_id,
            action="preference.update",
            target_type="preference",
            target_id=str(existing.id),
        )
        return existing

    pref = PrivacyPreference(
        consent_id=payload.consent_id, preference_json=payload.preference_json
    )
    db.add(pref)
    db.commit()
    db.refresh(pref)
    record_audit(
        db,
        user_id=actor_user_id,
        action="preference.create",
        target_type="preference",
        target_id=str(pref.id),
    )
    return pref


def list_preferences(db: Session, consent_ids: list[int]) -> list[PrivacyPreference]:
    if not consent_ids:
        return []
    return (
        db.query(PrivacyPreference)
        .filter(PrivacyPreference.consent_id.in_(consent_ids))
        .all()
    )


# -------- Data access log --------

def record_data_access(
    db: Session,
    user_id: int,
    payload: DataAccessCreate,
    *,
    forensic_hold: bool = False,
) -> DataAccessLog:
    entry = DataAccessLog(
        user_id=user_id,
        resource=payload.resource,
        purpose=payload.purpose,
        outcome=payload.outcome or "success",
        metadata_json=payload.metadata_json,
        forensic_hold=forensic_hold,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def list_data_access(db: Session, *, user_id: Optional[int], limit: int) -> list[DataAccessLog]:
    q = db.query(DataAccessLog)
    if user_id is not None:
        q = q.filter(DataAccessLog.user_id == user_id)
    return q.order_by(DataAccessLog.ts.desc()).limit(limit).all()


# -------- Audit log --------

def list_audit_entries(
    db: Session, *, user_id: Optional[int], limit: int
) -> list[AuditLog]:
    q = db.query(AuditLog)
    if user_id is not None:
        q = q.filter(AuditLog.user_id == user_id)
    return q.order_by(AuditLog.ts.desc()).limit(limit).all()


# -------- Password gate (used before consent toggles) --------

def verify_user_password(db: Session, user: User, password: str) -> bool:
    if user.id == 0:
        # Dev-bypass user from utils/dependencies; accept any non-empty password.
        return bool(password)
    db_user = db.query(User).filter(User.id == user.id).first()
    if db_user is None:
        return False
    return verify_password(password, db_user.hashed_password)


# -------- Subject rights (PDPL Articles 12 + 16) --------

def export_user_data(db: Session, user: User) -> dict:
    """Collect every personal-data row tied to `user` for the right-to-access bundle."""
    consents = list_consents(db, user.id)
    consent_ids = [c.id for c in consents]
    preferences = list_preferences(db, consent_ids)
    data_access = (
        db.query(DataAccessLog)
        .filter(DataAccessLog.user_id == user.id)
        .order_by(DataAccessLog.ts.desc())
        .all()
    )
    audits = (
        db.query(AuditLog)
        .filter(AuditLog.user_id == user.id)
        .order_by(AuditLog.ts.desc())
        .all()
    )

    bundle = {
        "format_version": "1.0",
        "exported_at": datetime.now(timezone.utc),
        "subject": {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "created_at": user.created_at,
            "deleted_at": getattr(user, "deleted_at", None),
        },
        "consents": consents,
        "preferences": preferences,
        "data_access_log": data_access,
        "audit_log": audits,
    }
    record_audit(
        db,
        user_id=user.id,
        action="subject.export",
        target_type="user",
        target_id=str(user.id),
        metadata={
            "consents": len(consents),
            "preferences": len(preferences),
            "data_access": len(data_access),
            "audit": len(audits),
        },
        forensic_hold=True,
    )
    return bundle


def erase_user(db: Session, user: User) -> dict:
    """Subject erasure with PDPL Article 16 carve-out.

    Revokes consents, deletes preferences, and removes data_access / audit rows
    tied to the user — except those carrying `forensic_hold=True`, which are
    retained as legally-required security/forensics evidence. The user account
    itself is anonymized (PII scrubbed, login disabled, `deleted_at` stamped)
    rather than dropped, so foreign keys on retained logs stay valid.
    """
    now = datetime.now(timezone.utc)
    consents = list_consents(db, user.id)
    consent_ids = [c.id for c in consents]

    preferences_deleted = 0
    if consent_ids:
        preferences_deleted = (
            db.query(PrivacyPreference)
            .filter(PrivacyPreference.consent_id.in_(consent_ids))
            .delete(synchronize_session=False)
        )

    consents_revoked = 0
    for c in consents:
        if c.granted:
            consents_revoked += 1
        c.granted = 0
        c.revoked_at = now
        c.scope_json = None

    data_access_deleted = (
        db.query(DataAccessLog)
        .filter(
            DataAccessLog.user_id == user.id,
            DataAccessLog.forensic_hold.is_(False),
        )
        .delete(synchronize_session=False)
    )
    data_access_retained = (
        db.query(DataAccessLog)
        .filter(
            DataAccessLog.user_id == user.id,
            DataAccessLog.forensic_hold.is_(True),
        )
        .count()
    )

    audit_deleted = (
        db.query(AuditLog)
        .filter(
            AuditLog.user_id == user.id,
            AuditLog.forensic_hold.is_(False),
        )
        .delete(synchronize_session=False)
    )
    audit_retained = (
        db.query(AuditLog)
        .filter(
            AuditLog.user_id == user.id,
            AuditLog.forensic_hold.is_(True),
        )
        .count()
    )

    db_user = db.query(User).filter(User.id == user.id).first()
    if db_user is not None:
        db_user.username = f"erased_{db_user.id}"
        db_user.email = f"erased+{db_user.id}@cybertwin.local"
        db_user.hashed_password = "ERASED"
        db_user.deleted_at = now

    record_audit(
        db,
        user_id=user.id,
        action="subject.erasure",
        target_type="user",
        target_id=str(user.id),
        metadata={
            "consents_revoked": consents_revoked,
            "preferences_deleted": preferences_deleted,
            "data_access_deleted": data_access_deleted,
            "data_access_retained_forensic": data_access_retained,
            "audit_deleted": audit_deleted,
            "audit_retained_forensic": audit_retained,
        },
        forensic_hold=True,
    )

    return {
        "user_id": user.id,
        "consents_revoked": consents_revoked,
        "preferences_deleted": preferences_deleted,
        "data_access_deleted": data_access_deleted,
        "data_access_retained_forensic": data_access_retained,
        "audit_deleted": audit_deleted,
        "audit_retained_forensic": audit_retained,
        "erased_at": now,
    }


# -------- Retention sweep --------

def run_retention_sweep(db: Session, *, actor_user_id: int) -> dict:
    """Auto-revoke consents past their expiry and crypto-shred orphaned keys.

    The sweep is idempotent — already-revoked rows are skipped. When a consent
    used a non-default `key_id` and no other consent shares that key, the key
    is shredded from the in-memory keyring, rendering the encrypted scope
    unrecoverable (cryptographic erasure per ontology §11.5).
    """
    from app.utils.crypto import get_keyring, KeyShreddedError  # local import to keep crypto optional at startup

    now = datetime.now(timezone.utc)
    notes: list[str] = []

    expired = (
        db.query(ConsentRecord)
        .filter(
            ConsentRecord.expires_at.isnot(None),
            ConsentRecord.expires_at < now,
            ConsentRecord.revoked_at.is_(None),
            ConsentRecord.granted == 1,
        )
        .all()
    )

    expired_key_ids: set[str] = set()
    for c in expired:
        c.granted = 0
        c.revoked_at = now
        # If a per-consent key was used, harvest it for potential shredding.
        scope = c.scope_json if isinstance(c.scope_json, dict) else None
        if scope and isinstance(scope.get("key_id"), str) and scope["key_id"] != "default":
            expired_key_ids.add(scope["key_id"])
        record_audit(
            db,
            user_id=c.user_id,
            action="consent.expired",
            target_type="consent",
            target_id=str(c.id),
            metadata={"purpose": c.purpose},
            commit=False,
        )

    # A key is safe to shred only when no surviving consent still references it.
    keys_shredded: list[str] = []
    if expired_key_ids:
        survivors = (
            db.query(ConsentRecord)
            .filter(
                ConsentRecord.revoked_at.is_(None),
                ConsentRecord.granted == 1,
            )
            .all()
        )
        in_use = {
            s.scope_json["key_id"]
            for s in survivors
            if isinstance(s.scope_json, dict)
            and isinstance(s.scope_json.get("key_id"), str)
        }
        ring = get_keyring()
        for kid in expired_key_ids - in_use:
            try:
                if ring.shred(kid):
                    keys_shredded.append(kid)
            except (ValueError, KeyShreddedError) as exc:
                notes.append(f"Skipped key {kid}: {exc}")

    db.commit()

    record_audit(
        db,
        user_id=actor_user_id,
        action="retention.sweep",
        metadata={
            "consents_expired": len(expired),
            "keys_shredded": keys_shredded,
        },
        forensic_hold=True,
    )

    return {
        "ran_at": now,
        "consents_expired": len(expired),
        "keys_shredded": keys_shredded,
        "notes": notes,
    }
