"""Privacy module tests — covers crypto, tokenization, retention, ROPA, erasure.

These exercise the service layer directly rather than going through HTTP. The
crypto + tokenization helpers are pure-Python and don't need a DB.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.models.privacy import AuditLog, ConsentRecord, DataAccessLog
from app.schemas.privacy import ConsentCreate, DataAccessCreate
from app.services import privacy_service, ropa_service
from app.utils.crypto import (
    KeyShreddedError,
    decrypt_dict,
    encrypt_dict,
    get_keyring,
)
from app.utils.privacy import _tokenize_pii, audit_access
from app.utils.tokenization import is_token, tokenize


# -------- Crypto: round-trip + shred --------

def test_encrypt_decrypt_roundtrip_preserves_data():
    plain = {"purpose": "camera_monitoring", "rooms": ["living"], "n": 3}
    envelope = encrypt_dict(plain)
    assert envelope["_enc"] == "v1"
    assert envelope["key_id"] == "default"
    assert envelope["ct"] != plain  # actually encrypted, not stored as-is
    assert decrypt_dict(envelope) == plain


def test_encrypt_is_idempotent_on_envelopes():
    """Re-encrypting an envelope must not double-wrap it."""
    once = encrypt_dict({"a": 1})
    twice = encrypt_dict(once)
    assert twice == once


def test_decrypt_passes_legacy_plaintext_through():
    """Existing JSONB rows written before encryption was rolled out must still read."""
    plain = {"legacy": True}
    assert decrypt_dict(plain) == plain


def test_shredded_key_yields_shredded_marker_not_exception():
    ring = get_keyring()
    ring.add("test-key", b"\x00" * 32)
    envelope = encrypt_dict({"secret": "burn this"}, key_id="test-key")
    assert ring.shred("test-key") is True

    out = decrypt_dict(envelope)
    assert out == {"_shredded": True, "key_id": "test-key"}


def test_default_key_cannot_be_shredded():
    ring = get_keyring()
    with pytest.raises(ValueError):
        ring.shred("default")


def test_corrupt_envelope_yields_corrupt_marker():
    ring = get_keyring()
    ring.add("k1", b"\x01" * 32)
    envelope = encrypt_dict({"x": 1}, key_id="k1")
    envelope = dict(envelope)
    envelope["ct"] = "AAAA" + envelope["ct"][4:]  # tamper

    out = decrypt_dict(envelope)
    assert out == {"_corrupt": True, "key_id": "k1"}


# -------- Tokenization --------

def test_tokenize_is_deterministic_and_scoped():
    a = tokenize("user@example.com", scope="email")
    b = tokenize("user@example.com", scope="email")
    c = tokenize("user@example.com", scope="username")
    assert a == b           # same input + scope → stable
    assert a != c           # different scope → different token (no cross-scope collision)
    assert is_token(a)
    assert not is_token("user@example.com")


def test_tokenize_is_one_way():
    """A token cannot be inverted to recover the input. Sanity-only check."""
    raw = "secret@user.com"
    token = tokenize(raw, scope="email")
    assert raw not in token
    # 24-hex-char fingerprint plus the prefix; never embeds the input.
    assert len(token) == len("tok_") + 24


def test_audit_access_tokenizes_known_pii_keys():
    metadata = {
        "email": "razan@example.com",
        "client_ip": "192.0.2.5",
        "row_count": 12,
        "free_form_note": "no PII here",
    }
    safe = _tokenize_pii(metadata)
    assert is_token(safe["email"])
    assert is_token(safe["client_ip"])
    assert safe["row_count"] == 12
    assert safe["free_form_note"] == "no PII here"


# -------- Retention sweep --------

def test_retention_sweep_revokes_expired_consents(db, user, admin):
    past = datetime.now(timezone.utc) - timedelta(days=1)
    consent = privacy_service.upsert_consent(
        db,
        user.id,
        ConsentCreate(
            purpose="analytics",
            tier="tier1_functional",
            password="ignored-here",
            expires_at=past,
        ),
    )
    assert consent.granted == 1

    result = privacy_service.run_retention_sweep(db, actor_user_id=admin.id)
    assert result["consents_expired"] == 1

    db.refresh(consent)
    assert consent.granted == 0
    assert consent.revoked_at is not None


def test_retention_sweep_is_idempotent(db, user, admin):
    past = datetime.now(timezone.utc) - timedelta(days=1)
    privacy_service.upsert_consent(
        db,
        user.id,
        ConsentCreate(
            purpose="analytics",
            tier="tier1_functional",
            password="ignored-here",
            expires_at=past,
        ),
    )
    privacy_service.run_retention_sweep(db, actor_user_id=admin.id)
    again = privacy_service.run_retention_sweep(db, actor_user_id=admin.id)
    assert again["consents_expired"] == 0


def test_retention_sweep_leaves_unexpired_consent_alone(db, user, admin):
    future = datetime.now(timezone.utc) + timedelta(days=30)
    consent = privacy_service.upsert_consent(
        db,
        user.id,
        ConsentCreate(
            purpose="analytics",
            tier="tier1_functional",
            password="ignored-here",
            expires_at=future,
        ),
    )
    privacy_service.run_retention_sweep(db, actor_user_id=admin.id)
    db.refresh(consent)
    assert consent.granted == 1


# -------- Erasure respects forensic_hold --------

def test_erasure_keeps_forensic_hold_rows_drops_others(db, user):
    privacy_service.record_data_access(
        db,
        user.id,
        DataAccessCreate(resource="device:1", purpose="essential_services"),
        forensic_hold=False,
    )
    privacy_service.record_data_access(
        db,
        user.id,
        DataAccessCreate(resource="incident:42", purpose="incident_export"),
        forensic_hold=True,
    )
    privacy_service.record_audit(
        db,
        user_id=user.id,
        action="device.read",
        forensic_hold=False,
    )
    privacy_service.record_audit(
        db,
        user_id=user.id,
        action="incident.export",
        forensic_hold=True,
    )

    summary = privacy_service.erase_user(db, user)
    assert summary["data_access_deleted"] == 1
    assert summary["data_access_retained_forensic"] == 1
    # 'audit_deleted' counts pre-erasure deletions; the "subject.erasure"
    # entry itself is written after with forensic_hold=True and is NOT counted.
    assert summary["audit_deleted"] == 1
    assert summary["audit_retained_forensic"] == 1

    # Verify with direct queries on the surviving rows.
    surviving_access = db.query(DataAccessLog).filter_by(user_id=user.id).all()
    assert len(surviving_access) == 1
    assert surviving_access[0].forensic_hold is True

    surviving_audit = db.query(AuditLog).filter_by(user_id=user.id).all()
    # forensic-held original + the erasure record itself.
    assert all(row.forensic_hold for row in surviving_audit)
    assert {row.action for row in surviving_audit} == {
        "incident.export",
        "subject.erasure",
    }


# -------- require_consent gate (service-level helper) --------

def test_has_active_consent_false_when_missing(db, user):
    assert privacy_service.has_active_consent(db, user.id, "camera_monitoring") is False


def test_has_active_consent_true_after_grant(db, user):
    privacy_service.upsert_consent(
        db,
        user.id,
        ConsentCreate(
            purpose="camera_monitoring",
            tier="tier2_sensitive",
            password="ignored-here",
        ),
    )
    assert privacy_service.has_active_consent(db, user.id, "camera_monitoring") is True


def test_has_active_consent_false_after_expiry(db, user):
    past = datetime.now(timezone.utc) - timedelta(seconds=1)
    privacy_service.upsert_consent(
        db,
        user.id,
        ConsentCreate(
            purpose="analytics",
            tier="tier1_functional",
            password="ignored-here",
            expires_at=past,
        ),
    )
    assert privacy_service.has_active_consent(db, user.id, "analytics") is False


# -------- ROPA --------

def test_ropa_includes_every_purpose_with_live_stats(db, user):
    privacy_service.upsert_consent(
        db,
        user.id,
        ConsentCreate(
            purpose="analytics",
            tier="tier1_functional",
            password="ignored-here",
        ),
    )
    privacy_service.record_data_access(
        db,
        user.id,
        DataAccessCreate(resource="device:1", purpose="analytics"),
    )

    ropa = ropa_service.generate_ropa(db)
    assert ropa["controller"]
    assert ropa["ontology_version"]
    assert ropa["activities"], "ROPA must contain at least one activity"

    by_id = {row["purpose_id"]: row for row in ropa["activities"]}
    assert "analytics" in by_id
    analytics = by_id["analytics"]
    assert analytics["legal_basis"]["pdpl_article"]
    assert analytics["datastore"]["encryption"]
    assert analytics["live_stats"]["active_consents"] == 1
    assert analytics["live_stats"]["data_accesses_logged"] == 1

    # Forensic-only purpose should still show up even with zero consents.
    assert by_id["incident_export"]["live_stats"]["active_consents"] == 0
