from sqlalchemy import Boolean, Column, Integer, String, Text, DateTime, ForeignKey, Index
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship

from app.core.database import Base
from app.models.types import EncryptedJSON


class ConsentRecord(Base):
    """A user's grant for a single processing purpose, scoped and revocable.

    Mirrors the D4 cybertwin_privacy.consent_record table but uses Integer
    primary keys to match the rest of the FastAPI app (User, Device, ...).
    """

    __tablename__ = "consent_records"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    purpose = Column(String, nullable=False, index=True)
    legal_basis = Column(String, nullable=False, default="consent")
    tier = Column(String, nullable=False, default="tier1")
    granted = Column(Integer, nullable=False, default=1)
    granted_at = Column(DateTime(timezone=True), server_default=func.now())
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    scope_json = Column(EncryptedJSON(key_id="default"), nullable=True)

    user = relationship("User", backref="consents")
    preferences = relationship(
        "PrivacyPreference",
        back_populates="consent",
        cascade="all, delete-orphan",
    )


class PrivacyPreference(Base):
    """Free-form preference attached to a consent (e.g., notification channels)."""

    __tablename__ = "privacy_preferences"

    id = Column(Integer, primary_key=True, index=True)
    consent_id = Column(
        Integer,
        ForeignKey("consent_records.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    preference_json = Column(EncryptedJSON(key_id="default"), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    consent = relationship("ConsentRecord", back_populates="preferences")


class DataAccessLog(Base):
    """One row per read/export of personal data — required for PDPL accountability.

    `forensic_hold=True` rows survive a subject-erasure request under PDPL
    Article 16 (security/forensics exemption).
    """

    __tablename__ = "data_access_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    ts = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    resource = Column(String, nullable=False)
    purpose = Column(String, nullable=False)
    outcome = Column(String, nullable=True)
    metadata_json = Column(EncryptedJSON(key_id="default"), nullable=True)
    forensic_hold = Column(Boolean, nullable=False, default=False, index=True)


class AuditLog(Base):
    """Privileged-action trail (consent change, policy edit, export, login, etc.).

    `forensic_hold=True` rows survive a subject-erasure request under PDPL
    Article 16 (security/forensics exemption).
    """

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, nullable=False, index=True)
    ts = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    action = Column(String, nullable=False)
    target_type = Column(String, nullable=True)
    target_id = Column(String, nullable=True)
    metadata_json = Column(EncryptedJSON(key_id="default"), nullable=True)
    forensic_hold = Column(Boolean, nullable=False, default=False, index=True)


Index("ix_consent_user_purpose", ConsentRecord.user_id, ConsentRecord.purpose)
