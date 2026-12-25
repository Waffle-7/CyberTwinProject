from datetime import datetime
from typing import Optional, Any

from pydantic import BaseModel, Field


# -------- Consent --------

class ConsentBase(BaseModel):
    purpose: str = Field(..., description="Purpose ID from the privacy ontology, e.g. 'camera_monitoring'")
    legal_basis: str = Field("consent", description="One of: consent, contract, legal_obligation, legitimate_interest")
    tier: str = Field("tier1", description="One of: tier0_essential, tier1_functional, tier2_sensitive, tier3_sharing")
    scope_json: Optional[dict[str, Any]] = None
    expires_at: Optional[datetime] = None


class ConsentCreate(ConsentBase):
    password: str = Field(..., description="Fresh password confirmation (PDPL accountability)")


class ConsentUpdate(BaseModel):
    granted: Optional[bool] = None
    scope_json: Optional[dict[str, Any]] = None
    expires_at: Optional[datetime] = None
    password: str = Field(..., description="Fresh password confirmation (PDPL accountability)")


class ConsentRevoke(BaseModel):
    password: str = Field(..., description="Fresh password confirmation (PDPL accountability)")


class ConsentResponse(ConsentBase):
    id: int
    user_id: int
    granted: bool
    granted_at: datetime
    revoked_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# -------- Preferences --------

class PreferenceUpdate(BaseModel):
    consent_id: int
    preference_json: dict[str, Any]


class PreferenceResponse(BaseModel):
    id: int
    consent_id: int
    preference_json: dict[str, Any]
    updated_at: datetime

    class Config:
        from_attributes = True


# -------- Data access log --------

class DataAccessCreate(BaseModel):
    resource: str
    purpose: str
    outcome: Optional[str] = "success"
    metadata_json: Optional[dict[str, Any]] = None


class DataAccessResponse(BaseModel):
    id: int
    user_id: int
    ts: datetime
    resource: str
    purpose: str
    outcome: Optional[str] = None
    metadata_json: Optional[dict[str, Any]] = None

    class Config:
        from_attributes = True


# -------- Audit log --------

class AuditEntryCreate(BaseModel):
    action: str
    target_type: Optional[str] = None
    target_id: Optional[str] = None
    metadata_json: Optional[dict[str, Any]] = None


class AuditEntryResponse(BaseModel):
    id: int
    user_id: int
    ts: datetime
    action: str
    target_type: Optional[str] = None
    target_id: Optional[str] = None
    metadata_json: Optional[dict[str, Any]] = None
    forensic_hold: bool = False

    class Config:
        from_attributes = True


# -------- Subject rights (PDPL Articles 12 + 16) --------

class SubjectProfile(BaseModel):
    id: int
    username: str
    email: str
    role: str
    created_at: datetime
    deleted_at: Optional[datetime] = None


class SubjectExportResponse(BaseModel):
    """Bundle returned by GET /privacy/me/export (PDPL right to access)."""

    format_version: str = "1.0"
    exported_at: datetime
    subject: SubjectProfile
    consents: list[ConsentResponse]
    preferences: list[PreferenceResponse]
    data_access_log: list[DataAccessResponse]
    audit_log: list[AuditEntryResponse]


class ErasureRequest(BaseModel):
    password: str = Field(..., description="Fresh password confirmation (PDPL accountability)")
    confirm: str = Field(
        ...,
        description="Must literally equal 'ERASE' to acknowledge irreversibility",
    )


class ErasureResponse(BaseModel):
    """Counts returned after a subject-erasure run."""

    user_id: int
    consents_revoked: int
    preferences_deleted: int
    data_access_deleted: int
    data_access_retained_forensic: int
    audit_deleted: int
    audit_retained_forensic: int
    erased_at: datetime


# -------- ROPA + retention --------

class RopaResponse(BaseModel):
    """Record of Processing Activities — generated from ontology + live D4 stats."""

    controller: str
    ontology_version: str
    generated_at: str
    pdpl_articles_covered: list[str]
    activities: list[dict[str, Any]]


class RetentionRunResponse(BaseModel):
    """Result of a retention sweep."""

    ran_at: datetime
    consents_expired: int
    keys_shredded: list[str]
    notes: list[str]


