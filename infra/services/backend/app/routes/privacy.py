"""Privacy & Audit endpoints (DFD Process 1.8 / D4).

All consent writes are gated by a fresh password confirmation (PDPL accountability).
The router exposes consent management, preferences, and read-only access to the
audit + data-access trails (admin/analyst only).
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.schemas.privacy import (
    AuditEntryResponse,
    ConsentCreate,
    ConsentResponse,
    ConsentRevoke,
    ConsentUpdate,
    DataAccessCreate,
    DataAccessResponse,
    ErasureRequest,
    ErasureResponse,
    PreferenceResponse,
    PreferenceUpdate,
    RetentionRunResponse,
    RopaResponse,
    SubjectExportResponse,
)
from app.services import privacy_service, ropa_service
from app.utils.dependencies import get_current_user, require_roles

router = APIRouter(prefix="/privacy", tags=["Privacy"])


def _to_consent_response(consent) -> dict:
    return {
        "id": consent.id,
        "user_id": consent.user_id,
        "purpose": consent.purpose,
        "legal_basis": consent.legal_basis,
        "tier": consent.tier,
        "scope_json": consent.scope_json,
        "expires_at": consent.expires_at,
        "granted": bool(consent.granted),
        "granted_at": consent.granted_at,
        "revoked_at": consent.revoked_at,
    }


# -------- Consent --------

@router.get("/consents", response_model=list[ConsentResponse])
def list_my_consents(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    consents = privacy_service.list_consents(db, current_user.id)
    return [_to_consent_response(c) for c in consents]


@router.post(
    "/consents",
    response_model=ConsentResponse,
    status_code=status.HTTP_201_CREATED,
)
def grant_consent(
    payload: ConsentCreate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    if not privacy_service.verify_user_password(db, current_user, payload.password):
        raise HTTPException(status_code=403, detail="Password verification failed")
    consent = privacy_service.upsert_consent(db, current_user.id, payload)
    return _to_consent_response(consent)


@router.patch("/consents/{consent_id}", response_model=ConsentResponse)
def update_consent(
    consent_id: int,
    payload: ConsentUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    consent = privacy_service.get_consent(db, consent_id)
    if consent is None or consent.user_id != current_user.id:
        raise HTTPException(status_code=404, detail="Consent not found")
    if not privacy_service.verify_user_password(db, current_user, payload.password):
        raise HTTPException(status_code=403, detail="Password verification failed")
    consent = privacy_service.update_consent(db, consent, payload)
    return _to_consent_response(consent)


@router.delete("/consents/{consent_id}", response_model=ConsentResponse)
def revoke_consent(
    consent_id: int,
    payload: ConsentRevoke,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    consent = privacy_service.get_consent(db, consent_id)
    if consent is None or consent.user_id != current_user.id:
        raise HTTPException(status_code=404, detail="Consent not found")
    if not privacy_service.verify_user_password(db, current_user, payload.password):
        raise HTTPException(status_code=403, detail="Password verification failed")
    consent = privacy_service.revoke_consent(db, consent)
    return _to_consent_response(consent)


# -------- Preferences --------

@router.get("/preferences", response_model=list[PreferenceResponse])
def list_my_preferences(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    consents = privacy_service.list_consents(db, current_user.id)
    return privacy_service.list_preferences(db, [c.id for c in consents])


@router.put("/preferences", response_model=PreferenceResponse)
def upsert_preference(
    payload: PreferenceUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    consent = privacy_service.get_consent(db, payload.consent_id)
    if consent is None or consent.user_id != current_user.id:
        raise HTTPException(status_code=404, detail="Consent not found")
    return privacy_service.upsert_preference(db, payload, current_user.id)


# -------- Data access log --------

@router.post(
    "/data-access",
    response_model=DataAccessResponse,
    status_code=status.HTTP_201_CREATED,
)
def log_data_access(
    payload: DataAccessCreate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Internal endpoint other services can call to record a personal-data access."""
    return privacy_service.record_data_access(db, current_user.id, payload)


@router.get("/data-access", response_model=list[DataAccessResponse])
def list_data_access(
    limit: int = 100,
    mine: bool = True,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    user_filter = current_user.id if mine else None
    if not mine and current_user.role not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Insufficient role")
    return privacy_service.list_data_access(db, user_id=user_filter, limit=limit)


# -------- Audit log (admin/analyst only) --------

@router.get("/audit", response_model=list[AuditEntryResponse])
def list_audit(
    limit: int = 200,
    user_id: int | None = None,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", "analyst")),
):
    return privacy_service.list_audit_entries(db, user_id=user_id, limit=limit)


# -------- Subject rights (PDPL Articles 12 + 16) --------

@router.get("/me/export", response_model=SubjectExportResponse)
def export_my_data(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """PDPL right-to-access: return the subject's full data bundle as JSON."""
    if current_user.id == 0:
        raise HTTPException(
            status_code=400, detail="Dev-bypass user has no persisted profile"
        )
    return privacy_service.export_user_data(db, current_user)


@router.post("/me/erasure", response_model=ErasureResponse)
def erase_my_account(
    payload: ErasureRequest,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """PDPL right-to-erasure with Article 16 forensics carve-out.

    Anonymizes the user account and deletes consents/preferences/access logs,
    except rows flagged `forensic_hold=True` which are retained as legally
    required security evidence. Irreversible.
    """
    if current_user.id == 0:
        raise HTTPException(
            status_code=400, detail="Dev-bypass user cannot be erased"
        )
    if payload.confirm != "ERASE":
        raise HTTPException(
            status_code=400,
            detail="Erasure requires confirm='ERASE' to acknowledge irreversibility",
        )
    if not privacy_service.verify_user_password(db, current_user, payload.password):
        raise HTTPException(status_code=403, detail="Password verification failed")
    return privacy_service.erase_user(db, current_user)


# -------- ROPA + retention (admin) --------

@router.get("/ropa", response_model=RopaResponse)
def get_ropa(
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", "analyst")),
):
    """Generated Record of Processing Activities (PDPL Article 31)."""
    return ropa_service.generate_ropa(db)


@router.post("/admin/retention/run", response_model=RetentionRunResponse)
def run_retention_sweep(
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin")),
):
    """Auto-revoke consents past their expiry and crypto-shred orphan keys.

    Implements ontology §11.5: a periodic job that should run on a scheduler.
    The endpoint is idempotent — calling it twice in a row processes zero rows
    on the second call.
    """
    return privacy_service.run_retention_sweep(db, actor_user_id=current_user.id)
