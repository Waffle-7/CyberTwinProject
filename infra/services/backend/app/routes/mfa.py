"""TOTP MFA endpoints + the second step of the 2-phase login.

Enrollment is a two-step dance:
  POST /auth/mfa/enroll          -> returns secret + QR (server stores secret, MFA still OFF)
  POST /auth/mfa/enroll/confirm  -> caller proves they have the secret by submitting a
                                    valid code; backend generates backup codes and flips
                                    mfa_enabled=true

Login is also two-step when MFA is on:
  POST /auth/login            -> {mfa_required: true, mfa_challenge: <jwt>}
  POST /auth/mfa/verify       -> exchange (challenge, TOTP or backup code) for access_token
"""

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.models.user import User
from app.schemas.auth import (
    MfaConfirmRequest,
    MfaConfirmResponse,
    MfaDisableRequest,
    MfaEnrollResponse,
    MfaStatusResponse,
    MfaVerifyRequest,
    Token,
)
from app.services import mfa_service
from app.services.privacy_service import record_audit, verify_user_password
from app.utils.dependencies import get_current_user
from app.utils.security import create_access_token

router = APIRouter(prefix="/auth/mfa", tags=["Authentication"])

CHALLENGE_TTL_MINUTES = 5


def issue_mfa_challenge(user: User) -> str:
    """Short-lived JWT that only authorizes /auth/mfa/verify, never anything else."""
    return create_access_token(
        {"sub": user.username, "user_id": user.id, "mfa_pending": True},
        expires_delta=timedelta(minutes=CHALLENGE_TTL_MINUTES),
    )


def _decode_challenge(token: str) -> dict:
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired MFA challenge")
    if not payload.get("mfa_pending"):
        raise HTTPException(status_code=401, detail="Not an MFA challenge token")
    return payload


@router.get("/status", response_model=MfaStatusResponse)
def mfa_status(current_user: User = Depends(get_current_user)):
    codes = current_user.mfa_backup_codes if isinstance(current_user.mfa_backup_codes, list) else []
    return MfaStatusResponse(
        mfa_enabled=bool(current_user.mfa_enabled),
        backup_codes_remaining=len(codes),
    )


@router.post("/enroll", response_model=MfaEnrollResponse)
def enroll(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is already enabled")

    secret = mfa_service.generate_secret()
    current_user.mfa_secret = {"secret": secret}
    db.commit()

    url = mfa_service.otpauth_url(secret, current_user.email)
    return MfaEnrollResponse(
        secret=secret,
        otpauth_url=url,
        qr_png_base64=mfa_service.qr_png_base64(url),
    )


@router.post("/enroll/confirm", response_model=MfaConfirmResponse)
def confirm_enroll(
    payload: MfaConfirmRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is already enabled")
    stored = current_user.mfa_secret if isinstance(current_user.mfa_secret, dict) else None
    secret = stored.get("secret") if stored else None
    if not secret:
        raise HTTPException(status_code=400, detail="Start enrollment first via /auth/mfa/enroll")

    if not mfa_service.verify_totp(secret, payload.code):
        raise HTTPException(status_code=400, detail="Invalid code")

    plaintext, hashed = mfa_service.generate_backup_codes()
    current_user.mfa_backup_codes = hashed
    current_user.mfa_enabled = True
    db.commit()

    record_audit(
        db,
        user_id=current_user.id,
        action="mfa.enabled",
        target_type="user",
        target_id=str(current_user.id),
        metadata={"backup_codes_issued": len(hashed)},
        forensic_hold=True,
    )
    return MfaConfirmResponse(backup_codes=plaintext)


@router.post("/disable")
def disable(
    payload: MfaDisableRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not current_user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is not enabled")
    if not verify_user_password(db, current_user, payload.password):
        raise HTTPException(status_code=403, detail="Password verification failed")

    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    current_user.mfa_backup_codes = None
    db.commit()

    record_audit(
        db,
        user_id=current_user.id,
        action="mfa.disabled",
        target_type="user",
        target_id=str(current_user.id),
        forensic_hold=True,
    )
    return {"mfa_enabled": False}


@router.post("/verify", response_model=Token)
def verify(payload: MfaVerifyRequest, db: Session = Depends(get_db)):
    claims = _decode_challenge(payload.mfa_challenge)
    user = db.query(User).filter(User.id == claims["user_id"]).first()
    if user is None or not user.mfa_enabled:
        raise HTTPException(status_code=401, detail="Invalid challenge")

    stored = user.mfa_secret if isinstance(user.mfa_secret, dict) else None
    secret = stored.get("secret") if stored else None

    code = payload.code.strip()
    accepted = False
    via = "totp"

    if secret and mfa_service.verify_totp(secret, code):
        accepted = True
    else:
        codes = user.mfa_backup_codes if isinstance(user.mfa_backup_codes, list) else []
        ok, remaining = mfa_service.consume_backup_code(codes, code)
        if ok:
            user.mfa_backup_codes = remaining
            db.commit()
            accepted = True
            via = "backup_code"

    if not accepted:
        record_audit(
            db,
            user_id=user.id,
            action="mfa.verify_failed",
            target_type="user",
            target_id=str(user.id),
            forensic_hold=True,
        )
        raise HTTPException(status_code=401, detail="Invalid code")

    record_audit(
        db,
        user_id=user.id,
        action="mfa.verify_ok",
        target_type="user",
        target_id=str(user.id),
        metadata={"via": via},
        forensic_hold=True,
    )

    token = create_access_token({"sub": user.username, "role": user.role, "user_id": user.id})
    return Token(access_token=token, token_type="bearer")
