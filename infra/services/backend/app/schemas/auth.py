from pydantic import BaseModel, EmailStr


class Token(BaseModel):
    access_token: str
    token_type: str


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class LoginResponse(BaseModel):
    """Either a real access token, or an MFA challenge to be exchanged."""

    access_token: str | None = None
    token_type: str | None = None
    mfa_required: bool = False
    mfa_challenge: str | None = None


class MfaEnrollResponse(BaseModel):
    secret: str
    otpauth_url: str
    qr_png_base64: str


class MfaConfirmRequest(BaseModel):
    code: str


class MfaConfirmResponse(BaseModel):
    backup_codes: list[str]


class MfaVerifyRequest(BaseModel):
    mfa_challenge: str
    code: str


class MfaDisableRequest(BaseModel):
    password: str


class MfaStatusResponse(BaseModel):
    mfa_enabled: bool
    backup_codes_remaining: int
