import hashlib
from datetime import datetime, timedelta, timezone

from jose import jwt
from passlib.context import CryptContext

from app.core.config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def _password_digest_for_bcrypt(password: str) -> str:
    """Fixed-length preimage for bcrypt (72-byte ceiling). All UTF-8 input is hashed first."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    """Store bcrypt(SHA256(password)); avoids bcrypt's 72-byte secret limit on long passwords."""
    return pwd_context.hash(_password_digest_for_bcrypt(password))


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Prefer new bcrypt(SHA256(plain)); fall back to legacy bcrypt(plain) for existing rows."""
    if pwd_context.verify(_password_digest_for_bcrypt(plain_password), hashed_password):
        return True
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except (ValueError, TypeError):
        return False


def create_access_token(data: dict, expires_delta: timedelta | None = None):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)