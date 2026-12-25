from sqlalchemy import Boolean, Column, Integer, String, DateTime
from sqlalchemy.sql import func
from app.core.database import Base
from app.models.types import EncryptedJSON


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, nullable=False, index=True)
    email = Column(String, unique=True, nullable=False, index=True)
    hashed_password = Column(String, nullable=False)
    role = Column(String, nullable=False, default="analyst")
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    deleted_at = Column(DateTime(timezone=True), nullable=True)

    # MFA — secret + backup codes are stored AES-GCM encrypted at rest.
    # Backup codes are kept hashed (sha256) inside the JSON list, never plaintext.
    mfa_enabled = Column(Boolean, nullable=False, default=False)
    mfa_secret = Column(EncryptedJSON(key_id="default"), nullable=True)
    mfa_backup_codes = Column(EncryptedJSON(key_id="default"), nullable=True)
