"""
Development-only convenience: guarantee a dashboard login exists without manual scripts.

Gated by APP_ENV=development.
DEV_RESET_ADMIN_PASSWORD=1 resets admin password on each process start (Docker default).
"""

from __future__ import annotations

import os

from app.core.config import settings
from app.core.database import SessionLocal
from app.models.user import User
from app.utils.security import hash_password

_DEFAULT_EMAIL = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "admin@local.dev").strip()
_DEFAULT_USERNAME = os.getenv("BOOTSTRAP_ADMIN_USERNAME", "admin").strip()
_DEFAULT_PASSWORD = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "admin123")


def ensure_dev_login() -> None:
    if settings.APP_ENV.strip().lower() != "development":
        return

    reset = os.getenv("DEV_RESET_ADMIN_PASSWORD", "").lower() in ("1", "true", "yes")

    db = SessionLocal()
    try:
        u = db.query(User).filter(User.email == _DEFAULT_EMAIL).one_or_none()
        if u is None:
            db.add(
                User(
                    username=_DEFAULT_USERNAME,
                    email=_DEFAULT_EMAIL,
                    hashed_password=hash_password(_DEFAULT_PASSWORD),
                    role="admin",
                ),
            )
            db.commit()
            return
        if reset:
            u.hashed_password = hash_password(_DEFAULT_PASSWORD)
            u.role = "admin"
            if u.username != _DEFAULT_USERNAME:
                u.username = _DEFAULT_USERNAME
            db.commit()
    finally:
        db.close()
