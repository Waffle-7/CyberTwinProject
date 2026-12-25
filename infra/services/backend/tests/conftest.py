"""Test fixtures: each test gets a fresh in-memory SQLite + ORM session.

Privacy tests don't need a real Postgres — they exercise the SQLAlchemy layer,
the crypto helpers, and the service-layer business logic.
"""

from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.database import Base
import app.models  # noqa: F401  -- ensure all model classes are registered with Base
from app.models.user import User
from app.utils.security import hash_password


@pytest.fixture()
def db() -> Session:
    """Fresh in-memory DB per test, all D4 tables created."""
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(engine)
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def user(db: Session) -> User:
    u = User(
        username="razan",
        email="razan@example.com",
        hashed_password=hash_password("test-password-123"),
        role="home_owner",
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


@pytest.fixture()
def admin(db: Session) -> User:
    u = User(
        username="admin",
        email="admin@example.com",
        hashed_password=hash_password("test-password-123"),
        role="admin",
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


@pytest.fixture(autouse=True)
def reset_keyring(monkeypatch):
    """Each test gets a fresh KeyRing instance to avoid bleed-over from shred()."""
    import app.utils.crypto as crypto_module

    monkeypatch.setattr(crypto_module, "_ring", None)
    yield
    monkeypatch.setattr(crypto_module, "_ring", None)
