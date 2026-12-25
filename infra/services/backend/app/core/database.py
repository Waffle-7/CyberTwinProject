from pathlib import Path

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import declarative_base, sessionmaker
from app.core.config import settings

DATABASE_URL = settings.DATABASE_URL

# A relative sqlite URL (sqlite:///./cybertwin.db) is resolved against the
# process working directory. Launching uvicorn from the repo root vs. the
# backend folder therefore creates two *different* database files — writes land
# in one, inspection happens on the other, and it looks exactly like "the data
# disappeared". Anchor any relative sqlite path to the backend root so there is
# always exactly one database file no matter where the process is started.
if DATABASE_URL.startswith("sqlite") and ":memory:" not in DATABASE_URL:
    _raw = DATABASE_URL.split("sqlite:///", 1)[-1]
    _is_absolute = _raw.startswith("/") or (len(_raw) > 1 and _raw[1] == ":")
    if _raw and not _is_absolute:
        _backend_root = Path(__file__).resolve().parents[2]
        _rel = _raw[2:] if _raw.startswith("./") else _raw
        _db_file = (_backend_root / _rel).resolve()
        DATABASE_URL = f"sqlite:///{_db_file.as_posix()}"

_engine_kwargs: dict = {}
if DATABASE_URL.startswith("sqlite"):
    _engine_kwargs["connect_args"] = {"check_same_thread": False, "timeout": 60.0}
else:
    _engine_kwargs["pool_pre_ping"] = True

engine = create_engine(DATABASE_URL, **_engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def ensure_devices_columns(engine):
    """
    Add device security columns when the DB was created before those fields existed.
    SQLAlchemy create_all() does not ALTER existing tables, which otherwise causes 500s on INSERT.
    """
    try:
        inspector = inspect(engine)
    except Exception:
        return
    if not inspector.has_table("devices"):
        return
    existing = {c["name"] for c in inspector.get_columns("devices")}
    dialect = engine.dialect.name
    statements = []

    if dialect == "sqlite":
        if "device_username" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN device_username VARCHAR NOT NULL DEFAULT 'admin'"
            )
        if "device_password" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN device_password VARCHAR NOT NULL DEFAULT 'admin'"
            )
        if "security_status" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN security_status VARCHAR NOT NULL DEFAULT 'healthy'"
            )
        if "firmware_version" not in existing:
            statements.append("ALTER TABLE devices ADD COLUMN firmware_version VARCHAR")
        if "mac_address" not in existing:
            statements.append("ALTER TABLE devices ADD COLUMN mac_address VARCHAR")
        if "is_locked" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN is_locked BOOLEAN NOT NULL DEFAULT 0"
            )
        if "is_network_isolated" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN is_network_isolated BOOLEAN NOT NULL DEFAULT 0"
            )
    elif dialect == "postgresql":
        if "device_username" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN IF NOT EXISTS device_username VARCHAR NOT NULL DEFAULT 'admin'"
            )
        if "device_password" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN IF NOT EXISTS device_password VARCHAR NOT NULL DEFAULT 'admin'"
            )
        if "security_status" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN IF NOT EXISTS security_status VARCHAR NOT NULL DEFAULT 'healthy'"
            )
        if "firmware_version" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN IF NOT EXISTS firmware_version VARCHAR"
            )
        if "mac_address" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN IF NOT EXISTS mac_address VARCHAR"
            )
        if "is_locked" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN IF NOT EXISTS is_locked BOOLEAN NOT NULL DEFAULT false"
            )
        if "is_network_isolated" not in existing:
            statements.append(
                "ALTER TABLE devices ADD COLUMN IF NOT EXISTS is_network_isolated BOOLEAN NOT NULL DEFAULT false"
            )

    if not statements:
        return
    with engine.begin() as conn:
        for stmt in statements:
            conn.execute(text(stmt))


def ensure_users_columns(engine):
    """Add MFA columns to an existing users table when the schema predates them."""
    try:
        inspector = inspect(engine)
    except Exception:
        return
    if not inspector.has_table("users"):
        return
    existing = {c["name"] for c in inspector.get_columns("users")}
    dialect = engine.dialect.name
    statements = []

    if dialect == "sqlite":
        if "mfa_enabled" not in existing:
            statements.append(
                "ALTER TABLE users ADD COLUMN mfa_enabled BOOLEAN NOT NULL DEFAULT 0"
            )
        if "mfa_secret" not in existing:
            statements.append("ALTER TABLE users ADD COLUMN mfa_secret JSON")
        if "mfa_backup_codes" not in existing:
            statements.append("ALTER TABLE users ADD COLUMN mfa_backup_codes JSON")
    elif dialect == "postgresql":
        if "mfa_enabled" not in existing:
            statements.append(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT false"
            )
        if "mfa_secret" not in existing:
            statements.append(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_secret JSONB"
            )
        if "mfa_backup_codes" not in existing:
            statements.append(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_backup_codes JSONB"
            )

    if not statements:
        return
    with engine.begin() as conn:
        for stmt in statements:
            conn.execute(text(stmt))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()