#!/usr/bin/env python3
"""
Ensure admin@local.dev exists in the SAME database FastAPI uses (DATABASE_URL).

Resolves DATABASE_URL exactly like app.main / app.core.database (cwd + getenv).
Note: Existing environment variables take precedence over .env unless you exported nothing.

Default app DATABASE_URL is PostgreSQL (cybertwin_registry); see app/core/config.py and .env.example.

For SQLite (optional, e.g. in-memory tests), the URL may reference a .db file — this script still
creates/updates the user row using the app's SQLAlchemy engine.

Usage (from backend folder, matching typical uvicorn cwd):

  cd infra/services/backend
  python scripts/ensure_sqlite_admin_login.py

Options:
  --no-login-check     Skip POST /auth/login probe
  LOGIN_VERIFY_URL     Full URL override for login probe (defaults to localhost:8000)

For strict “use .env only” matching (ignore parent-shell DATABASE_URL), run:
  env -u DATABASE_URL python scripts/ensure_sqlite_admin_login.py   # POSIX
  powershell with $env:DATABASE_URL=$null temporarily
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
BACKEND_ROOT = SCRIPT_DIR.parent

# Match uvicorn: relative SQLite paths are interpreted from cwd; force backend root.
os.chdir(BACKEND_ROOT)
sys.path.insert(0, str(BACKEND_ROOT))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(BACKEND_ROOT / ".env")


def _display_database_url(url_str: str) -> str:
    from sqlalchemy.engine import make_url

    try:
        return make_url(url_str).render_as_string(hide_password=True)
    except Exception:
        return url_str


def _resolved_sqlite_path(database_url: str) -> Path | None:
    from sqlalchemy.engine import make_url

    url = make_url(database_url)
    if url.drivername != "sqlite":
        return None
    if not url.database:
        raise SystemExit("SQLite DATABASE_URL missing database path.")
    p = Path(url.database)
    if not p.is_absolute():
        return (BACKEND_ROOT / p).resolve()
    return p.resolve()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--email", default="admin@local.dev")
    ap.add_argument("--username", default="admin")
    ap.add_argument("--password", default="admin123")
    ap.add_argument("--role", default="admin")
    ap.add_argument(
        "--no-login-check",
        action="store_true",
        help="Skip POST /auth/login (e.g. if API not running)",
    )
    args = ap.parse_args()

    from sqlalchemy import inspect as sql_inspect  # noqa: E402
    from sqlalchemy.engine import make_url  # noqa: E402

    import app.models  # noqa: F401, E402
    from app.core.config import settings  # noqa: E402
    from app.core.database import Base, SessionLocal, engine  # noqa: E402
    from app.models.user import User  # noqa: E402
    from app.services.auth_service import login_user  # noqa: E402
    from app.utils.security import hash_password  # noqa: E402

    db_url = settings.DATABASE_URL
    print(f"os.environ DATABASE_URL set: {'DATABASE_URL' in os.environ}")
    print(f"Effective DATABASE_URL (FastAPI/settings): {_display_database_url(db_url)!r}")

    driver = make_url(db_url).drivername
    if driver == "sqlite":
        sp = _resolved_sqlite_path(db_url)
        print(f"SQLite file absolute path: {sp}")
    else:
        print(f"Not SQLite — using {driver!r} (no local .db file for this mode).")

    Base.metadata.create_all(bind=engine, tables=[User.__table__])

    inspector = sql_inspect(engine)
    print(f"users table present: {inspector.has_table('users')}")

    raw_hash = hash_password(args.password)

    db = SessionLocal()
    try:
        u = db.query(User).filter(User.email == args.email.strip()).one_or_none()
        if u is None:
            u = User(
                username=args.username,
                email=args.email.strip(),
                hashed_password=raw_hash,
                role=args.role,
            )
            db.add(u)
            db.commit()
            db.refresh(u)
            print(f"Created user id={u.id} email={u.email!r} role={u.role!r}")
        else:
            u.hashed_password = raw_hash
            u.role = args.role
            if u.username != args.username:
                u.username = args.username
            db.add(u)
            db.commit()
            db.refresh(u)
            print(f"Updated password (and role) for id={u.id} email={u.email!r}")
    finally:
        db.close()

    db2 = SessionLocal()
    try:
        token = login_user(db2, args.email.strip(), args.password)
        tag = "OK" if token else "FAIL"
        print(f"login_user(...) inside same backend stack: {tag}")
        if not token:
            raise SystemExit("login_user returned None immediately after upsert.")
    finally:
        db2.close()

    if not args.no_login_check:
        base = os.environ.get("LOGIN_VERIFY_URL", os.environ.get("API_BASE_URL", "http://127.0.0.1:8000"))
        base = base.rstrip("/")
        if "/auth/login" in base:
            url = base
        elif base.endswith("/auth"):
            url = base + "/login"
        else:
            url = base + "/auth/login"

        body = json.dumps({"email": args.email.strip(), "password": args.password}).encode()
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = resp.read().decode()
                snippet = data[:240] + ("..." if len(data) > 240 else "")
                print(f"HTTP {resp.status} {url} → {snippet!r}")
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")
            raise SystemExit(f"HTTP login failed {url} status={e.code} body={detail!r}") from e
        except urllib.error.URLError as e:
            print(f"HTTP login unreachable ({e}); DB user updated anyway.")

    print("\nSign in with:")
    print(f"  Email:    {args.email.strip()}")
    print(f"  Password: {args.password}")


if __name__ == "__main__":
    main()
