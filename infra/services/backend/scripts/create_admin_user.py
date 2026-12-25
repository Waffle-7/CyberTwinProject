#!/usr/bin/env python3
"""
Create (or reset password for) an admin user using the same hashing as /auth/login.

Run inside the backend container (recommended — uses container DATABASE_URL):

  docker exec cybertwin-backend python scripts/create_admin_user.py \\
    --username admin --email admin@local.dev --password 'ChangeMe123!'

Or from the host, from this directory, with DATABASE_URL set to Postgres:

  set DATABASE_URL=postgresql://cybertwin:cybertwin_pw@localhost:5432/cybertwin_registry
  python scripts/create_admin_user.py --username admin --email admin@local.dev --password 'ChangeMe123!'

List users in the DB (any SQL client):

  docker exec -it cybertwin-postgres psql -U cybertwin -d cybertwin_registry \\
    -c "SELECT id, username, email, role, deleted_at FROM users ORDER BY id;"
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy.orm import Session  # noqa: E402

from app.core.database import Base, SessionLocal, engine  # noqa: E402
from app.models.user import User  # noqa: E402
from app.schemas.user import UserCreate  # noqa: E402
from app.services.user_service import create_user, get_user_by_email  # noqa: E402
from app.utils.security import hash_password  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser(description="Create or update an admin user in PostgreSQL/SQLite.")
    p.add_argument("--username", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--role", default="admin", help="Default: admin")
    p.add_argument(
        "--reset-password",
        action="store_true",
        help="If the email already exists, set password to --password instead of exiting.",
    )
    args = p.parse_args()

    Base.metadata.create_all(bind=engine)

    email = args.email.strip()
    db: Session = SessionLocal()
    try:
        existing = get_user_by_email(db, email)
        if existing is None:
            u = create_user(
                db,
                UserCreate(
                    username=args.username,
                    email=email,
                    password=args.password,
                    role=args.role,
                ),
            )
            print(f"Created user id={u.id} username={u.username!r} email={u.email!r} role={u.role!r}")
            return

        if args.reset_password:
            existing.hashed_password = hash_password(args.password)
            db.add(existing)
            db.commit()
            print(
                f"Updated password for existing user id={existing.id} "
                f"username={existing.username!r} email={existing.email!r}"
            )
            return

        print(
            f"User with email {email!r} already exists (id={existing.id}); "
            f"doing nothing. Use --reset-password to replace the password."
        )
    finally:
        db.close()


if __name__ == "__main__":
    main()
