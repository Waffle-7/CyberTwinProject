#!/usr/bin/env python3
"""
Insert a test user and fetch by email to verify the User table / DATABASE_URL.

Uses the same hashing and DB session as the FastAPI app. Separate from device data.

  cd infra/services/backend
  python scripts/verify_user_database.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.database import Base, SessionLocal, engine  # noqa: E402
from app.schemas.user import UserCreate  # noqa: E402
from app.services.user_service import create_user, get_user_by_email  # noqa: E402
from app.utils.security import verify_password  # noqa: E402

TEST_EMAIL = "test@uqu.edu.sa"
TEST_PASSWORD = "password123"
TEST_USERNAME = "cybertwin_verify_uqu"


def main() -> None:
    Base.metadata.create_all(bind=engine)

    db = SessionLocal()
    try:
        existing = get_user_by_email(db, TEST_EMAIL)
        if existing:
            print(f"User with email {TEST_EMAIL!r} already exists (id={existing.id}); skipping insert.")
        else:
            created = create_user(
                db,
                UserCreate(
                    username=TEST_USERNAME,
                    email=TEST_EMAIL,
                    password=TEST_PASSWORD,
                    role="analyst",
                ),
            )
            print(f"Inserted user id={created.id}, username={created.username!r}, email={created.email!r}")

        # ORM: User.email == ...  |  SQL: SELECT * FROM users WHERE email = ?
        row = get_user_by_email(db, TEST_EMAIL)
        print("\n--- Fetch by email ---")
        if row is None:
            print("No row found for that email.")
            return
        hp = row.hashed_password
        hp_preview = hp[:20] + "..." if len(hp) > 20 else hp
        print(f"  id:              {row.id}")
        print(f"  username:        {row.username!r}")
        print(f"  email:           {row.email!r}")
        print(f"  hashed_password: {hp_preview} (truncated bcrypt hash)")
        print(f"  role:            {row.role!r}")
        print(f"  created_at:      {row.created_at}")
        print(f"  verify_password('password123'): {verify_password(TEST_PASSWORD, row.hashed_password)}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
