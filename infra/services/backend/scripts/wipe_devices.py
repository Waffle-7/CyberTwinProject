#!/usr/bin/env python3
"""
Delete all rows from devices (and dependent telemetry + device-linked alerts).

Uses the same DATABASE_URL as the FastAPI app (see app/core/config.py).
Run from the backend directory:

  cd infra/services/backend
  python scripts/wipe_devices.py

Or with Postgres URL inline:

  set DATABASE_URL=postgresql://cybertwin:cybertwin_pw@localhost:5432/cybertwin_registry
  python scripts/wipe_devices.py
"""
import os
import sys

# Ensure app imports resolve when run as a script
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import text  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.database import engine  # noqa: E402


def main() -> None:
    url = settings.DATABASE_URL
    print(f"Using DATABASE_URL: {url.split('@')[-1] if '@' in url else url}")

    stmts = [
        "DELETE FROM telemetry",
        "DELETE FROM alerts WHERE device_id IS NOT NULL",
        "DELETE FROM devices",
    ]

    with engine.begin() as conn:
        for stmt in stmts:
            conn.execute(text(stmt))
            print(f"Executed: {stmt}")

    print("Done. All devices and related telemetry / linked alerts removed.")


if __name__ == "__main__":
    main()
