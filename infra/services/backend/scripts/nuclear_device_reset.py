#!/usr/bin/env python3
"""
Nuclear cleanup: remove all device-related rows and optional "events" tables.

Deletes (when tables exist), in FK-safe order:
  - events, forensic_events (if present — Postgres init / forensics schemas)
  - telemetry
  - alerts (all rows)
  - devices

Uses DATABASE_URL from the same config as the FastAPI app. Safe to run while the
API is running on SQLite/WAL for many setups; Postgres may briefly lock writers.

  cd infra/services/backend
  python scripts/nuclear_device_reset.py

  # Docker Postgres from host:
  set DATABASE_URL=postgresql://cybertwin:cybertwin_pw@localhost:5432/cybertwin_registry
  python scripts/nuclear_device_reset.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import inspect, text  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.database import engine  # noqa: E402


def main() -> None:
    url = settings.DATABASE_URL
    print(f"Using DATABASE_URL: {url.split('@')[-1] if '@' in url else url}")
    print("Nuclear reset: deleting events-like tables, telemetry, alerts, devices …")

    optional_event_tables = [
        "events",
        "forensic_events",
        "verified_events",
        "telemetry_history",
    ]

    names = set(inspect(engine).get_table_names())

    with engine.begin() as conn:
        for t in optional_event_tables:
            if t in names:
                stmt = text(f"DELETE FROM {t}")
                conn.execute(stmt)
                print(f"Executed: DELETE FROM {t}")

        for stmt in (
            "DELETE FROM telemetry",
            "DELETE FROM alerts",
            "DELETE FROM devices",
        ):
            table = stmt.split()[-1]
            if table in names:
                conn.execute(text(stmt))
                print(f"Executed: {stmt}")
            else:
                print(f"Skipped (missing table): {stmt}")

    print("Nuclear reset complete.")


if __name__ == "__main__":
    main()
