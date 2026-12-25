#!/usr/bin/env python3
"""
Upsert 10 whitelisted devices with mixed firmware (healthy vs outdated) for UI testing.

Uses DATABASE_URL from app settings. Safe to run multiple times (updates existing rows by name).

  cd infra/services/backend
  python scripts/seed_firmware_demo_devices.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.database import SessionLocal  # noqa: E402
from app.firmware_registry import is_version_outdated, latest_firmware_for_type  # noqa: E402
from app.models.device import Device  # noqa: E402

# (canonical name, device.type, firmware_version)
# Mix of outdated (below registry) and current (= latest for type).
SEEDS: tuple[tuple[str, str, str], ...] = (
    ("camera.outdoor1", "camera", "v3.1.2"),
    ("camera.outdoor2", "camera", "v3.2.0"),
    ("lock.main", "lock", "v1.0.5"),
    ("sensor.motion", "sensor", "v2.3.1"),
    ("sensor.smoke", "sensor", "v2.4.0"),
    ("thermostat1", "thermostat1", "v2.0.8"),
    ("thermostat2", "thermostat2", "v2.1.0"),
    ("vacuum", "vacuum", "v2.5.0"),
    ("tv", "tv", "v2.6.0"),
    ("panel", "panel", "v2.5.0"),
)


def _fake_mac(index: int) -> str:
    return f"02:DE:AD:BE:{index:02x}:{index + 64:02x}"


def main() -> None:
    db = SessionLocal()
    try:
        print("Seeding / updating 10 firmware demo devices...")
        for i, (name, dtype, fw) in enumerate(SEEDS):
            latest = latest_firmware_for_type(dtype)
            outdated = is_version_outdated(fw, latest)
            tag = "OUTDATED" if outdated else "current"
            print(f"  [{i + 1}] {name} ({dtype}) fw={fw} latest={latest} -> {tag}")

            row = db.query(Device).filter(Device.name == name).first()
            if row is None:
                row = Device(
                    name=name,
                    type=dtype,
                    location="Demo seed",
                    status="online",
                    device_username="admin",
                    device_password="admin",
                    security_status="healthy",
                    firmware_version=fw,
                    mac_address=_fake_mac(i),
                    is_locked=False,
                )
                db.add(row)
            else:
                row.type = dtype
                row.firmware_version = fw
                row.status = "online"
                row.security_status = "healthy"
                if row.mac_address is None or str(row.mac_address).strip() == "":
                    row.mac_address = _fake_mac(i)

        db.commit()
        print("Done.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
