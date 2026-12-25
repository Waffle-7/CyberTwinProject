"""
Upsert whitelist `devices` rows so the dashboard (gauges) always has registry-backed posture.

Runs on API startup — no separate seed file path inside the container. Safe to repeat (updates by name).
"""

from __future__ import annotations

import os

from app.core.database import SessionLocal
from app.core.config import settings
from app.firmware_registry import latest_firmware_for_type
from app.models.device import Device

# Mirrors `ALLOWED_DEVICE_IDS` + firmware registry `device.type`.
_CATALOG_ROWS: tuple[tuple[str, str], ...] = (
    ("camera.outdoor1", "camera"),
    ("camera.outdoor2", "camera"),
    ("camera.outdoor3", "camera"),
    ("camera.indoor", "camera"),
    ("doorbell", "doorbell"),
    ("sensor.motion", "sensor"),
    ("sensor.glass", "sensor"),
    ("sensor.smoke", "sensor"),
    ("sensor.aqara", "sensor"),
    ("lock.main", "lock"),
    ("lock.garage", "lock"),
    ("panel", "panel"),
    ("thermostat1", "thermostat1"),
    ("thermostat2", "thermostat2"),
    ("humidifier", "humidifier"),
    ("vacuum", "vacuum"),
    ("irrigation", "irrigation"),
    ("tv", "tv"),
    ("speaker", "speaker"),
    ("speaker_air", "speaker_air"),
    ("clock", "clock"),
)


def _mac(i: int) -> str:
    return f"02:DE:AD:BE:{i & 0xFF:02x}:{(i + 64) & 0xFF:02x}"


def ensure_whitelist_catalog_devices() -> None:
    """Create or refresh baseline rows for every API-whitelisted device name."""
    if os.getenv("SKIP_CATALOG_SEED", "").lower() in ("1", "true", "yes"):
        return
    if os.getenv("CYBERTWIN_SEED_CATALOG", "").lower() not in ("1", "true", "yes"):
        if settings.APP_ENV.strip().lower() != "development":
            return

    db = SessionLocal()
    try:
        for i, (name, dtype) in enumerate(_CATALOG_ROWS):
            fw = latest_firmware_for_type(dtype) or "v2.6.0"
            row = db.query(Device).filter(Device.name == name).first()
            if row is None:
                db.add(
                    Device(
                        name=name,
                        type=dtype,
                        location="catalog seed",
                        status="online",
                        device_username="admin",
                        device_password="admin",
                        security_status="healthy",
                        firmware_version=fw,
                        mac_address=_mac(i),
                        is_locked=(dtype == "lock"),
                    )
                )
            else:
                row.type = dtype
                if row.status is None or str(row.status).strip() == "":
                    row.status = "online"
                if not row.location:
                    row.location = "catalog seed"
                if not row.mac_address or str(row.mac_address).strip() == "":
                    row.mac_address = _mac(i)
                if not row.firmware_version or str(row.firmware_version).strip() == "":
                    row.firmware_version = fw
                if row.device_username is None or str(row.device_username).strip() == "":
                    row.device_username = "admin"
                if row.device_password is None or str(row.device_password).strip() == "":
                    row.device_password = "admin"
                if row.security_status is None or str(row.security_status).strip() == "":
                    row.security_status = "healthy"
        db.commit()
    finally:
        db.close()
