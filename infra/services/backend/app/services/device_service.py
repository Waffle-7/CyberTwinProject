from typing import Any, Callable, Optional, TypeVar

from fastapi import HTTPException, status
from sqlalchemy import or_
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.database import engine, ensure_devices_columns
from app.firmware_registry import (
    is_version_outdated,
    latest_firmware_for_type,
)
from app.models.device import Device
from app.schemas.device import DeviceCreate, DeviceResponse

# Only these canonical device ids may be created or updated via the API.
ALLOWED_DEVICE_IDS: frozenset[str] = frozenset(
    {
        "lock.main",
        "lock.garage",
        "sensor.motion",
        "sensor.glass",
        "camera.outdoor1",
        "camera.outdoor2",
        "camera.outdoor3",
        "camera.indoor",
        "thermostat1",
        "thermostat2",
        "sensor.smoke",
        "vacuum",
        "irrigation",
        "sensor.aqara",
        "humidifier",
        "tv",
        "speaker",
        "clock",
        "speaker_air",
        "doorbell",
        "panel",
    }
)


T = TypeVar("T")


def _with_device_schema_retry(db: Session, fn: Callable[[], T]) -> T:
    """Older SQLite DB files may miss columns the ORM expects — run ALTER hooks and retry once."""
    try:
        return fn()
    except OperationalError as e:
        if "no such column" not in str(e).lower():
            raise
        ensure_devices_columns(engine)
        db.rollback()
        return fn()


def normalize_whitelist_key(raw: str) -> str:
    """Lowercase, remove `.state` fragments, trim separators (e.g. lock.main.state → lock.main)."""
    s = (raw or "").strip().lower()
    while ".state" in s:
        s = s.replace(".state", "")
    return s.strip("._")


def assert_whitelisted_device_name(raw_name: str) -> str:
    key = normalize_whitelist_key(raw_name)
    if key not in ALLOWED_DEVICE_IDS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Device id not whitelisted: {raw_name!r} (normalized: {key!r})",
        )
    return key


def _apply_payload_to_device(device: Device, payload: dict[str, Any]) -> None:
    device.name = payload["name"]
    device.type = payload["type"]
    device.location = payload.get("location")
    device.status = payload["status"]
    device.device_username = payload["device_username"]
    device.device_password = payload["device_password"]
    device.security_status = payload["security_status"]
    device.firmware_version = payload.get("firmware_version")
    device.mac_address = payload.get("mac_address")


def get_device_by_mac_address(db: Session, mac_address: Optional[str]) -> Optional[Device]:
    if mac_address is None:
        return None
    m = str(mac_address).strip()
    if not m:
        return None
    return _with_device_schema_retry(db, lambda: db.query(Device).filter(Device.mac_address == m).first())


def get_device_by_id(db: Session, device_id: int) -> Optional[Device]:
    return _with_device_schema_retry(db, lambda: db.query(Device).filter(Device.id == device_id).first())


def get_device_by_name(db: Session, name: str) -> Optional[Device]:
    if not name or not str(name).strip():
        return None
    return _with_device_schema_retry(db, lambda: db.query(Device).filter(Device.name == str(name).strip()).first())


def create_device(db: Session, device_data: DeviceCreate):
    payload = device_data.model_dump()
    canonical = assert_whitelisted_device_name(payload["name"])
    payload["name"] = canonical

    existing = get_device_by_mac_address(db, payload.get("mac_address"))
    if existing is not None:
        _apply_payload_to_device(existing, payload)
        db.commit()
        db.refresh(existing)
        return existing

    existing = get_device_by_name(db, canonical)
    if existing is not None:
        _apply_payload_to_device(existing, payload)
        db.commit()
        db.refresh(existing)
        return existing

    device = Device(
        name=payload["name"],
        type=payload["type"],
        location=payload.get("location"),
        status=payload["status"],
        device_username=payload["device_username"],
        device_password=payload["device_password"],
        security_status=payload["security_status"],
        firmware_version=payload.get("firmware_version"),
        mac_address=payload.get("mac_address"),
    )
    db.add(device)
    db.commit()
    db.refresh(device)
    return device


def get_all_devices(db: Session):
    return _with_device_schema_retry(db, lambda: db.query(Device).all())


def serialize_device(device: Device) -> DeviceResponse:
    latest = latest_firmware_for_type(device.type)
    outdated = is_version_outdated(device.firmware_version, latest)
    return DeviceResponse(
        id=device.id,
        name=device.name,
        type=device.type,
        location=device.location,
        status=device.status,
        device_username=device.device_username,
        device_password=device.device_password,
        security_status=device.security_status,
        firmware_version=device.firmware_version,
        mac_address=device.mac_address,
        is_outdated=outdated,
        is_locked=bool(device.is_locked),
        is_network_isolated=bool(getattr(device, "is_network_isolated", False)),
        latest_firmware_version=latest,
        updated_at=getattr(device, "updated_at", None),
    )


def apply_firmware_update_to_latest(db: Session, device_id: int) -> Device:
    device = get_device_by_id(db, device_id)
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    latest = latest_firmware_for_type(device.type)
    if latest is None or str(latest).strip() == "":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No firmware baseline registered for this device type",
        )
    device.firmware_version = latest
    db.commit()
    db.refresh(device)
    return device


def toggle_device_lock(db: Session, device_id: int) -> Device:
    device = get_device_by_id(db, device_id)
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    device.is_locked = not bool(device.is_locked)
    db.commit()
    db.refresh(device)
    return device


def reset_demo_security_posture(db: Session) -> int:
    """Clear isolation and compromise-style status on all devices (classroom / demo reset).

    Lock rows are forced locked so dashboard toggles align with “secure” after reset until MQTT updates them.
    """
    n = (
        db.query(Device)
        .update(
            {
                Device.is_network_isolated: False,
                Device.security_status: 'healthy',
            },
            synchronize_session=False,
        )
    )
    db.query(Device).filter(or_(Device.type == 'lock', Device.name.like('lock.%'))).update(
        {Device.is_locked: True},
        synchronize_session=False,
    )
    db.commit()
    return int(n or 0)


def set_device_network_isolated(db: Session, device_id: int, isolated: bool) -> Device:
    device = get_device_by_id(db, device_id)
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    device.is_network_isolated = bool(isolated)
    db.commit()
    db.refresh(device)
    return device


def update_device_credentials(
    db: Session,
    device_id: int,
    current_password: str,
    new_password: Optional[str],
    new_device_username: Optional[str],
) -> Device:
    device = get_device_by_id(db, device_id)
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    if device.device_password != current_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )

    eff_user = new_device_username
    eff_pass = new_password
    if eff_user is not None and eff_user == device.device_username:
        eff_user = None
    if eff_pass is not None and eff_pass == current_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from the current password",
        )
    if eff_user is None and eff_pass is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No changes requested",
        )

    if eff_user is not None:
        device.device_username = eff_user
    if eff_pass is not None:
        device.device_password = eff_pass
    db.commit()
    db.refresh(device)
    return device
