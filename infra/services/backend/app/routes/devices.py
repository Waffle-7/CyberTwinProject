import asyncio

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.constants.response_roles import RESPONDER_CONTAIN, RESPONDER_NETWORK
from app.schemas.device import (
    DeviceCreate,
    DeviceCredentialUpdate,
    DeviceResponse,
    IncidentContainmentAck,
    NetworkIsolateUpdate,
)
from app.services.device_service import (
    apply_firmware_update_to_latest,
    create_device,
    get_all_devices,
    get_device_by_id,
    serialize_device,
    set_device_network_isolated,
    toggle_device_lock,
    update_device_credentials,
)
from app.utils.dependencies import get_current_user, require_roles
from app.utils.privacy import audit_access

router = APIRouter(prefix="/devices", tags=["Devices"])


@router.post("", response_model=DeviceResponse)
def create_device_route(
    device: DeviceCreate,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", "analyst")),
):
    created = create_device(db, device)
    audit_access(
        db,
        user_id=current_user.id,
        resource=f"device:{created.id}",
        purpose="essential_services",
        action="device.create",
        target_type="device",
        target_id=str(created.id),
        metadata={"name": created.name, "type": created.type},
    )
    return serialize_device(created)


@router.get("", response_model=list[DeviceResponse])
def get_devices_route(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    rows = get_all_devices(db)
    audit_access(
        db,
        user_id=current_user.id,
        resource="devices:list",
        purpose="essential_services",
        action="devices.read",
        metadata={"row_count": len(rows)},
    )
    return [serialize_device(d) for d in rows]


@router.patch("/{device_id}/credentials", response_model=DeviceResponse)
def patch_device_credentials_route(
    device_id: int,
    body: DeviceCredentialUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    updated = update_device_credentials(
        db,
        device_id,
        body.current_password,
        body.new_password,
        body.new_device_username,
    )
    audit_access(
        db,
        user_id=current_user.id,
        resource=f"device:{device_id}",
        purpose="essential_services",
        action="device.credentials.update",
        target_type="device",
        target_id=str(device_id),
    )
    return serialize_device(updated)


@router.patch("/{device_id}/update-firmware", response_model=DeviceResponse)
async def patch_update_firmware_route(
    device_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    await asyncio.sleep(3)
    updated = apply_firmware_update_to_latest(db, device_id)
    audit_access(
        db,
        user_id=current_user.id,
        resource=f"device:{device_id}",
        purpose="essential_services",
        action="device.firmware.update",
        target_type="device",
        target_id=str(device_id),
    )
    return serialize_device(updated)


@router.patch("/{device_id}/toggle-lock", response_model=DeviceResponse)
def patch_toggle_lock_route(
    device_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    updated = toggle_device_lock(db, device_id)
    audit_access(
        db,
        user_id=current_user.id,
        resource=f"device:{device_id}",
        purpose="essential_services",
        action="device.lock.toggle",
        target_type="device",
        target_id=str(device_id),
    )
    return serialize_device(updated)


@router.patch("/{device_id}/network-isolate", response_model=DeviceResponse)
def patch_network_isolate_route(
    device_id: int,
    body: NetworkIsolateUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", RESPONDER_NETWORK)),
):
    updated = set_device_network_isolated(db, device_id, body.isolated)
    audit_access(
        db,
        user_id=current_user.id,
        resource=f"device:{device_id}",
        purpose="incident_response",
        action="device.network.restore" if not body.isolated else "device.network.isolate",
        target_type="device",
        target_id=str(device_id),
        metadata={"isolated": body.isolated},
        forensic_hold=True,
    )
    return serialize_device(updated)


@router.post("/{device_id}/incident-containment-ack", response_model=DeviceResponse)
def post_incident_containment_ack_route(
    device_id: int,
    body: IncidentContainmentAck,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", RESPONDER_CONTAIN)),
):
    device = get_device_by_id(db, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    audit_access(
        db,
        user_id=current_user.id,
        resource=f"device:{device_id}",
        purpose="incident_response",
        action="device.incident.containment_ack",
        target_type="device",
        target_id=str(device_id),
        metadata={"notes": body.notes} if body.notes else {},
        forensic_hold=True,
    )
    return serialize_device(device)


@router.get("/{device_id}", response_model=DeviceResponse)
def get_device_route(
    device_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    device = get_device_by_id(db, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    audit_access(
        db,
        user_id=current_user.id,
        resource=f"device:{device_id}",
        purpose="essential_services",
        action="device.read",
        target_type="device",
        target_id=str(device_id),
    )
    return serialize_device(device)
