from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.schemas.telemetry import TelemetryCreate, TelemetryResponse
from app.services.telemetry_service import create_telemetry, get_device_telemetry
from app.utils.dependencies import get_current_user, require_roles
from app.utils.privacy import audit_access

router = APIRouter(tags=["Telemetry"])


@router.post("/telemetry", response_model=TelemetryResponse)
def create_telemetry_route(
    telemetry: TelemetryCreate,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", "device"))
):
    try:
        return create_telemetry(db, telemetry)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/devices/{device_id}/telemetry", response_model=list[TelemetryResponse])
def get_device_telemetry_route(
    device_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", "analyst"))
):
    rows = get_device_telemetry(db, device_id)
    audit_access(
        db,
        user_id=current_user.id,
        resource=f"telemetry:device:{device_id}",
        purpose="device_telemetry",
        action="telemetry.read",
        target_type="device",
        target_id=str(device_id),
        metadata={"row_count": len(rows)},
    )
    return rows
