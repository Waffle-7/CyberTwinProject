from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.schemas.alert import AlertCreate, AlertResponse
from app.services.alert_service import create_alert, delete_all_alerts, get_all_alerts
from app.utils.dependencies import get_current_user, require_roles
from app.utils.privacy import audit_access

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.delete("", status_code=204)
def delete_all_alerts_route(
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin")),
):
    delete_all_alerts(db)


@router.post("", response_model=AlertResponse)
def create_alert_route(
    alert: AlertCreate,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", "analyst"))
):
    return create_alert(db, alert)


@router.get("", response_model=list[AlertResponse])
def get_alerts_route(
    db: Session = Depends(get_db),
    # Same audience as GET /devices — dashboard viewers must see MQTT-derived alerts.
    current_user=Depends(get_current_user),
):
    rows = get_all_alerts(db)
    audit_access(
        db,
        user_id=current_user.id,
        resource="alerts:list",
        purpose="security_notifications",
        action="alerts.read",
        metadata={"row_count": len(rows)},
        forensic_hold=True,
    )
    return rows
