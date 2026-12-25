from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.services.alert_service import delete_all_alerts
from app.services.demo_mqtt_reset import publish_lab_secure_mqtt_reset
from app.services.device_service import reset_demo_security_posture
from app.utils.dependencies import get_current_user, require_roles
from app.utils.privacy import audit_access

router = APIRouter(prefix="/demo", tags=["Demo"])


@router.post("/reset-security-state")
def reset_security_state_route(
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("admin", "analyst")),
):
    """Delete all alerts and clear network isolation + security_status on every device (fresh-run posture)."""
    n_alerts = delete_all_alerts(db)
    n_devices = reset_demo_security_posture(db)
    mqtt_ok = publish_lab_secure_mqtt_reset()
    audit_access(
        db,
        user_id=current_user.id,
        resource="demo:reset-security-state",
        purpose="essential_services",
        action="demo.reset_security",
        metadata={
            "alerts_deleted": n_alerts,
            "devices_posture_reset": n_devices,
            "mqtt_lab_reset": mqtt_ok,
        },
        forensic_hold=True,
    )
    return {"alerts_deleted": n_alerts, "devices_reset": n_devices, "mqtt_lab_pause": mqtt_ok}
