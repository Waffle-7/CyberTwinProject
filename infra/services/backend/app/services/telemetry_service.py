from sqlalchemy.orm import Session
from sqlalchemy import desc
from app.models.telemetry import Telemetry
from app.models.alert import Alert
from app.models.device import Device
from app.schemas.telemetry import TelemetryCreate


def create_telemetry(db: Session, telemetry_data: TelemetryCreate):
    device = db.query(Device).filter(Device.id == telemetry_data.device_id).first()
    if not device:
        raise ValueError("Device not found")

    telemetry = Telemetry(**telemetry_data.model_dump())
    db.add(telemetry)

    if telemetry.metric_type.lower() == "motion" and telemetry.value == 1:
        alert = Alert(
            device_id=telemetry.device_id,
            type="motion_detected",
            severity="high",
            message=f"Motion detected from device '{device.name}' at {device.location or 'unknown location'}",
            status="open",
            source="telemetry_rule"
        )
        db.add(alert)

    if telemetry.metric_type.lower() == "temperature" and telemetry.value > 50:
        alert = Alert(
            device_id=telemetry.device_id,
            type="high_temperature",
            severity="high",
            message=f"High temperature detected from device '{device.name}': {telemetry.value}{telemetry.unit or ''}",
            status="open",
            source="telemetry_rule"
        )
        db.add(alert)

    db.commit()
    db.refresh(telemetry)
    return telemetry


def get_device_telemetry(db: Session, device_id: int):
    return (
        db.query(Telemetry)
        .filter(Telemetry.device_id == device_id)
        .order_by(desc(Telemetry.recorded_at), desc(Telemetry.id))
        .all()
    )