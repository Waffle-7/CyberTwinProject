from sqlalchemy.orm import Session
from app.models.alert import Alert
from app.schemas.alert import AlertCreate


def create_alert(db: Session, alert_data: AlertCreate):
    alert = Alert(**alert_data.model_dump())
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def get_all_alerts(db: Session):
    return db.query(Alert).order_by(Alert.id.desc()).all()


def delete_all_alerts(db: Session) -> int:
    deleted = db.query(Alert).delete(synchronize_session=False)
    db.commit()
    return int(deleted or 0)