from sqlalchemy import Column, Integer, String, ForeignKey, DateTime
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from app.core.database import Base


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("devices.id"), nullable=True)
    type = Column(String, nullable=False)
    severity = Column(String, nullable=False, default="medium")
    message = Column(String, nullable=False)
    status = Column(String, nullable=False, default="open")
    source = Column(String, nullable=False, default="system")
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    device = relationship("Device", back_populates="alerts")