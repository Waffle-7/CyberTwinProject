from sqlalchemy import Boolean, Column, Integer, String, DateTime
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from app.core.database import Base


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    type = Column(String, nullable=False)
    location = Column(String, nullable=True)
    status = Column(String, nullable=False, default="offline")
    device_username = Column(String, nullable=False, default="admin")
    device_password = Column(String, nullable=False, default="admin")
    security_status = Column(String, nullable=False, default="healthy")
    firmware_version = Column(String, nullable=True)
    mac_address = Column(String, nullable=True)
    is_locked = Column(Boolean, nullable=False, default=False)
    is_network_isolated = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    telemetry = relationship("Telemetry", back_populates="device", cascade="all, delete")
    alerts = relationship("Alert", back_populates="device", cascade="all, delete")