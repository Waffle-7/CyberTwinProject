from pydantic import BaseModel, Field, field_validator, model_validator
from typing import Optional
from datetime import datetime


class DeviceCreate(BaseModel):
    name: str
    type: str
    location: Optional[str] = None
    status: str = "offline"
    device_username: str = "admin"
    device_password: str = "admin"
    security_status: str = "healthy"
    firmware_version: Optional[str] = None
    mac_address: Optional[str] = None


class DeviceResponse(BaseModel):
    id: int
    name: str
    type: str
    location: Optional[str]
    status: str
    device_username: str
    device_password: str
    security_status: str
    firmware_version: Optional[str]
    mac_address: Optional[str]
    is_outdated: bool = False
    is_locked: bool = False
    is_network_isolated: bool = False
    latest_firmware_version: Optional[str] = None
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class DeviceCredentialUpdate(BaseModel):
    current_password: str = Field(..., min_length=1)
    new_password: Optional[str] = Field(default=None, min_length=8, max_length=128)
    new_device_username: Optional[str] = Field(default=None, min_length=1, max_length=64)

    @field_validator("new_device_username", "new_password", mode="before")
    @classmethod
    def empty_str_to_none(cls, v):
        if v is None:
            return None
        if isinstance(v, str) and not v.strip():
            return None
        return v.strip() if isinstance(v, str) else v

    @field_validator("new_device_username")
    @classmethod
    def username_chars(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
        if not all(c in allowed for c in v):
            raise ValueError(
                "device username may only contain letters, digits, dot, underscore, hyphen",
            )
        return v

    @model_validator(mode="after")
    def at_least_one_change(self) -> "DeviceCredentialUpdate":
        if self.new_password is None and self.new_device_username is None:
            raise ValueError("Provide new_password and/or new_device_username")
        return self


class NetworkIsolateUpdate(BaseModel):
    isolated: bool


class IncidentContainmentAck(BaseModel):
    notes: Optional[str] = Field(None, max_length=2000)