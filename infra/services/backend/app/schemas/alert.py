from datetime import datetime

from pydantic import BaseModel
from typing import Optional


class AlertCreate(BaseModel):
    device_id: Optional[int] = None
    type: str
    severity: str = "medium"
    message: str
    status: str = "open"
    source: str = "system"


class AlertResponse(BaseModel):
    id: int
    device_id: Optional[int]
    type: str
    severity: str
    message: str
    status: str
    source: str
    created_at: Optional[datetime] = None

    class Config:
        from_attributes = True