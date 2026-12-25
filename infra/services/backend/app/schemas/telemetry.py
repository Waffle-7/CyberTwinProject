from pydantic import BaseModel
from typing import Optional


class TelemetryCreate(BaseModel):
    device_id: int
    metric_type: str
    value: float
    unit: Optional[str] = None


class TelemetryResponse(BaseModel):
    id: int
    device_id: int
    metric_type: str
    value: float
    unit: Optional[str]

    class Config:
        from_attributes = True