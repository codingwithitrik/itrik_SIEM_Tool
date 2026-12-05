import ipaddress
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

Severity = Literal["low", "medium", "high", "critical"]


class EventIn(BaseModel):

    timestamp: datetime | None = None
    source: str = Field(default="api", max_length=100)
    event_type: str = Field(min_length=1, max_length=100)
    severity: Severity = "low"

    src_ip: str | None = Field(default=None, max_length=45)
    dest_ip: str | None = Field(default=None, max_length=45)
    dest_port: int | None = Field(default=None, ge=0, le=65535)

    username: str | None = Field(default=None, max_length=255)
    host: str | None = Field(default=None, max_length=255)

    message: str = Field(default="", max_length=2000)
    raw: dict | None = None

    @field_validator("src_ip", "dest_ip")
    @classmethod
    def validate_ip(cls, value: str | None) -> str | None:
        if value in (None, ""):
            return None
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise ValueError("must be a valid IPv4 or IPv6 address")
        return value


class EventBatch(BaseModel):

    events: list[EventIn] = Field(min_length=1, max_length=1000)


class EventOut(BaseModel):

    id: uuid.UUID
    timestamp: datetime
    source: str
    event_type: str
    severity: str
    src_ip: str | None
    dest_ip: str | None
    dest_port: int | None
    username: str | None
    host: str | None
    message: str

    model_config = {"from_attributes": True}


class EventList(BaseModel):

    items: list[EventOut]
    total: int


class IngestResult(BaseModel):

    accepted: int
    alerts_created: int
