import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, model_validator

from app.schemas.alert import AlertOut
from app.schemas.event import Severity

TicketStatus = Literal["open", "in_progress", "pending", "resolved", "closed"]


class TicketCreate(BaseModel):
    # Optional when alert_ids is given: the title is built from the first alert.
    title: str | None = Field(default=None, min_length=3, max_length=255)
    description: str = Field(default="", max_length=10000)
    severity: Severity | None = None
    assignee_id: uuid.UUID | None = None
    alert_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def need_title_or_alerts(self):
        if not self.title and not self.alert_ids:
            raise ValueError("Give the ticket a title or link at least one alert")
        return self


class TicketUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=10000)
    severity: Severity | None = None
    status: TicketStatus | None = None
    assignee_id: uuid.UUID | None = None  # send null to unassign


class CommentCreate(BaseModel):
    body: str = Field(min_length=1, max_length=5000)


class LinkAlert(BaseModel):
    alert_id: uuid.UUID


class TicketOut(BaseModel):
    id: uuid.UUID
    key: str
    number: int
    title: str
    description: str
    severity: str
    status: str
    assignee_id: uuid.UUID | None
    assignee_name: str | None
    created_by_name: str | None
    created_at: datetime
    updated_at: datetime
    due_at: datetime
    resolved_at: datetime | None
    overdue: bool
    alert_count: int


class TicketList(BaseModel):
    items: list[TicketOut]
    total: int


class CommentOut(BaseModel):
    id: uuid.UUID
    kind: str
    body: str
    author_name: str | None
    created_at: datetime


class TicketDetail(TicketOut):
    alerts: list[AlertOut]
    comments: list[CommentOut]


class Assignee(BaseModel):
    id: uuid.UUID
    full_name: str
    role: str


class TicketTotals(BaseModel):
    total: int
    open: int
    in_progress: int
    pending: int
    resolved: int
    closed: int
    active: int
    overdue: int
    avg_resolution_hours: float | None = None


class TicketStatusPoint(BaseModel):
    status: str
    label: str
    count: int


class TicketSeverityPoint(BaseModel):
    severity: str
    count: int


class TicketSlaPoint(BaseModel):
    name: str
    count: int


class TicketAssigneePoint(BaseModel):
    name: str
    open: int
    closed: int
    total: int


class TicketDailyPoint(BaseModel):
    date: str
    label: str
    created: int
    closed: int


class TicketStats(BaseModel):
    totals: TicketTotals
    by_status: list[TicketStatusPoint]
    by_severity: list[TicketSeverityPoint]
    sla_health: list[TicketSlaPoint]
    by_assignee: list[TicketAssigneePoint]
    daily_trend: list[TicketDailyPoint]
