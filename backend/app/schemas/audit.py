import uuid
from datetime import datetime
from pydantic import BaseModel


class AuditLogOut(BaseModel):
    id: uuid.UUID
    actor_id: uuid.UUID | None
    actor_email: str
    actor_name: str
    actor_role: str
    action: str
    category: str
    status: str
    target_type: str | None
    target_id: str | None
    details: str
    ip_address: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class AuditLogList(BaseModel):
    items: list[AuditLogOut]
    total: int


class AuditTotals(BaseModel):
    total_logs: int
    logs_24h: int
    failures_24h: int
    total_users: int
    active_users: int


class AuditCategoryPoint(BaseModel):
    category: str
    count: int


class AuditRolePoint(BaseModel):
    role: str
    count: int


class AuditActionPoint(BaseModel):
    action: str
    count: int


class AuditDailyPoint(BaseModel):
    date: str
    label: str
    success: int
    failure: int


class AuditStats(BaseModel):
    totals: AuditTotals
    by_category: list[AuditCategoryPoint]
    by_role: list[AuditRolePoint]
    top_actions: list[AuditActionPoint]
    users_by_role: list[AuditRolePoint]
    daily_trend: list[AuditDailyPoint]
