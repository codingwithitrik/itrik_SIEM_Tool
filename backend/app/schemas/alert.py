import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, model_validator

from app.schemas.event import Severity
from app.services import mitre

AlertStatus = Literal["open", "investigating", "resolved", "false_positive"]


class AlertCreate(BaseModel):

    title: str = Field(min_length=3, max_length=255)
    description: str = Field(default="", max_length=5000)
    severity: Severity = "medium"
    status: AlertStatus = "open"
    entity: str = Field(min_length=1, max_length=255)
    event_count: int = Field(default=1, ge=1, le=1000000)
    rule_id: str = Field(default="manual", min_length=1, max_length=100)
    mitre_tactic_id: str | None = Field(default=None, min_length=6, max_length=10)
    mitre_technique_id: str | None = Field(default=None, min_length=5, max_length=12)
    mitre_technique_name: str | None = Field(default=None, max_length=255)

    @model_validator(mode="after")
    def validate_fields(self):
        if len(self.title.strip()) < 3:
            raise ValueError("title must be at least 3 non-whitespace characters")
        if not self.entity.strip():
            raise ValueError("entity cannot be empty")
        if not self.rule_id.strip():
            raise ValueError("rule_id cannot be empty")

        has_tactic = bool(self.mitre_tactic_id and self.mitre_tactic_id.strip())
        has_tech = bool(self.mitre_technique_id and self.mitre_technique_id.strip())
        if has_tactic != has_tech:
            raise ValueError("Provide both mitre_tactic_id and mitre_technique_id, or leave both empty")
        if has_tactic and has_tech:
            mitre.resolve(self.mitre_tactic_id, self.mitre_technique_id, self.mitre_technique_name)
        return self


class AlertOut(BaseModel):

    id: uuid.UUID
    rule_id: str
    title: str
    description: str
    severity: str
    status: str
    entity: str
    event_count: int
    mitre_tactic_id: str | None = None
    mitre_tactic: str | None = None
    mitre_technique_id: str | None = None
    mitre_technique: str | None = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AlertList(BaseModel):

    items: list[AlertOut]
    total: int


class AlertUpdate(BaseModel):

    status: AlertStatus | None = None
    mitre_tactic_id: str | None = Field(default=None, min_length=6, max_length=10)
    mitre_technique_id: str | None = Field(default=None, min_length=5, max_length=12)
    mitre_technique_name: str | None = Field(default=None, max_length=255)
