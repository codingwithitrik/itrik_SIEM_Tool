import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, model_validator

from app.schemas.event import Severity
from app.services import mitre

RuleType = Literal["match", "threshold", "distinct_count"]
GroupBy = Literal["src_ip", "username", "host"]
DistinctField = Literal["dest_port", "dest_ip", "username", "host"]


class RuleBase(BaseModel):
    name: str = Field(min_length=3, max_length=255)
    description: str = Field(default="", max_length=2000)

    rule_type: RuleType
    event_type: str | None = Field(default=None, min_length=1, max_length=100)
    message_contains: str | None = Field(default=None, min_length=1, max_length=255)

    group_by: GroupBy = "src_ip"
    distinct_field: DistinctField | None = None
    threshold: int = Field(default=1, ge=1, le=100000)
    window_seconds: int = Field(default=60, ge=10, le=86400)

    severity: Severity = "medium"
    critical_at: int | None = Field(default=None, ge=1, le=100000)
    enabled: bool = True

    mitre_tactic_id: str = Field(min_length=6, max_length=10)
    mitre_technique_id: str = Field(min_length=5, max_length=12)
    mitre_technique_name: str | None = Field(default=None, max_length=255)


def _check_shape(rule_type, event_type, message_contains, distinct_field, threshold, critical_at):
    if rule_type == "match":
        if not event_type and not message_contains:
            raise ValueError("A match rule needs event_type or message_contains")
    elif rule_type == "threshold":
        if not event_type:
            raise ValueError("A threshold rule needs event_type")
        if threshold < 2:
            raise ValueError("threshold must be at least 2 (use a match rule for single events)")
    elif rule_type == "distinct_count":
        if not distinct_field:
            raise ValueError("A distinct_count rule needs distinct_field")
        if threshold < 2:
            raise ValueError("threshold must be at least 2")
    if critical_at is not None and rule_type != "match" and critical_at <= threshold:
        raise ValueError("critical_at must be greater than threshold")


class RuleCreate(RuleBase):
    rule_key: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_-]{2,99}$")

    @model_validator(mode="after")
    def validate_shape(self):
        _check_shape(self.rule_type, self.event_type, self.message_contains,
                     self.distinct_field, self.threshold, self.critical_at)
        try:
            mitre.resolve(self.mitre_tactic_id, self.mitre_technique_id, self.mitre_technique_name)
        except ValueError as exc:
            raise ValueError(str(exc))
        return self


class RuleUpdate(BaseModel):
    """Partial update. rule_key and rule_type cannot change."""

    name: str | None = Field(default=None, min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    event_type: str | None = Field(default=None, min_length=1, max_length=100)
    message_contains: str | None = Field(default=None, min_length=1, max_length=255)
    group_by: GroupBy | None = None
    distinct_field: DistinctField | None = None
    threshold: int | None = Field(default=None, ge=1, le=100000)
    window_seconds: int | None = Field(default=None, ge=10, le=86400)
    severity: Severity | None = None
    critical_at: int | None = Field(default=None, ge=1, le=100000)
    enabled: bool | None = None
    mitre_tactic_id: str | None = Field(default=None, min_length=6, max_length=10)
    mitre_technique_id: str | None = Field(default=None, min_length=5, max_length=12)
    mitre_technique_name: str | None = Field(default=None, max_length=255)


class RuleOut(BaseModel):
    id: uuid.UUID
    rule_key: str
    name: str
    description: str
    rule_type: str
    event_type: str | None
    message_contains: str | None
    group_by: str
    distinct_field: str | None
    threshold: int
    window_seconds: int
    severity: str
    critical_at: int | None
    enabled: bool
    builtin: bool
    mitre_tactic_id: str
    mitre_tactic: str
    mitre_technique_id: str
    mitre_technique: str
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class RuleList(BaseModel):
    items: list[RuleOut]
    total: int
