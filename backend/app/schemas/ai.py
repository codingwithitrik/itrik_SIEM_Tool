import uuid
from pydantic import BaseModel, Field


class AiStatusOut(BaseModel):
    mode: str
    model: str
    base_url: str


class AiTriageRequest(BaseModel):
    alert_id: uuid.UUID


class MitreSuggestion(BaseModel):
    tactic_id: str
    tactic: str
    technique_id: str
    technique: str


class AiTriageOut(BaseModel):
    engine: str
    alert_id: uuid.UUID
    title: str
    severity: str
    entity: str
    risk_score: int
    verdict: str
    summary: str
    mitre_suggestion: MitreSuggestion | None = None
    recommended_actions: list[str]
    related_events_count: int
    note: str | None = None


class AiTicketRequest(BaseModel):
    ticket_id: uuid.UUID


class AiTicketOut(BaseModel):
    engine: str
    ticket_id: uuid.UUID
    key: str
    title: str
    sla_status: str
    summary: str
    next_steps: list[str]
    suggested_comment: str
    note: str | None = None


class AiRuleRequest(BaseModel):
    prompt: str = Field(min_length=4, max_length=1000)


class AiSuggestedRule(BaseModel):
    name: str
    description: str
    rule_type: str
    event_type: str | None = None
    message_contains: str | None = None
    group_by: str = "src_ip"
    distinct_field: str | None = None
    threshold: int = 1
    window_seconds: int = 60
    severity: str = "medium"
    critical_at: int | None = None
    mitre_tactic_id: str
    mitre_technique_id: str
    mitre_technique_name: str | None = None


class AiRuleOut(BaseModel):
    engine: str
    explanation: str
    rule: AiSuggestedRule
    note: str | None = None


class AiChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class AiNavLink(BaseModel):
    label: str
    to: str


class AiChatOut(BaseModel):
    engine: str
    reply: str
    highlights: list[str]
    suggested_links: list[AiNavLink]
    note: str | None = None
