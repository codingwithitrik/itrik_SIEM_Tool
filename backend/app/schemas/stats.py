from pydantic import BaseModel


class Totals(BaseModel):
    total_events: int
    events_24h: int
    open_alerts: int
    critical_open_alerts: int
    open_tickets: int = 0
    overdue_tickets: int = 0


class SeverityCount(BaseModel):
    severity: str
    count: int


class TimePoint(BaseModel):
    hour: str
    count: int


class SourceCount(BaseModel):
    src_ip: str
    count: int


class Overview(BaseModel):
    totals: Totals
    alerts_by_severity: list[SeverityCount]
    events_over_time: list[TimePoint]
    top_sources: list[SourceCount]


class MitreTacticRow(BaseModel):
    tactic_id: str
    tactic: str
    rules: int
    alerts: int


class MitreTechniqueRow(BaseModel):
    technique_id: str
    technique: str
    tactic_id: str
    alerts: int


class MitreOverview(BaseModel):
    tactics: list[MitreTacticRow]
    top_techniques: list[MitreTechniqueRow]


class MitreMatrixTechnique(BaseModel):
    technique_id: str
    technique: str
    rules: int
    alerts: int
    custom: bool = False


class MitreMatrixTactic(BaseModel):
    tactic_id: str
    tactic: str
    rules: int
    alerts: int
    techniques: list[MitreMatrixTechnique]


class MitreMatrix(BaseModel):
    tactics: list[MitreMatrixTactic]
