import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.models.event import utcnow


class DetectionRule(Base):
    __tablename__ = "detection_rules"
    __table_args__ = (UniqueConstraint("organization_id", "rule_key", name="uq_rule_org_key"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("organizations.id"), nullable=False, index=True
    )

    # Stable slug stored on every alert as alert.rule_id.
    rule_key: Mapped[str] = mapped_column(String(100), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # match          fires on every matching event
    # threshold      N matching events per group within a time window
    # distinct_count N distinct values of distinct_field per group within a window
    rule_type: Mapped[str] = mapped_column(String(20), nullable=False)

    event_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    message_contains: Mapped[str | None] = mapped_column(String(255), nullable=True)

    group_by: Mapped[str] = mapped_column(String(20), nullable=False, default="src_ip")
    distinct_field: Mapped[str | None] = mapped_column(String(20), nullable=True)
    threshold: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)

    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    critical_at: Mapped[int | None] = mapped_column(Integer, nullable=True)

    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    builtin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    mitre_tactic_id: Mapped[str] = mapped_column(String(10), nullable=False)
    mitre_tactic: Mapped[str] = mapped_column(String(100), nullable=False)
    mitre_technique_id: Mapped[str] = mapped_column(String(12), nullable=False)
    mitre_technique: Mapped[str] = mapped_column(String(255), nullable=False)

    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )
