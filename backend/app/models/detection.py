from datetime import datetime

from sqlalchemy import JSON, Enum, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import Severity
from app.database.base import Base
from app.database.types import UTCDateTime, utcnow

_sev = Enum(Severity, native_enum=False, length=10, values_callable=lambda e: [m.value for m in e])


class Detection(Base):
    """Output of one deterministic rule. Fully explainable by design:

    * evidence_event_ids  - exact LogEvent IDs that triggered the rule
    * threshold           - the rule parameters in force, e.g. {"failures": 10, "window_seconds": 300}
    * observed            - what was actually measured, e.g. {"failures": 14}
    * reasoning           - human-readable explanation of why the rule fired
    * severity_calculation- ordered steps from base severity to final severity
                            e.g. [{"step": "base", "severity": "High", "reason": "..."},
                                  {"step": "escalation", "severity": "Critical", "reason": "..."}]
    """

    __tablename__ = "detections"
    __table_args__ = (UniqueConstraint("dedupe_key", name="uq_detections_dedupe_key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dataset_id: Mapped[int] = mapped_column(ForeignKey("datasets.id", ondelete="CASCADE"), index=True)
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    rule_id: Mapped[str] = mapped_column(String(64), index=True)
    rule_name: Mapped[str] = mapped_column(String(128))
    category: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[Severity] = mapped_column(_sev)
    base_severity: Mapped[Severity] = mapped_column(_sev)
    src_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    window_start: Mapped[datetime] = mapped_column(UTCDateTime)
    window_end: Mapped[datetime] = mapped_column(UTCDateTime)
    event_count: Mapped[int] = mapped_column(Integer)
    threshold: Mapped[dict] = mapped_column(JSON)
    observed: Mapped[dict] = mapped_column(JSON)
    reasoning: Mapped[str] = mapped_column(Text)
    severity_calculation: Mapped[list] = mapped_column(JSON)
    evidence_event_ids: Mapped[list] = mapped_column(JSON)
    mitre_hints: Mapped[list] = mapped_column(JSON, default=list)
    # Deterministic hash (dataset + rule + entity + window) => re-running detection never duplicates.
    dedupe_key: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    dataset: Mapped["Dataset"] = relationship(back_populates="detections")
    incident: Mapped["Incident | None"] = relationship(back_populates="detections")
