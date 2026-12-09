from datetime import datetime

from sqlalchemy import JSON, Enum, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import AnalysisMode, IncidentStatus, Severity
from app.database.base import Base
from app.database.types import UTCDateTime, utcnow


def _enum(e):
    return Enum(e, native_enum=False, length=20, values_callable=lambda x: [m.value for m in x])


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (UniqueConstraint("dedupe_key", name="uq_incidents_dedupe_key"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dataset_id: Mapped[int] = mapped_column(ForeignKey("datasets.id", ondelete="CASCADE"), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    category: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[Severity] = mapped_column(_enum(Severity))
    description: Mapped[str] = mapped_column(Text)
    status: Mapped[IncidentStatus] = mapped_column(_enum(IncidentStatus), default=IncidentStatus.OPEN)

    # Filled by the analysis step (validated against the Pydantic IncidentAnalysis schema).
    analysis: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    analysis_mode: Mapped[AnalysisMode | None] = mapped_column(_enum(AnalysisMode), nullable=True)
    retrieved_sources: Mapped[list | None] = mapped_column(JSON, nullable=True)
    recommended_response: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Hash of dataset + category + source IP => the demo can be re-run without duplicate incidents.
    dedupe_key: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, onupdate=utcnow)

    dataset: Mapped["Dataset"] = relationship(back_populates="incidents")
    detections: Mapped[list["Detection"]] = relationship(back_populates="incident")
    notes: Mapped[list["IncidentNote"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", passive_deletes=True,
        order_by="IncidentNote.created_at",
    )
    status_history: Mapped[list["StatusHistory"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", passive_deletes=True,
        order_by="StatusHistory.changed_at",
    )
    reports: Mapped[list["Report"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", passive_deletes=True
    )

    @property
    def public_id(self) -> str:
        """Human-friendly ID, e.g. INC-0007."""
        return f"INC-{self.id:04d}"


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    author: Mapped[str] = mapped_column(String(64), default="analyst")
    note: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    incident: Mapped["Incident"] = relationship(back_populates="notes")


class StatusHistory(Base):
    __tablename__ = "status_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    from_status: Mapped[IncidentStatus | None] = mapped_column(_enum(IncidentStatus), nullable=True)
    to_status: Mapped[IncidentStatus] = mapped_column(_enum(IncidentStatus))
    changed_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    incident: Mapped["Incident"] = relationship(back_populates="status_history")


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    format: Mapped[str] = mapped_column(String(10))  # "md" | "pdf"
    content_path: Mapped[str] = mapped_column(String(500))
    generated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    incident: Mapped["Incident"] = relationship(back_populates="reports")
