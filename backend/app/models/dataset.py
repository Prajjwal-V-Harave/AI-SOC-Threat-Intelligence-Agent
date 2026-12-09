from datetime import datetime

from sqlalchemy import Boolean, Enum, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import LogType
from app.database.base import Base
from app.database.types import UTCDateTime, utcnow


class Dataset(Base):
    """One uploaded (or bundled demo) log file."""

    __tablename__ = "datasets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    log_type: Mapped[LogType] = mapped_column(
        Enum(LogType, native_enum=False, length=20, values_callable=lambda e: [m.value for m in e])
    )
    source_filename: Mapped[str] = mapped_column(String(255))
    # SHA-256 of the file bytes: re-uploading identical content (incl. demo data) is idempotent.
    content_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    rejected_rows: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow)

    events: Mapped[list["LogEvent"]] = relationship(
        back_populates="dataset", cascade="all, delete-orphan", passive_deletes=True
    )
    detections: Mapped[list["Detection"]] = relationship(
        back_populates="dataset", cascade="all, delete-orphan", passive_deletes=True
    )
    incidents: Mapped[list["Incident"]] = relationship(
        back_populates="dataset", cascade="all, delete-orphan", passive_deletes=True
    )
