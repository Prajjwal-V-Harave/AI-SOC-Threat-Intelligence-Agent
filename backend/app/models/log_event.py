from datetime import datetime

from sqlalchemy import JSON, Enum, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.enums import LogType, Outcome
from app.database.base import Base
from app.database.types import UTCDateTime


class LogEvent(Base):
    """A normalised log record. `id` is the evidence ID cited by detections."""

    __tablename__ = "log_events"
    __table_args__ = (
        Index("ix_log_events_dataset_ts", "dataset_id", "timestamp"),
        Index("ix_log_events_dataset_src", "dataset_id", "src_ip"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dataset_id: Mapped[int] = mapped_column(ForeignKey("datasets.id", ondelete="CASCADE"))
    row_number: Mapped[int] = mapped_column(Integer)  # 1-based row in the source file
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime)
    log_type: Mapped[LogType] = mapped_column(
        Enum(LogType, native_enum=False, length=20, values_callable=lambda e: [m.value for m in e])
    )
    src_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(20), nullable=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    host: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[Outcome] = mapped_column(
        Enum(Outcome, native_enum=False, length=20, values_callable=lambda e: [m.value for m in e]),
        default=Outcome.OTHER,
    )
    bytes_sent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    bytes_received: Mapped[int | None] = mapped_column(Integer, nullable=True)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # original record, untrusted

    dataset: Mapped["Dataset"] = relationship(back_populates="events")
