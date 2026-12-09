from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.core.enums import LogType, Outcome


class DatasetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    log_type: LogType
    source_filename: str
    is_demo: bool
    event_count: int
    rejected_rows: int
    created_at: datetime
    first_event_at: datetime | None = None
    last_event_at: datetime | None = None


class RejectionSample(BaseModel):
    row: int
    reason: str


class UploadResponse(BaseModel):
    dataset: DatasetOut
    created: bool
    accepted_rows: int
    rejected_rows: int
    rejection_samples: list[RejectionSample]
    message: str


class DemoResponse(BaseModel):
    datasets: list[UploadResponse]
    created_count: int
    existing_count: int


class LogEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    dataset_id: int
    row_number: int
    timestamp: datetime
    log_type: LogType
    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol: str | None
    username: str | None
    host: str | None
    event_type: str | None
    outcome: Outcome
    bytes_sent: int | None
    bytes_received: int | None
    message: str | None
    raw: dict | None


class EventPage(BaseModel):
    items: list[LogEventOut]
    total: int
    page: int
    page_size: int
    pages: int
