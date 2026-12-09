from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.enums import AnalysisMode, IncidentStatus, Severity


class DetectionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    dataset_id: int
    incident_id: int | None
    rule_id: str
    rule_name: str
    category: str
    severity: Severity
    base_severity: Severity
    src_ip: str | None
    username: str | None
    window_start: datetime
    window_end: datetime
    event_count: int
    threshold: dict
    observed: dict
    reasoning: str
    severity_calculation: list[dict]
    evidence_event_ids: list[int]
    mitre_hints: list[str]
    created_at: datetime


class NoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    author: str
    note: str
    created_at: datetime


class StatusHistoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    from_status: IncidentStatus | None
    to_status: IncidentStatus
    changed_at: datetime


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    incident_id: int
    format: str
    generated_at: datetime


class IncidentSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    public_id: str
    dataset_id: int
    source_ip: str | None
    category: str
    severity: Severity
    description: str
    status: IncidentStatus
    analysis_mode: AnalysisMode | None
    detection_count: int = 0
    created_at: datetime
    updated_at: datetime


class IncidentDetail(IncidentSummary):
    analysis: dict | None
    retrieved_sources: list | None
    recommended_response: str | None
    detections: list[DetectionOut]
    notes: list[NoteOut]
    status_history: list[StatusHistoryOut]
    reports: list[ReportOut]


class IncidentPage(BaseModel):
    items: list[IncidentSummary]
    total: int
    page: int
    page_size: int
    pages: int


class StatusUpdate(BaseModel):
    status: IncidentStatus


class NoteCreate(BaseModel):
    note: str = Field(min_length=1, max_length=4000)
    author: str = Field("analyst", min_length=1, max_length=64)


class ChatMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=4000)


class ChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=1000)
    history: list[ChatMessage] = Field(default_factory=list, max_length=20)


class ChatResponse(BaseModel):
    answer: str
    mode: AnalysisMode
    note: str | None = None


class DetectionRunOut(BaseModel):
    dataset_id: int
    events_scanned: int
    new_detections: int
    existing_detections: int
    new_incidents: int
    updated_incidents: int


class DetectionPage(BaseModel):
    items: list[DetectionOut]
    total: int
    page: int
    page_size: int
    pages: int
