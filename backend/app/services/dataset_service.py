"""Read-side operations for datasets and events."""
import math
from datetime import datetime, timezone
from typing import Literal

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.enums import Outcome
from app.core.exceptions import NotFoundError
from app.models import Dataset, LogEvent
from app.schemas.logs import DatasetOut

_SEARCH_COLUMNS = (
    LogEvent.src_ip, LogEvent.dst_ip, LogEvent.username, LogEvent.host,
    LogEvent.event_type, LogEvent.protocol, LogEvent.message,
)


def _time_ranges(db: Session, ids: list[int]) -> dict[int, tuple[datetime, datetime]]:
    if not ids:
        return {}
    rows = db.execute(
        select(LogEvent.dataset_id, func.min(LogEvent.timestamp), func.max(LogEvent.timestamp))
        .where(LogEvent.dataset_id.in_(ids))
        .group_by(LogEvent.dataset_id)
    ).all()
    out = {}
    for ds_id, lo, hi in rows:
        # aggregate results bypass the TypeDecorator on some backends: make tz-aware explicitly
        out[ds_id] = tuple(d if d.tzinfo else d.replace(tzinfo=timezone.utc) for d in (lo, hi))
    return out


def dataset_out(db: Session, ds: Dataset) -> DatasetOut:
    return dataset_outs(db, [ds])[0]


def dataset_outs(db: Session, datasets: list[Dataset]) -> list[DatasetOut]:
    ranges = _time_ranges(db, [d.id for d in datasets])
    result = []
    for d in datasets:
        out = DatasetOut.model_validate(d)
        if d.id in ranges:
            out.first_event_at, out.last_event_at = ranges[d.id]
        result.append(out)
    return result


def list_datasets(db: Session) -> list[DatasetOut]:
    datasets = list(db.scalars(select(Dataset).order_by(Dataset.created_at.desc(), Dataset.id.desc())))
    return dataset_outs(db, datasets)


def get_dataset_or_404(db: Session, dataset_id: int) -> Dataset:
    ds = db.get(Dataset, dataset_id)
    if ds is None:
        raise NotFoundError("Dataset not found.")
    return ds


def delete_dataset(db: Session, dataset_id: int) -> None:
    ds = get_dataset_or_404(db, dataset_id)
    db.delete(ds)  # events/detections/incidents removed by FK ON DELETE CASCADE
    db.commit()


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def query_events(
    db: Session,
    dataset_id: int,
    *,
    q: str | None = None,
    outcome: Outcome | None = None,
    src_ip: str | None = None,
    username: str | None = None,
    event_type: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    order: Literal["asc", "desc"] = "asc",
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[LogEvent], int]:
    get_dataset_or_404(db, dataset_id)
    stmt = select(LogEvent).where(LogEvent.dataset_id == dataset_id)
    if q:
        pattern = f"%{_escape_like(q.strip())}%"
        stmt = stmt.where(or_(*[c.ilike(pattern, escape="\\") for c in _SEARCH_COLUMNS]))
    if outcome:
        stmt = stmt.where(LogEvent.outcome == outcome)
    if src_ip:
        stmt = stmt.where(LogEvent.src_ip == src_ip)
    if username:
        stmt = stmt.where(LogEvent.username == username)
    if event_type:
        stmt = stmt.where(LogEvent.event_type == event_type)
    if start:
        stmt = stmt.where(LogEvent.timestamp >= _utc(start))
    if end:
        stmt = stmt.where(LogEvent.timestamp <= _utc(end))

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    ordering = (
        (LogEvent.timestamp.asc(), LogEvent.id.asc())
        if order == "asc"
        else (LogEvent.timestamp.desc(), LogEvent.id.desc())
    )
    items = list(db.scalars(stmt.order_by(*ordering).limit(page_size).offset((page - 1) * page_size)))
    return items, total


def get_event_or_404(db: Session, dataset_id: int, event_id: int) -> LogEvent:
    ev = db.scalar(select(LogEvent).where(LogEvent.id == event_id, LogEvent.dataset_id == dataset_id))
    if ev is None:
        raise NotFoundError("Event not found.")
    return ev


def pages_for(total: int, page_size: int) -> int:
    return max(1, math.ceil(total / page_size))


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
