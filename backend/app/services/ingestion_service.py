"""Orchestrates: validate -> hash/dedupe -> parse -> detect type -> normalise -> persist."""
import hashlib
import json
import logging
from dataclasses import dataclass, field

from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.exceptions import AppError, BadRequestError
from app.ingestion.log_type_detector import resolve_log_type
from app.ingestion.normalizer import RecordError, normalise_record
from app.ingestion.parsers import Rejection, parse_text
from app.ingestion.validators import sanitize_name, validate_upload
from app.models import Dataset, LogEvent

logger = logging.getLogger("app.ingestion")

MAX_REJECTION_SAMPLES = 10
INSERT_CHUNK = 5000


@dataclass
class IngestResult:
    dataset: Dataset
    created: bool
    accepted_rows: int
    rejected_rows: int
    rejection_samples: list[Rejection] = field(default_factory=list)
    message: str = ""


def ingest_file(
    db: Session,
    settings: Settings,
    *,
    filename: str | None,
    content_type: str | None,
    data: bytes,
    log_type_hint: str = "auto",
    name: str | None = None,
    is_demo: bool = False,
) -> IngestResult:
    upload = validate_upload(filename, content_type, data, settings.max_upload_bytes)

    content_hash = hashlib.sha256(data).hexdigest()
    existing = db.scalar(select(Dataset).where(Dataset.content_hash == content_hash))
    if existing is not None:
        return _existing_result(existing)

    records, rejections = parse_text(upload.text, upload.kind, settings.max_rows)
    if not records:
        raise BadRequestError("No usable records found in the file.", _details(rejections))

    log_type = resolve_log_type(log_type_hint, [r.data for r in records])

    rows: list[dict] = []
    for rec in records:
        try:
            values = normalise_record(rec.data, log_type)
        except RecordError as exc:
            rejections.append(Rejection(rec.row_number, str(exc)))
            continue
        values["row_number"] = rec.row_number
        rows.append(values)
    rejections.sort(key=lambda r: r.row_number)

    if not rows:
        raise BadRequestError(
            f"All {len(rejections)} records were rejected; nothing was imported.", _details(rejections)
        )

    dataset = Dataset(
        name=sanitize_name(name, upload.filename.rsplit(".", 1)[0]),
        log_type=log_type,
        source_filename=upload.filename,
        content_hash=content_hash,
        is_demo=is_demo,
        event_count=len(rows),
        rejected_rows=len(rejections),
    )
    try:
        db.add(dataset)
        db.flush()
        for i in range(0, len(rows), INSERT_CHUNK):
            chunk = [{**r, "dataset_id": dataset.id} for r in rows[i : i + INSERT_CHUNK]]
            db.execute(insert(LogEvent), chunk)
        db.commit()
    except IntegrityError:
        # Concurrent upload of identical content won the race: return that dataset instead.
        db.rollback()
        existing = db.scalar(select(Dataset).where(Dataset.content_hash == content_hash))
        if existing is None:
            raise AppError("Could not store the dataset.") from None
        return _existing_result(existing)
    except Exception:
        db.rollback()
        logger.exception("Failed to persist dataset")
        raise AppError("Could not store the dataset.") from None

    logger.info(
        "Ingested dataset id=%s type=%s accepted=%d rejected=%d demo=%s",
        dataset.id, log_type.value, len(rows), len(rejections), is_demo,
    )
    return IngestResult(
        dataset=dataset,
        created=True,
        accepted_rows=len(rows),
        rejected_rows=len(rejections),
        rejection_samples=rejections[:MAX_REJECTION_SAMPLES],
        message=f"Imported {len(rows)} events"
        + (f"; rejected {len(rejections)} invalid rows." if rejections else "."),
    )


def _existing_result(ds: Dataset) -> IngestResult:
    return IngestResult(
        dataset=ds, created=False, accepted_rows=ds.event_count, rejected_rows=ds.rejected_rows,
        message="This exact file was already imported; returning the existing dataset.",
    )


def _details(rejections: list[Rejection]) -> list[dict]:
    return [{"row": r.row_number, "reason": r.reason} for r in rejections[:MAX_REJECTION_SAMPLES]]


def load_demo_datasets(db: Session, settings: Settings) -> list[IngestResult]:
    """Import the bundled sample datasets. Idempotent via the content hash."""
    manifest_path = settings.sample_logs_dir / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        logger.error("Sample data manifest missing or invalid: %s", manifest_path)
        raise AppError("Bundled sample data is missing.") from None

    results: list[IngestResult] = []
    for entry in manifest["datasets"]:
        path = settings.sample_logs_dir / entry["file"]
        try:
            data = path.read_bytes()
        except OSError:
            logger.error("Sample data file missing: %s", path)
            raise AppError("Bundled sample data is missing.") from None
        results.append(
            ingest_file(
                db, settings, filename=entry["file"], content_type=None, data=data,
                log_type_hint=entry["log_type"], name=entry["name"], is_demo=True,
            )
        )
    return results
