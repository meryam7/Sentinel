import logging
import time
import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db import session_scope
from app.detection.engine import run_rules, severity_counts
from app.ingestion.mapping import Adapter
from app.ingestion.normalize import Fingerprinter
from app.ingestion.parsers import FileError, detect_format, parse_file, validate_content
from app.ml import service as ml
from app.models import Event, IngestionJob
from app.services.notifications import alert_on_findings
from app.services.realtime import publish

log = logging.getLogger(__name__)
BATCH = 1000
MAX_ERROR_SAMPLES = 50


def upload_path(job_id: uuid.UUID) -> Path:
    """The stored name comes from the job id only; the client's file name never reaches the file system."""
    return get_settings().upload_dir / f"{job_id}.upload"


def process(job_id: uuid.UUID) -> None:
    path = upload_path(job_id)
    with session_scope() as db:
        job = db.get(IngestionJob, job_id, with_for_update=True)
        if job is None or job.status != "queued":
            return  # Celery may deliver a task twice
        job.status = "processing"
        org_id, workspace_id = job.org_id, job.workspace_id
    publish(org_id, "ingestion", workspace_id, id=job_id, status="processing")
    try:
        with session_scope() as db:
            job = db.get(IngestionJob, job_id)
            span = import_events(db, job, path)
            job.status = "detecting"
        publish(org_id, "ingestion", workspace_id, id=job_id, status="detecting")
        with session_scope() as db:
            job = db.get(IngestionJob, job_id)
            detection = detect(db, org_id, workspace_id, *span) if span else {"findings": 0, "by_severity": {}}
            job.report = {**job.report, "detection": detection}
            job.status, job.finished_at = "completed", datetime.now(UTC)
        publish(org_id, "ingestion", workspace_id, id=job_id, status="completed")
    except FileError as exc:
        _fail(job_id, str(exc))
    except Exception:
        log.exception("Ingestion %s failed", job_id)
        _fail(job_id, "Processing failed because of an internal error.")
    finally:
        path.unlink(missing_ok=True)


def _fail(job_id: uuid.UUID, reason: str) -> None:
    with session_scope() as db:
        job = db.get(IngestionJob, job_id)
        job.status, job.error, job.finished_at = "failed", reason[:500], datetime.now(UTC)
        target = job.org_id, job.workspace_id
    publish(target[0], "ingestion", target[1], id=job_id, status="failed")


def import_events(db: Session, job: IngestionJob, path: Path) -> tuple[datetime, datetime] | None:
    """Stores the events and fills in the report. Returns the time span of newly stored events."""
    settings, began = get_settings(), time.monotonic()
    validate_content(path)
    # The mapping was checked against the file at upload, together with the format it was made for.
    mapping = (job.report or {}).get("mapping")
    if mapping:
        fmt = job.detected_format
    else:
        fmt = job.requested_format if job.requested_format != "auto" else detect_format(path)
    job.detected_format = fmt
    fingerprint = Fingerprinter()
    reasons, categories, outcomes, errors = Counter(), Counter(), Counter(), []
    total = accepted = duplicates = without_ip = 0
    truncated = False
    span: list[datetime] = []
    batch: list[dict] = []

    def flush() -> None:
        nonlocal accepted, duplicates
        if not batch:
            return
        # A statement cannot insert the same key twice, so drop repeats inside the batch first.
        unique = {row["fingerprint"]: row for row in batch}
        stored = db.execute(insert(Event).values(list(unique.values())).on_conflict_do_nothing(
            index_elements=["workspace_id", "fingerprint"]).returning(Event.fingerprint)).scalars().all()
        for key in stored:
            row = unique[key]
            categories[row["category"]] += 1
            outcomes[row["outcome"]] += 1
            span[:] = [min([row["ts"], *span[:1]]), max([row["ts"], *span[1:]])]
        accepted += len(stored)
        duplicates += len(batch) - len(stored)
        batch.clear()

    now = datetime.now(UTC)
    for number, event, reason in parse_file(path, fmt, ZoneInfo(job.timezone), now, settings.max_line_length,
                                            Adapter(mapping) if mapping else None):
        if total >= settings.max_records_per_file:
            truncated = True
            break
        total += 1
        if event is None:
            reasons[reason] += 1
            if len(errors) < MAX_ERROR_SAMPLES:
                errors.append({"line": number, "reason": reason})
            continue
        without_ip += event.src_ip is None
        batch.append(event.row() | {"org_id": job.org_id, "workspace_id": job.workspace_id, "ingestion_id": job.id,
                                    "fingerprint": fingerprint(event)})
        if len(batch) >= BATCH:
            flush()
    flush()

    job.total_records, job.accepted, job.duplicates = total, accepted, duplicates
    job.invalid = sum(reasons.values())
    job.report = {
        "categories": dict(categories), "outcomes": dict(outcomes), "invalid_reasons": dict(reasons),
        # Line numbers and reasons only: copying rejected lines here could leak secrets we could not parse.
        "error_samples": errors, "without_source_ip": without_ip, "truncated": truncated,
        "first_event": span[0].isoformat() if span else None, "last_event": span[1].isoformat() if span else None,
        "seconds": round(time.monotonic() - began, 2),
    } | ({"mapping": mapping} if mapping else {})
    if total and job.invalid == total:
        raise FileError(f"No record could be read as '{fmt}'. Most common reason: {reasons.most_common(1)[0][0]}.")
    return (span[0], span[1]) if span else None


def detect(db: Session, org_id, workspace_id, start: datetime, end: datetime, *, rules: bool = True) -> dict:
    """Runs the rules and the active model, then alerts once for everything that is new."""
    findings = run_rules(db, org_id, workspace_id, start, end) if rules else []
    by_rules = len(findings)
    model = ml.active_model(db, workspace_id)
    if model:
        findings += ml.score_range(db, model, start, end)
    notified = alert_on_findings(db, org_id, workspace_id, findings)
    db.commit()
    if findings:
        publish(org_id, "findings", workspace_id, count=len(findings))
    if notified:
        publish(org_id, "notifications")
    return {"findings": len(findings), "by_severity": severity_counts(findings), "from_rules": by_rules,
            "from_model": len(findings) - by_rules, "model_version": model.version if model else None}
