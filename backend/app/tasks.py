"""Background work. Runs in Celery when Redis is configured, otherwise in a thread of the API process."""
import logging
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

from celery import Celery
from sqlalchemy import select, update

from app.core.config import get_settings
from app.db import session_scope
from app.detection.engine import event_range
from app.ingestion import service as ingestion
from app.ml import service as ml
from app.ml.pipeline import NotEnoughData
from app.models import IngestionJob, MLModel
from app.services.realtime import publish

log = logging.getLogger(__name__)
settings = get_settings()

celery_app = Celery("sentinel", broker=settings.redis_url or "memory://")
celery_app.conf.update(
    task_serializer="json", accept_content=["json"], task_ignore_result=True, task_acks_late=True,
    worker_prefetch_multiplier=1, task_time_limit=1800, broker_connection_retry_on_startup=True, timezone="UTC",
    beat_schedule={"stale-jobs": {"task": "sentinel.recover", "schedule": 600.0}},
)
# One worker keeps the single-process mode predictable and avoids starving API requests.
_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sentinel-task")


@celery_app.task(name="sentinel.ingest")
def ingest(job_id: str) -> None:
    ingestion.process(uuid.UUID(job_id))


@celery_app.task(name="sentinel.train")
def train(model_id: str, activate: bool) -> None:
    mid = uuid.UUID(model_id)
    with session_scope() as db:
        model = db.get(MLModel, mid)
        if model is None or model.status != "training":
            return
        org_id, workspace_id = model.org_id, model.workspace_id
    status = "failed"
    try:
        with session_scope() as db:
            model = db.get(MLModel, mid)
            ml.train_model(db, model)
            if activate or ml.active_model(db, workspace_id) is None:
                ml.activate(db, model)
            status = model.status
        if status == "active":
            rescan(str(org_id), str(workspace_id), rules=False)
    except NotEnoughData as exc:
        _fail_model(mid, str(exc))
    except Exception:
        log.exception("Training %s failed", mid)
        _fail_model(mid, "Training failed because of an internal error.")
    publish(org_id, "models", workspace_id, id=mid, status=status)


def _fail_model(model_id: uuid.UUID, reason: str) -> None:
    with session_scope() as db:
        # A failure while rescanning must not discard a model that trained correctly.
        db.execute(update(MLModel).where(MLModel.id == model_id, MLModel.status == "training")
                   .values(status="failed", error=reason[:500]))


@celery_app.task(name="sentinel.rescan")
def rescan(org_id: str, workspace_id: str, rules: bool = True) -> None:
    """Applies the current rules and model to everything already stored."""
    oid, wid = uuid.UUID(org_id), uuid.UUID(workspace_id)
    with session_scope() as db:
        first, last = event_range(db, wid)
        result = ingestion.detect(db, oid, wid, first, last, rules=rules) if first else {"findings": 0}
    publish(oid, "rescan", wid, **result)


@celery_app.task(name="sentinel.recover")
def recover(grace_minutes: int = 60) -> None:
    """Marks work that a crashed worker left behind as failed, so it does not appear to run forever."""
    cutoff = datetime.now(UTC) - timedelta(minutes=grace_minutes)
    with session_scope() as db:
        stale = db.scalars(select(IngestionJob).where(
            IngestionJob.status.in_(["queued", "processing", "detecting"]), IngestionJob.created_at < cutoff)).all()
        for job in stale:
            job.status, job.finished_at = "failed", datetime.now(UTC)
            job.error = "Processing was interrupted. Upload the file again; stored events are not duplicated."
            ingestion.upload_path(job.id).unlink(missing_ok=True)
        db.execute(update(MLModel).where(MLModel.status == "training", MLModel.created_at < cutoff)
                   .values(status="failed", error="Training was interrupted."))


def _logged(fn, *args) -> None:
    try:
        fn(*args)
    except Exception:
        log.exception("Background task %s failed", fn.__name__)


def enqueue(task, *args) -> None:
    if settings.redis_url:
        task.delay(*args)
    else:
        _executor.submit(_logged, task.run, *args)
