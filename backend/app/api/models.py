import json
import uuid
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.api.deps import Page, WsAdmin, WsMember, paginate
from app.api.schemas import ModelOut, ModelPatch, ScoreOut, TrainIn
from app.core.ratelimit import hit
from app.ml import service as ml
from app.ml.features import FEATURES
from app.models import AnomalyScore, MLModel
from app.tasks import enqueue, rescan, train

router = APIRouter(prefix="/orgs/{org_id}/workspaces/{workspace_id}/models", tags=["Machine learning"])
BENCHMARKS = Path(__file__).resolve().parents[2] / "ml_reports"


def _out(ctx, model: MLModel) -> ModelOut:
    out = ModelOut.model_validate(model)
    out.triage = ml.triage_metrics(ctx.db, model)
    return out


@router.get("")
def models(ctx: WsMember) -> list[ModelOut]:
    rows = ctx.db.scalars(select(MLModel).where(MLModel.workspace_id == ctx.workspace_id)
                          .order_by(MLModel.version.desc()).limit(50)).all()
    return [_out(ctx, m) for m in rows]


@router.get("/features")
def features(ctx: WsMember) -> dict[str, str]:
    return FEATURES


@router.get("/benchmarks")
def benchmarks(ctx: WsMember) -> list[dict]:
    """Offline evaluations on labeled data, produced by the scripts in backend/scripts."""
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(BENCHMARKS.glob("*.json"))]


@router.post("/train", status_code=202)
def start_training(body: TrainIn, ctx: WsAdmin) -> ModelOut:
    """Trains a new version in the background. The first version is activated automatically."""
    hit("train", str(ctx.org_id), 10, 3600)
    if ctx.db.scalar(select(MLModel.id).where(MLModel.workspace_id == ctx.workspace_id, MLModel.status == "training")):
        raise HTTPException(409, "A model is already being trained in this workspace.")
    model = MLModel(id=uuid.uuid4(), org_id=ctx.org_id, workspace_id=ctx.workspace_id, created_by=ctx.user.id,
                    version=ml.next_version(ctx.db, ctx.workspace_id), params=body.model_dump(exclude={"activate"}))
    ctx.db.add(model)
    ctx.audit("model.training_started", "model", model.id, version=model.version, **model.params)
    try:
        ctx.db.commit()
    except IntegrityError as exc:
        ctx.db.rollback()
        raise HTTPException(409, "A model is already being trained in this workspace.") from exc
    enqueue(train, str(model.id), body.activate)
    return _out(ctx, model)


def _trained(ctx, model_id: uuid.UUID) -> MLModel:
    model = ctx.get(MLModel, model_id, lock=True)
    if model.status not in ("ready", "active"):
        raise HTTPException(409, "This model is not trained.")
    return model


@router.post("/{model_id}/activate")
def activate(model_id: uuid.UUID, ctx: WsAdmin) -> ModelOut:
    model = _trained(ctx, model_id)
    ml.activate(ctx.db, model)
    ctx.audit("model.activated", "model", model.id, version=model.version)
    ctx.db.commit()
    enqueue(rescan, str(ctx.org_id), str(ctx.workspace_id), False)
    return _out(ctx, model)


@router.patch("/{model_id}")
def change_threshold(model_id: uuid.UUID, body: ModelPatch, ctx: WsAdmin) -> ModelOut:
    """Changes the score at which a window is flagged. Existing findings and their triage are kept."""
    model = _trained(ctx, model_id)
    ctx.audit("model.threshold_changed", "model", model.id, version=model.version, old=model.threshold,
              new=body.threshold)
    model.threshold = body.threshold
    ctx.db.commit()
    if model.status == "active":
        enqueue(rescan, str(ctx.org_id), str(ctx.workspace_id), False)
    return _out(ctx, model)


@router.get("/{model_id}/scores")
def scores(model_id: uuid.UUID, ctx: WsMember, page: int = Query(1, ge=1, le=10_000),
           page_size: int = Query(25, ge=1, le=100), only_anomalies: bool = False,
           sort: Literal["score", "newest"] = "score") -> Page[ScoreOut]:
    ctx.get(MLModel, model_id)
    query = select(AnomalyScore).where(AnomalyScore.model_id == model_id,
                                       AnomalyScore.workspace_id == ctx.workspace_id)
    if only_anomalies:
        query = query.where(AnomalyScore.is_anomaly)
    order = (AnomalyScore.score.desc(), AnomalyScore.id) if sort == "score" else (
        AnomalyScore.window_start.desc(), AnomalyScore.id)
    return paginate(ctx.db, query, page, page_size, order, ScoreOut.model_validate)
