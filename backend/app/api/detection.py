import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import case, or_, select
from sqlalchemy.exc import IntegrityError

from app.api.deps import Admin, Member, Page, WsMember, like, paginate
from app.api.schemas import EventOut, FindingOut, RuleIn, RuleOut, RulePatch, Severity, Status, StatusIn
from app.detection.rules import RULE_TYPES, SEVERITY_ORDER, validate_params
from app.models import DetectionRule, Event, Finding
from app.services.realtime import publish

rules_router = APIRouter(prefix="/orgs/{org_id}/rules", tags=["Detection rules"])
router = APIRouter(prefix="/orgs/{org_id}/workspaces/{workspace_id}/findings", tags=["Findings"])


@rules_router.get("/types")
def rule_types(ctx: Member) -> list[dict]:
    """Available detectors with their parameters, limits and defaults."""
    return [{"key": t.key, "name": t.name, "description": t.description, "severity": t.severity,
             "params": {k: p.spec() for k, p in t.params.items()}} for t in RULE_TYPES.values()]


@rules_router.get("")
def rules(ctx: Member) -> list[RuleOut]:
    rows = ctx.db.scalars(select(DetectionRule).where(DetectionRule.org_id == ctx.org_id)
                          .order_by(DetectionRule.is_default.desc(), DetectionRule.name))
    return [RuleOut.model_validate(r) for r in rows]


def _params(rule_type: str, params: dict) -> dict:
    if rule_type not in RULE_TYPES:
        raise HTTPException(422, "Unknown rule type.")
    try:
        return validate_params(rule_type, params)
    except ValueError as exc:
        raise HTTPException(422, f"{exc}.") from exc


def _commit(ctx) -> None:
    try:
        ctx.db.commit()
    except IntegrityError as exc:
        ctx.db.rollback()
        raise HTTPException(409, "A rule with this name already exists.") from exc


def _rule(ctx, rule_id: uuid.UUID) -> DetectionRule:
    row = ctx.db.scalar(select(DetectionRule).where(DetectionRule.id == rule_id, DetectionRule.org_id == ctx.org_id))
    if row is None:
        raise HTTPException(404, "Not found.")
    return row


@rules_router.post("", status_code=201)
def create_rule(body: RuleIn, ctx: Admin) -> RuleOut:
    params = _params(body.type, body.params)
    rule = DetectionRule(id=uuid.uuid4(), org_id=ctx.org_id, **(body.model_dump() | {"params": params}))
    ctx.db.add(rule)
    ctx.audit("rule.created", "rule", rule.id, **(body.model_dump() | {"params": params}))
    _commit(ctx)
    return RuleOut.model_validate(rule)


@rules_router.patch("/{rule_id}")
def change_rule(rule_id: uuid.UUID, body: RulePatch, ctx: Admin) -> RuleOut:
    """Changes apply to new imports. Run detection again to apply them to stored events."""
    rule = _rule(ctx, rule_id)
    changes = body.model_dump(exclude_none=True)
    if "params" in changes:
        changes["params"] = _params(rule.type, rule.params | changes["params"])
    before = {k: getattr(rule, k) for k in changes}
    for key, value in changes.items():
        setattr(rule, key, value)
    ctx.audit("rule.updated", "rule", rule.id, name=rule.name, old=before, new=changes)
    _commit(ctx)
    return RuleOut.model_validate(rule)


@rules_router.delete("/{rule_id}", status_code=204)
def delete_rule(rule_id: uuid.UUID, ctx: Admin) -> None:
    rule = _rule(ctx, rule_id)
    if rule.is_default:
        raise HTTPException(409, "Built-in rules can be disabled but not deleted.")
    ctx.audit("rule.deleted", "rule", rule.id, name=rule.name)
    ctx.db.delete(rule)
    ctx.db.commit()


SEVERITY_RANK = case({s: i for i, s in enumerate(SEVERITY_ORDER)}, value=Finding.severity)


@router.get("")
def findings(ctx: WsMember, page: int = Query(1, ge=1, le=10_000), page_size: int = Query(25, ge=1, le=100),
             kind: Literal["rule", "anomaly"] | None = None, severity: Severity | None = None,
             status: Status | None = None, start: datetime | None = None, end: datetime | None = None,
             q: str | None = Query(None, max_length=200),
             sort: Literal["newest", "severity"] = "newest") -> Page[FindingOut]:
    query = select(Finding).where(Finding.workspace_id == ctx.workspace_id)
    for column, value in ((Finding.kind, kind), (Finding.severity, severity), (Finding.status, status)):
        if value is not None:
            query = query.where(column == value)
    if start:
        query = query.where(Finding.window_end >= start)
    if end:
        query = query.where(Finding.window_start <= end)
    if q and (term := q.replace("\x00", "").strip()):
        query = query.where(or_(Finding.title.ilike(like(term)), Finding.entity.ilike(like(term))))
    order = (Finding.window_start.desc(), Finding.id)
    if sort == "severity":
        order = (SEVERITY_RANK.desc(), *order)
    return paginate(ctx.db, query, page, page_size, order, FindingOut.model_validate)


@router.get("/{finding_id}")
def finding(finding_id: uuid.UUID, ctx: WsMember) -> FindingOut:
    return FindingOut.model_validate(ctx.get(Finding, finding_id))


@router.get("/{finding_id}/events")
def finding_events(finding_id: uuid.UUID, ctx: WsMember) -> list[EventOut]:
    """Up to 100 of the events behind a finding."""
    ids = ctx.get(Finding, finding_id).evidence.get("event_ids", [])
    rows = ctx.db.scalars(select(Event).where(Event.workspace_id == ctx.workspace_id, Event.id.in_(ids))
                          .order_by(Event.ts))
    return [EventOut.model_validate(r) for r in rows]


@router.patch("/{finding_id}")
def triage(finding_id: uuid.UUID, body: StatusIn, ctx: WsMember) -> FindingOut:
    row = ctx.get(Finding, finding_id, lock=True)
    if row.status != body.status:
        ctx.audit("finding.status_changed", "finding", row.id, old=row.status, new=body.status)
        row.status = body.status
    ctx.db.commit()
    publish(ctx.org_id, "findings", ctx.workspace_id)
    return FindingOut.model_validate(row)
