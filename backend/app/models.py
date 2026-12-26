"""Relational model.

Every row that holds security data carries org_id and workspace_id, and every query filters on them.
"""
import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base

ROLES = ("admin", "analyst")
SEVERITIES = ("info", "low", "medium", "high", "critical")
STATUSES = ("new", "investigating", "confirmed", "false_positive", "resolved")


def now() -> datetime:
    return datetime.now(UTC)


def uid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


def fk(target: str, *, ondelete: str = "CASCADE", nullable: bool = False, index: bool = False):
    return mapped_column(
        UUID(as_uuid=True), ForeignKey(target, ondelete=ondelete), nullable=nullable, index=index
    )


def ts(nullable: bool = False, default=None):
    return mapped_column(DateTime(timezone=True), nullable=nullable, default=default)


def one_of(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = uid_pk()
    email: Mapped[str] = mapped_column(String(254), unique=True)
    full_name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Incremented on password change and "sign out everywhere": invalidates outstanding access tokens.
    token_version: Mapped[int] = mapped_column(Integer, default=0)
    settings: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = ts(default=now)


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[uuid.UUID] = uid_pk()
    name: Mapped[str] = mapped_column(String(120))
    settings: Mapped[dict] = mapped_column(JSONB, default=dict)
    incident_counter: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = ts(default=now)


class Membership(Base):
    __tablename__ = "memberships"
    __table_args__ = (
        UniqueConstraint("user_id", "org_id"),
        CheckConstraint(one_of("role", ROLES), name="ck_membership_role"),
    )
    id: Mapped[uuid.UUID] = uid_pk()
    user_id: Mapped[uuid.UUID] = fk("users.id")
    org_id: Mapped[uuid.UUID] = fk("organizations.id", index=True)
    role: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = ts(default=now)
    user: Mapped[User] = relationship()
    org: Mapped[Organization] = relationship()


class Workspace(Base):
    __tablename__ = "workspaces"
    __table_args__ = (UniqueConstraint("org_id", "name"),)
    id: Mapped[uuid.UUID] = uid_pk()
    org_id: Mapped[uuid.UUID] = fk("organizations.id")
    name: Mapped[str] = mapped_column(String(80))
    description: Mapped[str] = mapped_column(String(500), default="")
    created_at: Mapped[datetime] = ts(default=now)


class Invitation(Base):
    __tablename__ = "invitations"
    __table_args__ = (CheckConstraint(one_of("role", ROLES), name="ck_invitation_role"),)
    id: Mapped[uuid.UUID] = uid_pk()
    org_id: Mapped[uuid.UUID] = fk("organizations.id", index=True)
    email: Mapped[str] = mapped_column(String(254))
    role: Mapped[str] = mapped_column(String(20))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_by: Mapped[uuid.UUID | None] = fk("users.id", ondelete="SET NULL", nullable=True)
    expires_at: Mapped[datetime] = ts()
    accepted_at: Mapped[datetime | None] = ts(nullable=True)
    created_at: Mapped[datetime] = ts(default=now)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    id: Mapped[uuid.UUID] = uid_pk()
    user_id: Mapped[uuid.UUID] = fk("users.id", index=True)
    # All rotations of one login share a family. Reuse of a rotated token revokes the family.
    family_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime] = ts()
    revoked_at: Mapped[datetime | None] = ts(nullable=True)
    created_at: Mapped[datetime] = ts(default=now)


class PasswordReset(Base):
    """A code sent by e-mail. Only the newest unused one of a user is valid."""
    __tablename__ = "password_resets"
    id: Mapped[uuid.UUID] = uid_pk()
    user_id: Mapped[uuid.UUID] = fk("users.id", index=True)
    code_hash: Mapped[str] = mapped_column(String(64))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[datetime] = ts()
    used_at: Mapped[datetime | None] = ts(nullable=True)
    created_at: Mapped[datetime] = ts(default=now)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_org_created", "org_id", "created_at"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    org_id: Mapped[uuid.UUID | None] = fk("organizations.id", nullable=True)
    user_id: Mapped[uuid.UUID | None] = fk("users.id", ondelete="SET NULL", nullable=True)
    # Kept so that an entry stays readable after the account is deleted.
    actor_email: Mapped[str | None] = mapped_column(String(254))
    action: Mapped[str] = mapped_column(String(80))
    target_type: Mapped[str | None] = mapped_column(String(40))
    target_id: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[dict] = mapped_column(JSONB, default=dict)
    ip: Mapped[str | None] = mapped_column(String(45))
    created_at: Mapped[datetime] = ts(default=now)


class IngestionJob(Base):
    __tablename__ = "ingestion_jobs"
    __table_args__ = (Index("ix_ingestion_ws_created", "workspace_id", "created_at"),)
    id: Mapped[uuid.UUID] = uid_pk()
    org_id: Mapped[uuid.UUID] = fk("organizations.id")
    workspace_id: Mapped[uuid.UUID] = fk("workspaces.id")
    uploaded_by: Mapped[uuid.UUID | None] = fk("users.id", ondelete="SET NULL", nullable=True)
    filename: Mapped[str] = mapped_column(String(255))
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64))
    requested_format: Mapped[str] = mapped_column(String(20))
    detected_format: Mapped[str | None] = mapped_column(String(20))
    timezone: Mapped[str] = mapped_column(String(64), default="UTC")
    status: Mapped[str] = mapped_column(String(20), default="queued")
    total_records: Mapped[int] = mapped_column(Integer, default=0)
    accepted: Mapped[int] = mapped_column(Integer, default=0)
    duplicates: Mapped[int] = mapped_column(Integer, default=0)
    invalid: Mapped[int] = mapped_column(Integer, default=0)
    report: Mapped[dict] = mapped_column(JSONB, default=dict)
    error: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = ts(default=now)
    finished_at: Mapped[datetime | None] = ts(nullable=True)


class Event(Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("workspace_id", "fingerprint"),
        Index("ix_events_ws_ts", "workspace_id", "ts"),
        Index("ix_events_ws_ip_ts", "workspace_id", "src_ip", "ts"),
        Index("ix_events_ws_user_ts", "workspace_id", "username", "ts"),
        CheckConstraint(one_of("status", STATUSES), name="ck_event_status"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    org_id: Mapped[uuid.UUID] = fk("organizations.id")
    workspace_id: Mapped[uuid.UUID] = fk("workspaces.id")
    ingestion_id: Mapped[uuid.UUID | None] = fk(
        "ingestion_jobs.id", ondelete="SET NULL", nullable=True, index=True
    )
    ts: Mapped[datetime] = ts()
    category: Mapped[str] = mapped_column(String(20))  # authentication, web, firewall, application, system
    action: Mapped[str] = mapped_column(String(60))
    outcome: Mapped[str] = mapped_column(String(10), default="unknown")  # success, failure, unknown
    src_ip: Mapped[str | None] = mapped_column(String(45))
    dst_ip: Mapped[str | None] = mapped_column(String(45))
    dst_port: Mapped[int | None] = mapped_column(Integer)
    username: Mapped[str | None] = mapped_column(String(120))
    host: Mapped[str | None] = mapped_column(String(255))
    method: Mapped[str | None] = mapped_column(String(10))
    path: Mapped[str | None] = mapped_column(String(1024))
    status_code: Mapped[int | None] = mapped_column(Integer)
    bytes: Mapped[int | None] = mapped_column(BigInteger)
    user_agent: Mapped[str | None] = mapped_column(String(400))
    country: Mapped[str | None] = mapped_column(String(2))  # only when the log source supplies it
    session_seconds: Mapped[float | None] = mapped_column(Float)
    message: Mapped[str | None] = mapped_column(String(2000))
    fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20), default="new", server_default="new")


class DetectionRule(Base):
    __tablename__ = "detection_rules"
    __table_args__ = (
        UniqueConstraint("org_id", "name"),
        CheckConstraint(one_of("severity", SEVERITIES), name="ck_rule_severity"),
    )
    id: Mapped[uuid.UUID] = uid_pk()
    org_id: Mapped[uuid.UUID] = fk("organizations.id")
    type: Mapped[str] = mapped_column(String(40))
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(String(1000), default="")
    severity: Mapped[str] = mapped_column(String(10))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    params: Mapped[dict] = mapped_column(JSONB, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)


class MLModel(Base):
    __tablename__ = "ml_models"
    __table_args__ = (
        UniqueConstraint("workspace_id", "version"),
        Index(
            "uq_active_model", "workspace_id", unique=True, postgresql_where=text("status = 'active'")
        ),
    )
    id: Mapped[uuid.UUID] = uid_pk()
    org_id: Mapped[uuid.UUID] = fk("organizations.id")
    workspace_id: Mapped[uuid.UUID] = fk("workspaces.id")
    version: Mapped[int] = mapped_column(Integer)
    algorithm: Mapped[str] = mapped_column(String(40), default="isolation_forest")
    status: Mapped[str] = mapped_column(String(20), default="training")  # training, ready, active, failed
    params: Mapped[dict] = mapped_column(JSONB, default=dict)
    metrics: Mapped[dict] = mapped_column(JSONB, default=dict)
    threshold: Mapped[float | None] = mapped_column(Float)
    artifact: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    artifact_hmac: Mapped[str | None] = mapped_column(String(64))
    error: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[uuid.UUID | None] = fk("users.id", ondelete="SET NULL", nullable=True)
    created_at: Mapped[datetime] = ts(default=now)
    trained_at: Mapped[datetime | None] = ts(nullable=True)


class AnomalyScore(Base):
    __tablename__ = "anomaly_scores"
    __table_args__ = (
        UniqueConstraint("model_id", "src_ip", "window_start"),
        Index("ix_scores_ws_window", "workspace_id", "window_start"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    org_id: Mapped[uuid.UUID] = fk("organizations.id")
    workspace_id: Mapped[uuid.UUID] = fk("workspaces.id")
    model_id: Mapped[uuid.UUID] = fk("ml_models.id")
    src_ip: Mapped[str] = mapped_column(String(45))
    window_start: Mapped[datetime] = ts()
    score: Mapped[float] = mapped_column(Float)
    is_anomaly: Mapped[bool] = mapped_column(Boolean)
    lof_agrees: Mapped[bool] = mapped_column(Boolean, default=False)
    features: Mapped[dict] = mapped_column(JSONB, default=dict)


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        UniqueConstraint("org_id", "number"),
        Index("ix_incidents_ws_created", "workspace_id", "created_at"),
        CheckConstraint(one_of("severity", SEVERITIES), name="ck_incident_severity"),
        CheckConstraint(one_of("status", STATUSES), name="ck_incident_status"),
    )
    id: Mapped[uuid.UUID] = uid_pk()
    org_id: Mapped[uuid.UUID] = fk("organizations.id")
    workspace_id: Mapped[uuid.UUID] = fk("workspaces.id")
    number: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(20), default="new")
    assignee_id: Mapped[uuid.UUID | None] = fk("users.id", ondelete="SET NULL", nullable=True)
    created_by: Mapped[uuid.UUID | None] = fk("users.id", ondelete="SET NULL", nullable=True)
    resolution: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = ts(default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)
    resolved_at: Mapped[datetime | None] = ts(nullable=True)
    assignee: Mapped[User | None] = relationship(foreign_keys=[assignee_id])
    creator: Mapped[User | None] = relationship(foreign_keys=[created_by])


class Finding(Base):
    """Something a rule or a model flagged for review. Not a verdict."""

    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_ws_window", "workspace_id", "window_start"),
        Index("ix_findings_lookup", "workspace_id", "detector_key", "entity"),
        CheckConstraint(one_of("severity", SEVERITIES), name="ck_finding_severity"),
        CheckConstraint(one_of("status", STATUSES), name="ck_finding_status"),
    )
    id: Mapped[uuid.UUID] = uid_pk()
    org_id: Mapped[uuid.UUID] = fk("organizations.id")
    workspace_id: Mapped[uuid.UUID] = fk("workspaces.id")
    kind: Mapped[str] = mapped_column(String(10))  # rule, anomaly
    detector_key: Mapped[str] = mapped_column(String(64))  # rule id, or "ml"
    rule_id: Mapped[uuid.UUID | None] = fk("detection_rules.id", ondelete="SET NULL", nullable=True)
    model_id: Mapped[uuid.UUID | None] = fk("ml_models.id", ondelete="SET NULL", nullable=True)
    incident_id: Mapped[uuid.UUID | None] = fk(
        "incidents.id", ondelete="SET NULL", nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(String(2000), default="")
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(20), default="new")
    entity_type: Mapped[str] = mapped_column(String(20))  # src_ip, username, category
    entity: Mapped[str] = mapped_column(String(255))
    window_start: Mapped[datetime] = ts()
    window_end: Mapped[datetime] = ts()
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    score: Mapped[float | None] = mapped_column(Float)
    evidence: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = ts(default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, onupdate=now)


class IncidentNote(Base):
    __tablename__ = "incident_notes"
    id: Mapped[uuid.UUID] = uid_pk()
    incident_id: Mapped[uuid.UUID] = fk("incidents.id", index=True)
    author_id: Mapped[uuid.UUID | None] = fk("users.id", ondelete="SET NULL", nullable=True)
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = ts(default=now)
    author: Mapped[User | None] = relationship()


class IncidentEvent(Base):
    """An individual log event attached to an incident as evidence. Findings link via Finding.incident_id."""

    __tablename__ = "incident_events"
    incident_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), primary_key=True
    )
    event_id: Mapped[int] = mapped_column(
        BigInteger, ForeignKey("events.id", ondelete="CASCADE"), primary_key=True
    )
    added_by: Mapped[uuid.UUID | None] = fk("users.id", ondelete="SET NULL", nullable=True)
    added_at: Mapped[datetime] = ts(default=now)


class IncidentHistory(Base):
    __tablename__ = "incident_history"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    incident_id: Mapped[uuid.UUID] = fk("incidents.id", index=True)
    actor_id: Mapped[uuid.UUID | None] = fk("users.id", ondelete="SET NULL", nullable=True)
    field: Mapped[str] = mapped_column(String(40))
    old_value: Mapped[str | None] = mapped_column(Text)
    new_value: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = ts(default=now)
    actor: Mapped[User | None] = relationship()


class Notification(Base):
    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notifications_user", "user_id", "org_id", "created_at"),)
    id: Mapped[uuid.UUID] = uid_pk()
    org_id: Mapped[uuid.UUID] = fk("organizations.id")
    user_id: Mapped[uuid.UUID] = fk("users.id")
    kind: Mapped[str] = mapped_column(String(30))
    severity: Mapped[str] = mapped_column(String(10), default="info")
    title: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(String(1000), default="")
    link: Mapped[str | None] = mapped_column(String(300))
    read_at: Mapped[datetime | None] = ts(nullable=True)
    created_at: Mapped[datetime] = ts(default=now)
