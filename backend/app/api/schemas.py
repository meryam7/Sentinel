import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints

Severity = Literal["info", "low", "medium", "high", "critical"]
Status = Literal["new", "investigating", "confirmed", "false_positive", "resolved"]
Role = Literal["admin", "analyst"]


def text(max_length: int, min_length: int = 1):
    return Annotated[str, StringConstraints(strip_whitespace=True, min_length=min_length, max_length=max_length,
                                            pattern=r"^[^\x00]*$")]


Name = text(120)
Password = Annotated[str, Field(min_length=12, max_length=128)]


class In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class RegisterIn(In):
    email: EmailStr
    password: Password
    full_name: Name
    organization_name: Name | None = None
    invitation_token: str | None = Field(None, max_length=200)


class LoginIn(In):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class PasswordIn(In):
    current_password: str = Field(max_length=128)
    new_password: Password


class ForgotPasswordIn(In):
    email: EmailStr


class ResetPasswordIn(In):
    email: EmailStr
    code: str = Field(pattern=r"^[0-9]{6}$")
    new_password: Password


class UserSettings(In):
    theme: Literal["system", "light", "dark"] = "system"
    notify_min_severity: Severity = "low"
    timezone: Literal["local", "utc"] = "local"


class ProfileIn(In):
    full_name: Name | None = None
    settings: UserSettings | None = None


class UserOut(Out):
    id: uuid.UUID
    email: str
    full_name: str
    settings: dict


class WorkspaceOut(Out):
    id: uuid.UUID
    name: str
    description: str
    created_at: datetime


class MembershipOut(BaseModel):
    org_id: uuid.UUID
    org_name: str
    role: Role
    workspaces: list[WorkspaceOut]


class MeOut(BaseModel):
    user: UserOut
    memberships: list[MembershipOut]


class TokenOut(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"  # noqa: S105
    expires_at: datetime


class OrgSettings(In):
    alert_min_severity: Severity = "medium"
    alert_min_findings: int = Field(1, ge=1, le=1000)


class OrgIn(In):
    name: Name | None = None
    settings: OrgSettings | None = None


class OrgOut(BaseModel):
    id: uuid.UUID
    name: str
    settings: OrgSettings


class NewOrgIn(In):
    name: Name


class WorkspaceIn(In):
    name: text(80)
    description: text(500, 0) = ""


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    full_name: str
    role: Role
    joined_at: datetime


class RoleIn(In):
    role: Role


class InvitationIn(In):
    email: EmailStr
    role: Role = "analyst"


class InvitationOut(Out):
    id: uuid.UUID
    email: str
    role: Role
    expires_at: datetime
    accepted_at: datetime | None


class InvitationCreated(InvitationOut):
    token: str = Field(description="Shown once. Only its hash is stored.")


class AuditOut(Out):
    id: int
    actor_email: str | None
    action: str
    target_type: str | None
    target_id: str | None
    detail: dict
    ip: str | None
    created_at: datetime


class FieldMappingIn(In):
    """How the columns of an uploaded file relate to our own fields. None means the column is not imported."""

    columns: dict[str, str | None] = Field(max_length=200)
    date_order: Literal["day", "month"] | None = None
    time_column: str | None = Field(None, max_length=220)


class IngestionOut(Out):
    id: uuid.UUID
    filename: str
    size_bytes: int
    sha256: str
    requested_format: str
    detected_format: str | None
    timezone: str
    status: str
    total_records: int
    accepted: int
    duplicates: int
    invalid: int
    report: dict
    error: str | None
    created_at: datetime
    finished_at: datetime | None


class EventOut(Out):
    id: int
    ingestion_id: uuid.UUID | None
    ts: datetime
    category: str
    action: str
    outcome: str
    src_ip: str | None
    dst_ip: str | None
    dst_port: int | None
    username: str | None
    host: str | None
    method: str | None
    path: str | None
    status_code: int | None
    bytes: int | None
    user_agent: str | None
    country: str | None
    session_seconds: float | None
    message: str | None
    status: Status


class StatusIn(In):
    status: Status


class RuleIn(In):
    type: str = Field(max_length=40)
    name: Name
    description: text(1000, 0) = ""
    severity: Severity
    enabled: bool = True
    params: dict[str, Any] = {}


class RulePatch(In):
    name: Name | None = None
    description: text(1000, 0) | None = None
    severity: Severity | None = None
    enabled: bool | None = None
    params: dict[str, Any] | None = None


class RuleOut(Out):
    id: uuid.UUID
    type: str
    name: str
    description: str
    severity: Severity
    enabled: bool
    is_default: bool
    params: dict
    updated_at: datetime


class FindingOut(Out):
    id: uuid.UUID
    kind: Literal["rule", "anomaly"]
    rule_id: uuid.UUID | None
    model_id: uuid.UUID | None
    incident_id: uuid.UUID | None
    title: str
    description: str
    severity: Severity
    status: Status
    entity_type: str
    entity: str
    window_start: datetime
    window_end: datetime
    event_count: int
    score: float | None
    evidence: dict
    created_at: datetime


class TrainIn(In):
    window_minutes: Literal[15, 30, 60, 120, 240] = 60
    training_days: int = Field(30, ge=1, le=365)
    contamination: float = Field(0.02, ge=0.001, le=0.2)
    n_estimators: int = Field(200, ge=50, le=500)
    exclude_confirmed: bool = True
    activate: bool = False


class ModelPatch(In):
    threshold: float = Field(gt=0, lt=1)


class ModelOut(Out):
    id: uuid.UUID
    version: int
    algorithm: str
    status: str
    params: dict
    metrics: dict
    threshold: float | None
    error: str | None
    created_at: datetime
    trained_at: datetime | None
    triage: dict = {}


class ScoreOut(Out):
    id: int
    src_ip: str
    window_start: datetime
    score: float
    is_anomaly: bool
    lof_agrees: bool
    features: dict


class IncidentIn(In):
    title: text(200)
    description: text(10_000, 0) = ""
    severity: Severity
    assignee_id: uuid.UUID | None = None
    finding_ids: list[uuid.UUID] = Field([], max_length=100)
    event_ids: list[int] = Field([], max_length=500)


class IncidentPatch(In):
    title: text(200) | None = None
    description: text(10_000, 0) | None = None
    severity: Severity | None = None
    assignee_id: uuid.UUID | None = None
    status: Status | None = None
    resolution: text(10_000) | None = None


class NoteIn(In):
    body: text(10_000)


class EvidenceIn(In):
    finding_ids: list[uuid.UUID] = Field([], max_length=100)
    event_ids: list[int] = Field([], max_length=500)


class Person(Out):
    id: uuid.UUID
    full_name: str
    email: str


class IncidentOut(Out):
    id: uuid.UUID
    number: int
    title: str
    severity: Severity
    status: Status
    assignee: Person | None
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None


class NoteOut(Out):
    id: uuid.UUID
    author: Person | None
    body: str
    created_at: datetime


class HistoryOut(Out):
    id: int
    actor: Person | None
    field: str
    old_value: str | None
    new_value: str | None
    created_at: datetime


class IncidentDetail(IncidentOut):
    description: str
    resolution: str | None
    creator: Person | None
    allowed_statuses: list[Status]
    notes: list[NoteOut]
    history: list[HistoryOut]
    findings: list[FindingOut]
    events: list[EventOut]


class NotificationOut(Out):
    id: uuid.UUID
    kind: str
    severity: Severity
    title: str
    body: str
    link: str | None
    read_at: datetime | None
    created_at: datetime
