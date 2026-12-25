export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const STATUSES = ["new", "investigating", "confirmed", "false_positive", "resolved"] as const;
export type Status = (typeof STATUSES)[number];
export type Role = "admin" | "analyst";
export const CATEGORIES = ["authentication", "web", "firewall", "application", "system"] as const;

export interface Page<T> { items: T[]; total: number; page: number; page_size: number }
export interface UserSettings { theme: "system" | "light" | "dark"; notify_min_severity: Severity; timezone: "local" | "utc" }
export interface User { id: string; email: string; full_name: string; settings: UserSettings }
export interface Workspace { id: string; name: string; description: string; created_at: string }
export interface Membership { org_id: string; org_name: string; role: Role; workspaces: Workspace[] }
export interface Me { user: User; memberships: Membership[] }
export interface Person { id: string; full_name: string; email: string }
export interface Member { user_id: string; email: string; full_name: string; role: Role; joined_at: string }
export interface Invitation { id: string; email: string; role: Role; expires_at: string }
export interface OrgSettings { alert_min_severity: Severity; alert_min_findings: number }
export interface Org { id: string; name: string; settings: OrgSettings }

export interface LogEvent {
  id: number; ts: string; category: string; action: string; outcome: "success" | "failure" | "unknown";
  src_ip: string | null; dst_ip: string | null; dst_port: number | null; username: string | null; host: string | null;
  method: string | null; path: string | null; status_code: number | null; bytes: number | null;
  user_agent: string | null; country: string | null; session_seconds: number | null; message: string | null;
  status: Status; ingestion_id: string | null;
}
export interface Reason { feature: string; label: string; value: number; typical: number; deviation: number }
export interface Finding {
  id: string; kind: "rule" | "anomaly"; rule_id: string | null; model_id: string | null; incident_id: string | null;
  title: string; description: string; severity: Severity; status: Status; entity_type: string; entity: string;
  window_start: string; window_end: string; event_count: number; score: number | null;
  evidence: { reasons?: Reason[]; threshold?: number; lof_agrees?: boolean; model_version?: number } & Record<string, unknown>;
  created_at: string;
}
export interface Ingestion {
  id: string; filename: string; size_bytes: number; sha256: string; requested_format: string;
  detected_format: string | null; timezone: string; status: "queued" | "processing" | "detecting" | "completed" | "failed";
  total_records: number; accepted: number; duplicates: number; invalid: number; error: string | null;
  created_at: string; finished_at: string | null;
  report: {
    categories?: Record<string, number>; outcomes?: Record<string, number>; invalid_reasons?: Record<string, number>;
    error_samples?: { line: number; reason: string }[]; without_source_ip?: number; truncated?: boolean;
    mapping?: { columns: Record<string, string> };
    first_event?: string | null; last_event?: string | null; seconds?: number;
    detection?: { findings: number; by_severity: Partial<Record<Severity, number>>; from_rules?: number; from_model?: number };
  };
}
export interface MappingField { name: string; label: string; help: string; required: boolean; any_of: boolean; strict: boolean }
export interface MappingColumn {
  name: string; samples: string[]; sensitive: boolean; empty: boolean; checks: Record<string, number>;
  date_order: "day" | "month" | "ambiguous" | null; date_only: boolean; time_only: boolean;
  suggestion: { field: string; source: "saved" | "name" | "similar" | "values" } | null;
}
export interface MappingPreview {
  structured: true; format: string; rows_sampled: number; columns: MappingColumn[]; fields: MappingField[];
  saved: boolean; date_order: "day" | "month" | null; time_column: string | null;
}
export interface FieldMapping { columns: Record<string, string | null>; date_order: "day" | "month" | null; time_column: string | null }
export interface ParamSpec {
  label: string; default: number | string; min: number | null; max: number | null; options: string[]; help: string;
}
export interface RuleType { key: string; name: string; description: string; severity: Severity; params: Record<string, ParamSpec> }
export interface Rule {
  id: string; type: string; name: string; description: string; severity: Severity; enabled: boolean;
  is_default: boolean; params: Record<string, number | string>; updated_at: string;
}
export interface ModelMetrics {
  windows?: number; train_windows?: number; holdout_windows?: number; excluded_windows?: number;
  train_flagged_ratio?: number; holdout_flagged_ratio?: number; train_range?: string[]; holdout_range?: string[];
  histogram?: { from: number; to: number; train: number; holdout: number }[];
  lof?: { agreement: number | null }; dbscan?: { agreement: number | null; clusters: number; noise_ratio: number };
  library?: string;
}
export interface Model {
  id: string; version: number; algorithm: string; status: "training" | "ready" | "active" | "failed";
  params: { window_minutes: number; training_days: number; contamination: number; n_estimators: number };
  metrics: ModelMetrics; threshold: number | null; error: string | null; created_at: string; trained_at: string | null;
  triage: { findings: number; confirmed: number; false_positive: number; reviewed_precision: number | null };
}
export interface Score {
  id: number; src_ip: string; window_start: string; score: number; is_anomaly: boolean; lof_agrees: boolean;
  features: Record<string, number>;
}
export interface Benchmark {
  id: string; title: string; dataset: string; caveat: string; test_rows: number; positives: number; threshold: string;
  models: { name: string; precision: number; recall: number; f1: number; roc_auc: number; average_precision: number; validation_f1?: number }[];
}
export interface Incident {
  id: string; number: number; title: string; severity: Severity; status: Status; assignee: Person | null;
  created_at: string; updated_at: string; resolved_at: string | null;
}
export interface IncidentDetail extends Incident {
  description: string; resolution: string | null; creator: Person | null; allowed_statuses: Status[];
  notes: { id: string; author: Person | null; body: string; created_at: string }[];
  history: { id: number; actor: Person | null; field: string; old_value: string | null; new_value: string | null; created_at: string }[];
  findings: Finding[]; events: LogEvent[];
}
export interface Notification {
  id: string; kind: string; severity: Severity; title: string; body: string; link: string | null;
  read_at: string | null; created_at: string;
}
export interface AuditEntry {
  id: number; actor_email: string | null; action: string; target_type: string | null; target_id: string | null;
  detail: Record<string, unknown>; ip: string | null; created_at: string;
}
export interface Totals { events: number; failed_logins: number; source_addresses: number; findings: number; anomalies: number }
export interface TrendPoint {
  ts: string; events: number; failed_logins: number; authentication: number; web: number; firewall: number; other: number;
}
export type Dashboard = { empty: true; ingestions: number } | {
  empty: false; ingestions: number; invalid_records: number;
  range: { start: string; end: string; first_event: string; last_event: string; bucket_minutes: number };
  totals: Totals & { open_incidents: number };
  previous: (Totals & { start: string; end: string; complete: boolean }) | null;
  trend: TrendPoint[]; previous_trend: TrendPoint[];
  severity: { severity: Severity; count: number }[];
  top_sources: { src_ip: string; events: number; failed_logins: number; failures: number; findings: number; last_seen: string }[];
  recent_incidents: Incident[];
  model: (Model["triage"] & {
    id: string; version: number; threshold: number; trained_at: string; windows_scored: number;
    windows_flagged: number; highest_score: number | null;
  }) | null;
};

export interface AccountFailures {
  username: string; failed: number; succeeded: number; addresses: number; last_failure: string;
  top_address: string | null; top_address_failed: number;
  entered_after_failures: { src_ip: string; ts: string; failures: number } | null;
}
export interface HeatCell { weekday: number; hour: number; failed: number }
export interface Overview {
  range: { start: string | null; end: string | null }; events: number; attempts: number; failed: number;
  failed_without_account: number; accounts_failed: number; accounts_entered: number; accounts: AccountFailures[];
  to_review: number; findings: Finding[]; open_incidents: number; previous_failed: number | null;
  files: number; files_failed: number; severity: { severity: Severity; count: number }[];
  trend: { bucket_minutes: number; points: { ts: string; failed: number; succeeded: number }[] };
  heatmap: HeatCell[]; sources: { src_ip: string; failed: number; accounts: number }[];
}
export interface AccountDetail {
  username: string; failed: number; succeeded: number; first_failure: string | null; last_failure: string | null;
  addresses: { src_ip: string | null; failed: number; succeeded: number; first: string; last: string }[];
  busiest_hours: { ts: string; failed: number }[]; files: { id: string; filename: string; failed: number }[];
}
export interface FileRow {
  id: string; filename: string; size_bytes: number; status: Ingestion["status"]; error: string | null;
  uploaded_by: string | null; created_at: string; total_records: number; accepted: number; duplicates: number;
  invalid: number; failed_logins: number; accounts_failed: number; first_event: string | null; last_event: string | null;
}
