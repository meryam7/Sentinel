# Data model

```mermaid
erDiagram
  users ||--o{ memberships : has
  organizations ||--o{ memberships : has
  organizations ||--o{ workspaces : contains
  organizations ||--o{ invitations : issues
  organizations ||--o{ detection_rules : configures
  organizations ||--o{ audit_logs : records
  users ||--o{ refresh_tokens : holds
  users ||--o{ notifications : receives
  workspaces ||--o{ ingestion_jobs : receives
  workspaces ||--o{ events : stores
  workspaces ||--o{ ml_models : trains
  workspaces ||--o{ findings : collects
  workspaces ||--o{ incidents : tracks
  ingestion_jobs ||--o{ events : produces
  ml_models ||--o{ anomaly_scores : computes
  detection_rules |o--o{ findings : raises
  ml_models |o--o{ findings : raises
  incidents |o--o{ findings : groups
  incidents ||--o{ incident_events : cites
  events ||--o{ incident_events : "cited by"
  incidents ||--o{ incident_notes : has
  incidents ||--o{ incident_history : logs
  users ||--o{ password_resets : requests

  password_resets { uuid id PK
    uuid user_id FK
    string code_hash
    int attempts
    timestamptz expires_at }
  users { uuid id PK
    string email UK
    string password_hash
    int token_version
    jsonb settings }
  memberships { uuid id PK
    uuid user_id FK
    uuid org_id FK
    string role "admin or analyst" }
  organizations { uuid id PK
    string name
    jsonb settings
    int incident_counter }
  workspaces { uuid id PK
    uuid org_id FK
    string name "unique per organization" }
  ingestion_jobs { uuid id PK
    string status
    string sha256
    int accepted
    int duplicates
    int invalid
    jsonb report }
  events { bigint id PK
    timestamptz ts
    string category
    string action
    string outcome
    string src_ip
    string username
    string fingerprint "unique per workspace"
    string status }
  detection_rules { uuid id PK
    string type
    string severity
    bool enabled
    jsonb params }
  ml_models { uuid id PK
    int version "unique per workspace"
    string status "one active per workspace"
    float threshold
    jsonb metrics
    bytea artifact
    string artifact_hmac }
  anomaly_scores { bigint id PK
    string src_ip
    timestamptz window_start
    float score
    bool is_anomaly
    jsonb features }
  findings { uuid id PK
    string kind "rule or anomaly"
    string severity
    string status
    string entity
    timestamptz window_start
    timestamptz window_end
    jsonb evidence }
  incidents { uuid id PK
    int number "unique per organization"
    string severity
    string status
    uuid assignee_id FK
    text resolution }
```

Every table that holds security data has both `org_id` and `workspace_id`. Notes, history and attached events are reached only through their incident.

Main indexes: events by workspace with time, address and account; findings by workspace with period and with detector and entity; scores by workspace and window. A partial unique index allows only one active model per workspace.

The schema is defined in `backend/app/models.py`. CI checks that the Alembic migrations match it.
