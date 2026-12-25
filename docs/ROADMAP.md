# Implementation roadmap

Written before the code; the status column records what has been delivered.

| Phase | Scope | Status |
|---|---|---|
| 0 | Architecture, data model, threat model | Done |
| 1 | Registration, login, refresh rotation, organizations, workspaces, roles, invitations, audit trail | Done |
| 2 | Upload limits, format detection, parsers, normalization, de-duplication, ingestion report | Done |
| 3 | Seven rule types, per-organization thresholds, idempotent findings | Done |
| 4 | Feature windows, Isolation Forest, LOF and DBSCAN comparison, versioning, thresholds, supervised benchmark | Done |
| 5 | Incidents: state machine, assignment, notes, evidence, history, PDF/JSON export | Done |
| 6 | Manager overview with file management, dashboard, historical comparison, WebSocket updates, notifications, black and white light and dark themes | Done |
| 7 | Unit and integration tests against real PostgreSQL, CI | Done |
| 8 | Docker images, Compose stack, manual setup, documentation | Done |

## Not included

- Live collectors or agents. Data enters by file upload only; Sentinel never scans or connects to monitored hosts.
- Outbound e-mail. Invitations produce a one-time link that an administrator shares.
- Password reset by e-mail, MFA and SSO.
- Data retention jobs and table partitioning, which would be needed for very large event volumes.
