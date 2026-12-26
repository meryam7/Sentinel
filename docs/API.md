# API

The complete, generated reference is at `/api/docs`, with the OpenAPI document at `/api/openapi.json`.

## Authentication

```bash
curl -X POST http://localhost:8080/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email": "you@example.com", "password": "..."}'
```

Send the returned `access_token` as `Authorization: Bearer <token>`. Browsers renew it with `POST /api/auth/refresh`, which needs the refresh cookie and an `X-Requested-With` header.

## Endpoints

`{org}` stands for `/api/orgs/{org_id}` and `{ws}` for `{org}/workspaces/{workspace_id}`. **A** marks endpoints for administrators.

| Method and path | Purpose |
|---|---|
| `POST /api/auth/register`, `login`, `refresh`, `logout`, `logout-all` | Account and session |
| `POST /api/auth/password/forgot`, `reset` | Send a verification code by e-mail, set a new password with it |
| `GET, PATCH /api/auth/me`, `POST /api/auth/me/password` | Profile, settings, password |
| `POST /api/orgs`, `GET {org}`, `PATCH {org}` **A** | Organizations and alert policy |
| `POST {org}/workspaces` **A**, `PATCH, DELETE {ws}` **A** | Workspaces |
| `GET {org}/members`, `PATCH, DELETE {org}/members/{id}` **A** | Members and roles |
| `GET, POST {org}/invitations` **A**, `DELETE {org}/invitations/{id}` **A**, `POST /api/invitations/{token}/accept` | Invitations |
| `GET {org}/audit` **A** | Audit log |
| `GET {org}/rules`, `GET {org}/rules/types` | Rules, and detector parameters with limits |
| `POST {org}/rules` **A**, `PATCH, DELETE {org}/rules/{id}` **A** | Change rules |
| `GET, POST {ws}/ingestions`, `GET {ws}/ingestions/{id}` | Upload a file, import reports. Optional form fields: `mapping` (JSON, see below) and `remember` |
| `POST {ws}/ingestions/preview` | Reads the columns of a file and suggests a field for each; stores nothing |
| `DELETE {ws}/ingestions/{id}` | Admin: delete an import, its events and unreviewed findings left without evidence; 409 while it is processed or its events are evidence in an incident |
| `GET {ws}/events`, `PATCH {ws}/events/{id}`, `GET {ws}/events/around/{id}` | Search, triage, context |
| `POST {ws}/detections/run` **A** | Apply current rules and model to stored events |
| `GET {ws}/findings`, `GET, PATCH {ws}/findings/{id}`, `GET {ws}/findings/{id}/events` | Review findings |
| `GET {ws}/models`, `/features`, `/benchmarks`, `/{id}/scores` | Models and scores |
| `POST {ws}/models/train` **A**, `POST {ws}/models/{id}/activate` **A**, `PATCH {ws}/models/{id}` **A** | Train, activate, set threshold |
| `GET, POST {ws}/incidents`, `GET, PATCH {ws}/incidents/{id}` | Incidents |
| `POST {ws}/incidents/{id}/notes`, `/evidence`; `DELETE .../findings/{id}`, `.../events/{id}` | Notes and evidence |
| `GET {ws}/incidents/{id}/report?format=pdf` or `json` | Export |
| `GET {ws}/overview?days=7` | Failed sign-ins per account, accounts signed in to after many failures, findings to review, sign-in trend, addresses, and a weekday and hour heatmap; `file_id` limits it to one import, `timezone` sets the heatmap's hours |
| `GET {ws}/overview/account?username=` | Addresses, hours and files behind one account's sign-ins |
| `GET {ws}/overview/files` | Imports with failed sign-ins and accounts affected |
| `GET {ws}/dashboard?days=7` | Dashboard figures; `days=0` covers all data |
| `GET {org}/notifications`, `POST .../{id}/read`, `POST .../read-all` | Notifications |
| `GET /api/health` | Health check |

Lists return `items`, `total`, `page` and `page_size`. Errors return `detail`.

| Status | Meaning |
|---|---|
| 401 | Not signed in, or the token expired |
| 403 | Needs an administrator |
| 404 | Missing, or belongs to another organization |
| 409 | Conflicts with the current state, such as a forbidden status change |
| 413, 415 | File too large, or type not accepted |
| 422 | Invalid input |
| 429 | Rate limit reached; see `Retry-After` |

## Incident status

```mermaid
stateDiagram-v2
  [*] --> new
  new --> investigating
  new --> confirmed
  new --> false_positive
  investigating --> confirmed
  investigating --> false_positive
  investigating --> resolved
  confirmed --> investigating
  confirmed --> resolved
  false_positive --> investigating
  resolved --> investigating
```

Moving to `resolved` or `false_positive` requires a `resolution` text. Findings and single events use the same five statuses but can change freely.

## Live updates

Connect to `/api/ws` and send `{"token": "<access token>", "org_id": "<id>"}` as the first message. After `{"type": "ready"}` the server sends messages such as:

```json
{"type": "findings", "workspace_id": "…", "data": {"count": 3}}
```

Types are `ingestion`, `findings`, `incidents`, `models`, `rescan` and `notifications`. Messages never contain log data. The server closes with 4401 when access is refused and 4408 when the token expires.

## Field mapping

`POST {ws}/ingestions/preview` takes the same `file` and `format` as an import. For CSV, Excel and JSON it returns the columns with sample values and a suggestion, plus `fields`, the list of fields the importer currently knows. For line-based logs it returns `{"structured": false}`: they have no columns to map.

Send the confirmed choice with the import as the form field `mapping`:

```json
{"columns": {"Employee Name": "username", "Event Date": "ts", "Badge": null}, "date_order": "day", "time_column": "Event Time"}
```

- A column set to `null` is not imported. Each field can be used once.
- `ts` is required, plus at least one of `username`, `action`, `src_ip`, `message` and `path`.
- `date_order` matters only when the dates can be read in two ways. `time_column` joins a separate time of day to the date.
- `remember=true` keeps the mapping for the organization.

An import without `mapping` behaves as before and relies on the known column names.
