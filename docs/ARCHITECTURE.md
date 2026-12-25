# Architecture

```mermaid
flowchart LR
  browser["Browser<br/>React"] -->|"HTTPS, WebSocket"| web["nginx<br/>static files, proxy"]
  web --> api["FastAPI"]
  api --> db[("PostgreSQL")]
  api -->|"queue task"| redis[("Redis")]
  redis --> worker["Celery worker"]
  api --> uploads[/"Upload volume"/]
  uploads --> worker
  worker --> db
  worker -->|"publish change"| redis
  redis -->|"subscribe"| api
```

## From file to finding

```mermaid
flowchart TD
  upload["Upload: size, extension and content checks"] --> map["Field mapping: company columns to our field names"]
  map --> parse["Detect format, parse, normalize to UTC, redact secrets"]
  parse --> dedupe["Fingerprint and insert, ignoring duplicates"]
  dedupe --> rules["Rules over the affected period plus lookback"]
  dedupe --> model["Active model scores each address and window"]
  rules --> findings["Findings: insert new, extend existing"]
  model --> findings
  findings --> alert["One notification per import"]
  findings --> triage["Analyst triage and incidents"]
  triage -->|"confirmed windows are left out"| train["Next training run"]
  train --> model
```

## Code map

| Path | Responsibility |
|---|---|
| `backend/app/api` | Routes, request and response schemas, tenant and role checks (`deps.py`) |
| `backend/app/ingestion` | `parsers.py` reads formats, `excel.py` reads workbooks, `mapping.py` translates company columns, `normalize.py` builds events, `service.py` stores them |
| `backend/app/detection` | `rules.py` holds pure detector functions, `engine.py` runs and stores them |
| `backend/app/ml` | `features.py` and `pipeline.py` have no database access, `service.py` connects them |
| `backend/app/services` | Incidents, audit, notifications, reports, realtime |
| `backend/app/tasks.py` | Celery tasks and the single-process alternative |
| `frontend/src` | `pages`, shared `components`, and `lib` for the API client, session and live updates |

## Decisions

**Two run modes, one code path.** Without `REDIS_URL`, tasks run in one background thread, and pub/sub and rate limits stay in memory. That makes local setup simple. Use Redis as soon as there is more than one API process.

**Detection is repeatable.** Running it again extends the finding that already covers an activity and never changes a triage status. A PostgreSQL advisory lock per workspace stops parallel imports from creating the same finding twice.

**Incoming data adapts to the application.** Field mapping renames columns and normalizes dates and results before `from_mapping`, so storage, rules and models are the same for every company. The list of fields comes from `ALIASES` in `normalize.py`: a field added there appears in the mapping window. The mapping used is kept in the import report, and saved mappings are kept in the organization's settings, so no table changed.

**Duplicates.** Many logs have one-second timestamps, where identical lines are usually separate events. Such lines are numbered within a file, so importing the file again adds nothing while a burst of equal requests is still counted. Records with a source id or a sub-second timestamp are treated as duplicates when they repeat. If two *different* files overlap partially, identical one-second lines at the edge can be miscounted.

**The dashboard period ends at the newest event.** Imported logs are often days old; ending at the current time would show an empty page.

**Models are stored in PostgreSQL.** The API and the workers need no shared model directory, and deleting a workspace deletes its models. Each artifact is signed because loading a joblib file can execute code.

**WebSocket messages are hints.** They say what changed, and the browser then fetches it through the normal, authorized API.

## Limits

Detection loads the affected period into memory. The default cap of 250,000 records per file suits a small team. Much larger volumes would need partitioned event tables and incremental aggregates.
