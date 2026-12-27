# Sentinel

Security log monitoring with rule-based detection and anomaly detection.

Sentinel imports server, authentication, application and firewall logs, normalizes them, and points analysts to the activity worth reviewing. Teams triage those findings, group them into incidents and export the result.

![Overview: which accounts failed to sign in, how often and from where](docs/images/overview.png)

![Dashboard](docs/images/dashboard.png)

**Scope.** Sentinel is defensive. It reads files you upload and never scans, probes or contacts other systems. It is a portfolio project, not a certified intrusion detection system. A finding is a reason to look, not proof of an attack.

## What it does

- **Import:** CSV, Excel (`.xlsx`), JSON, JSON Lines, common and combined access logs, sshd and syslog, netfilter and UFW, and plain application logs. Every import produces a report of stored, duplicate and rejected records.
- **Field mapping:** before a file with columns is imported, a window asks what each column means and suggests matches in several languages, so any company's export can be analyzed. Mappings can be remembered per organization.
- **Overview for managers:** which accounts failed to sign in, how often, from where, and whether someone then got in, in plain language. Imported files are listed with what they contributed, and administrators can delete them.
- **Rules:** seven detectors with thresholds that administrators can change, such as repeated failed logins, password spraying and abnormal request rates.
- **Anomaly model:** an Isolation Forest per workspace, with versions, adjustable thresholds, a comparison with LOF and DBSCAN, and an explanation for each flagged window.
- **Incidents:** assignment, notes, evidence, a controlled status workflow, full history, and PDF or JSON export.
- **Teams:** organizations, workspaces, administrator and analyst roles, invitations and an audit log.
- **Live interface:** WebSocket updates, notifications, comparison with the previous period, light and dark themes.

**Live demo:** https://sentinel-ejrp.onrender.com (free hosting: the first visit can take a minute)

## Run it with Docker

You need Docker with Compose, and about 3 GB of free disk space.

```bash
cp .env.example .env      # then set SECRET_KEY and POSTGRES_PASSWORD
docker compose up --build
```

Open http://localhost:8080 and create an account. The first account of an organization is its administrator.

## Run it without Docker

You need Python 3.12 and Node.js 22.22 or newer. Neither Redis nor Celery is required: with `REDIS_URL` empty, background work runs inside the API process.

```bash
cd backend
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env
```

Use your own PostgreSQL 14 or newer, or start the embedded one in a second terminal and copy the `DATABASE_URL` it prints into `backend/.env`:

```bash
python -m scripts.dev_postgres
```

Then start the API and, in another terminal, the interface:

```bash
python -m alembic upgrade head
python -m uvicorn app.main:app --port 8000
```

```bash
cd frontend
npm ci
npm run dev                          # http://localhost:5173
```

To use separate workers, set `REDIS_URL` and run `python -m celery -A app.tasks:celery_app worker -B`. On Windows, add `--pool solo` and leave out `-B`.

## Deploy it for free

[`Dockerfile`](Dockerfile) builds one container that serves the interface and the API, and [`render.yaml`](render.yaml) describes it for [Render](https://render.com). The database is a free [Neon](https://neon.com) PostgreSQL, because Render deletes its free databases after about a month.

1. In Neon, create a project in Frankfurt and copy its connection string with **connection pooling turned off**.
2. In Render, choose **New > Blueprint**, select this repository and paste the string as `DATABASE_URL`. The other secrets are generated.

Migrations run at each start. The free service sleeps after 15 minutes without visitors, and the next visit takes about a minute to wake it. Run a single instance: this mode has no Redis. Set `ALLOW_REGISTRATION` to `false` to accept invited people only.

## E-mail for forgotten passwords

"Forgot password?" on the sign-in page sends a 6-digit code over HTTPS, because Render's free plan blocks SMTP. Two services with a free plan are supported:

- **[Resend](https://resend.com):** set `RESEND_API_KEY`. To write to every user, also verify a domain you own in Resend and set `MAIL_FROM` to an address on it. Without a domain, Resend delivers only to the address of your own Resend account.
- **[Brevo](https://www.brevo.com):** needs no domain. Confirm a sender address under **Senders**, then set `BREVO_API_KEY` and set `MAIL_FROM` to that address.

Without either, the page says that password reset is not set up. In development the code is written to the API log instead.

## Load the demonstration data

With the application running:

```bash
cd backend
python -m scripts.seed_demo --url http://localhost:8080   # port 8000 without Docker
```

This registers `demo@example.com`, prints a generated password, imports [samples/](samples/README.md) and trains a model. It uses only the public API, so every finding comes from the real pipeline.

## Tests

```bash
cd backend
TEST_DATABASE_URL=postgresql://user:password@localhost:5432/sentinel_test python -m pytest
cd ../frontend && npm test
```

The database named in `TEST_DATABASE_URL` is dropped and recreated. The backend suite runs against real PostgreSQL and covers tenant isolation, roles, token rotation, upload limits, every parser and rule, and the model lifecycle.

## Documentation

| Document | Contents |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | Components, data flow, design decisions |
| [Data model](docs/ERD.md) | Entity relationship diagram |
| [Machine learning](docs/ML.md) | Features, training, evaluation, results, reproduction |
| [Security](docs/SECURITY.md) | Controls, threat model, known limits |
| [API](docs/API.md) | Endpoints, authentication, WebSocket |
| [Roadmap](docs/ROADMAP.md) | Phases and what is not included |

Interactive API documentation is served at `/api/docs`.

## Stack

React 19, TypeScript, Vite, Tailwind CSS, Recharts and React Flow. FastAPI, SQLAlchemy, PostgreSQL, Redis and Celery. pandas and scikit-learn. All dependencies are free and open source, and no external service is contacted, except Resend or Brevo when password reset e-mails are set up.
