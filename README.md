# Staryan Robot Blackbox Platform

A local-first foundation for robot security observability and evidence management.

**Copyright © 2026 Staryan project contributors. All rights reserved.**

This repository is publicly accessible for viewing and evaluation only. No permission is granted to copy, modify, distribute, sublicense, or use this software to create derivative works without prior written permission from the relevant copyright holder.

**Current status:** Functioning local MVP with login, robot enrollment-token workflows, Edge Agent enrollment and heartbeat, real host system-health collection, SQLite offline queuing, security-event ingestion, four deterministic detection rules, incident and trace views, and evidence export and verification. Latest checks: 75 API tests and 22 Edge Agent tests passed; API and Edge Agent Ruff checks, web lint, and the web production build passed. Complete end-to-end security acceptance, ordered multi-event recovery, physical robot validation, long-duration stability, and production readiness remain unverified.

## Architecture and scope

The project is organized into:

- `apps/api` — FastAPI service, telemetry and security-event ingestion, persistence, detection rules, incident/evidence APIs, and Alembic migrations.
- `apps/edge-agent` — Edge Agent enrollment, signed requests, host system-health collection, persistent SQLite queue, event sequencing, and upload/recovery workflows.
- `apps/simulator` — simulator scenarios for safety violations, unknown network destinations, critical process stops, abnormal command frequency, and normal operation; simulated provenance must remain explicit.
- `apps/web` — Next.js application with login, dashboard, robot/enrollment-token workflows, event and incident views, and evidence export and verification routes. Broader authorization and end-to-end acceptance remain incomplete.
- `packages/contracts` — shared event contract/schema.
- `docs`, `infra`, and `tests` — design decisions, infrastructure notes, and tests.

The intended workflow is **SEE → RECORD → DETECT → TRACE → PROVE**. The MVP is designed for observability and evidence collection, not automatic robot control or enforcement.

## Prerequisites

- Git
- Python 3.12 or newer
- Node.js LTS and npm
- Docker Desktop or Docker Engine with Docker Compose v2

Check your environment in PowerShell:

```powershell
git --version
python --version
node --version
npm --version
docker --version
docker compose version
```

## Local development

### Option A: Run the stack with Docker Compose

From the repository root:

```powershell
Copy-Item .env.example .env
docker compose config
docker compose up --build -d
docker compose exec api alembic upgrade head
```

The local Compose configuration binds services to loopback interfaces.

- Web landing page: http://localhost:3100
- API health: http://localhost:18010/health
- API documentation: http://localhost:18010/docs

To stop the stack:

```powershell
docker compose down
```

This preserves the named PostgreSQL data volume. **Do not use `docker compose down -v` unless you intentionally want to remove persistent volumes.**

The Compose stack requires a unique `POSTGRES_PASSWORD`, a matching `DATABASE_URL`, and an `AUTH_SECRET` configured in your local `.env` file. Start from `.env.example` and replace all placeholders before starting the services. Never commit `.env` or reuse development credentials in shared deployments. This stack is intended for local development and must not be exposed to untrusted networks. Broader authorization, revocation, and production security acceptance remain incomplete.

### Option B: Install Python and web dependencies locally

Create separate Python virtual environments:

```powershell
py -3.12 -m venv apps/api/.venv
& "apps/api/.venv/Scripts/python.exe" -m pip install --upgrade pip
& "apps/api/.venv/Scripts/python.exe" -m pip install -e "apps/api[dev]"

py -3.12 -m venv apps/edge-agent/.venv
& "apps/edge-agent/.venv/Scripts/python.exe" -m pip install --upgrade pip
& "apps/edge-agent/.venv/Scripts/python.exe" -m pip install -e "apps/edge-agent[dev]"

Push-Location apps/web
npm ci
Pop-Location
```

The API also requires a reachable PostgreSQL database configured through `DATABASE_URL` for local execution outside the Compose network. The web application includes dashboard, authentication, robot/enrollment-token, event, incident, and evidence workflows.

## Current API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Basic API health response |
| `POST` | `/v1/telemetry/events` | Create a telemetry event |
| `GET` | `/v1/telemetry/events` | List telemetry events |
| `GET` | `/v1/telemetry/events/{event_id}` | Retrieve one telemetry event |
| `POST` | `/v1/security-events` | Validate and persist a contract-compliant security event |
| `GET` | `/v1/security-events/{event_id}` | Retrieve a stored security event by ID |

These endpoints cover only part of the API surface. Do not treat passing ingestion tests as proof that replay protection, sequence enforcement, authorization, and duplicate-free delivery under every failure condition have been fully accepted.

## Validation

Run the API and Edge tests:

```powershell
& "apps/api/.venv/Scripts/python.exe" -m pytest apps/api/tests
& "apps/edge-agent/.venv/Scripts/python.exe" -m pytest apps/edge-agent/tests
```

Run the web checks:

```powershell
Push-Location apps/web
npm run lint
npx tsc --noEmit
npm run build
Pop-Location
```

Run checks in the environment where you intend to develop. Record observed results in `STATUS.md`; do not mark checks as passed unless they were actually run.

## Security and data handling

- Keep `.env`, credentials, private keys, and deployment secrets out of version control.
- Commit `.env.example` only when it contains safe placeholders.
- Keep the simulator isolated and preserve simulated-data provenance.
- Treat collected host telemetry as untrusted input.
- Do not describe evidence as tamper-proof; the intended property is tamper-evidence with documented trust assumptions.
- Do not assume the implemented authentication, authorization, or evidence-integrity features provide production-grade security or prove event authenticity.

See `THREAT_MODEL.md`, `ARCHITECTURE.md`, `PLANS.md`, and `STATUS.md` for the threat model, intended architecture, implementation roadmap, and verified project status.


---

## Client Installation (Windows)

### 1. Prerequisites

Install Docker Desktop on Windows 10/11 and configure it to use Linux containers. Start Docker Desktop before continuing.

### 2. Extract the project

Extract the supplied ZIP to a permanent folder, for example:

`C:\Staryan\staryan-robot-blackbox`

Open PowerShell in that folder, where the project's Docker Compose configuration is located.

### 3. Configure environment variables

Inspect the supplied environment template and the Compose configuration to determine which variables are required. If `.env.example` exists, copy it:

```powershell
Copy-Item .env.example .env
```

Edit `.env` and configure the required values and strong, unique secrets for this installation. Never share `.env` publicly.

### 4. Build and start the services

Run these commands from the project root:

```powershell
docker compose config --quiet
if ($LASTEXITCODE -ne 0) { throw "Compose configuration is invalid." }

docker compose up --build -d
if ($LASTEXITCODE -ne 0) { throw "Services failed to start." }

docker compose ps
```

Wait for PostgreSQL to become healthy. Apply migrations using the API service:

```powershell
docker compose exec api alembic upgrade head
if ($LASTEXITCODE -ne 0) { throw "Database migrations failed." }
```

### 5. Open Staryan

The default local endpoints are:

| Component | Address |
|---|---|
| Web application | http://localhost:3100 |
| API health | http://127.0.0.1:18010/health |
| API documentation | http://127.0.0.1:18010/docs |

If a port conflicts with another application, adjust the Compose configuration and use the resulting configured port.

### 6. Administrator account

For a fresh database, use the documented `POST /v1/auth/bootstrap` endpoint to create the initial administrator, following the request schema shown at `/docs`. Bootstrap is for initial setup and will not create another administrator if users already exist.

If the supplied database contains existing users, use the appropriate existing administrator credentials instead.

### 7. Existing records and database backup

The source-code ZIP does not include data stored in Docker's PostgreSQL volume. To transfer existing robots, users, events, alerts, incidents, and other records, the database must also be transferred as a separate database dump and restored into the client's database.

Back up important data before restoring. Do not overwrite an existing database without confirming the intended target.

Keep database dumps, environment files, private keys, and Edge Agent identity files secure. Do not publish them in a source-code archive.

### 8. Stop and restart

Stop services without deleting the database volume:

```powershell
docker compose down
```

Start them again:

```powershell
docker compose up -d
```

Do not use `docker compose down -v` for routine shutdown; it can delete the persistent database volume.

### 9. Troubleshooting

Check service status:

```powershell
docker compose ps
```

Inspect recent logs:

```powershell
docker compose logs --tail 100 db api web
```

Resolve startup, configuration, or migration errors before using the application.

Staryan provides security observability and evidence for human investigation. It must not automatically control, stop, block, or isolate robots.
