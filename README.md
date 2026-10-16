# Staryan Robot Blackbox Platform

A local-first foundation for robot security observability and evidence management.

**Current status:** Early MVP foundation. The API supports telemetry-event storage and retrieval, plus contract-validated security-event ingestion and retrieval. Robot enrollment, device authentication, signed batch verification, broader IDS rules, incident workflows, and evidence verification are planned or incomplete; this is not a production-ready security system.

## Architecture and scope

The project is organized into:

- `apps/api` — FastAPI service, telemetry endpoints, SQLAlchemy persistence, and Alembic migrations.
- `apps/edge-agent` — initial Edge agent package scaffold.
- `apps/simulator` — isolated simulator scaffold.
- `apps/web` — Next.js landing page; not yet connected to the API.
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
docker compose up --build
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

The default database credentials are development placeholders. Do not reuse them in shared or production deployments. The current API has no completed robot-enrollment or device-authentication workflow; keep this development stack local and do not expose it to untrusted networks.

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

The API also requires a reachable PostgreSQL database configured through `DATABASE_URL` for local execution outside the Compose network. The web application currently renders a static landing page and does not consume the API.

## Current API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Basic API health response |
| `POST` | `/v1/telemetry/events` | Create a telemetry event |
| `GET` | `/v1/telemetry/events` | List telemetry events |
| `GET` | `/v1/telemetry/events/{event_id}` | Retrieve one telemetry event |
| `POST` | `/v1/security-events` | Validate and persist a contract-compliant security event |
| `GET` | `/v1/security-events/{event_id}` | Retrieve a stored security event by ID |

These endpoints are an early development interface, not a complete secured robot-ingestion protocol.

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
- Do not assume the current scaffold provides production-grade authentication, authorization, or evidence verification.

See `THREAT_MODEL.md`, `ARCHITECTURE.md`, `PLANS.md`, and `STATUS.md` for the threat model, intended architecture, implementation roadmap, and verified project status.
