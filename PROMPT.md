# Staryan Robot Blackbox Platform — Product Baseline

**Version:** V0.1 · **Status:** Initial baseline · **Owner:** Project maintainers

## Product definition
Implementation status: This document defines the intended V0.1 product baseline. It is not a claim that every capability described here exists today. The current implementation status, verified behavior, and outstanding work are tracked in STATUS.md; architecture documentation distinguishes implemented components from planned capabilities.

**Core workflow:** SEE → RECORD → DETECT → TRACE → PROVE.

## Goals
1. Establish robot and Edge identity using one-time enrollment.
2. Collect real host/system telemetry where supported.
3. Normalize real and simulated observations using a versioned `SecurityEvent` contract.
4. Preserve events in SQLite WAL during outages and recover in sequence.
5. Sign batches with Edge-held Ed25519 keys; verify on the platform.
6. Validate authorization, tenant scope, signatures, sequence, provenance, and idempotency.
7. Provide deterministic, explainable IDS rules, alerts, incidents, and investigation timelines.
8. Export tamper-evident evidence packages with hashes, manifests, and a verification CLI.
9. Clearly distinguish REAL, SIMULATED, UNAVAILABLE, and UNVERIFIED capabilities.
10. Provide a private-deployment web UI backed by the actual API.

## V0.1 scope
- Organization/site/robot/Edge identity and one-time bootstrap enrollment.
- Local Ed25519 key generation; private keys never leave Edge.
- Heartbeats, pluggable collectors, initial system-health/network telemetry.
- SQLite WAL queue, signed batches, API signature verification, sequence checks, idempotent ingestion.
- PostgreSQL persistence via SQLAlchemy 2 and Alembic.
- Deterministic IDS and alert lifecycle.
- Incident records, chronological timeline, evidence export and verification.
- Isolated simulator, real API-backed Next.js console, Docker Compose.
- Unit, integration, security-property, and end-to-end tests.

Initial detection rules: Edge offline; collector unhealthy; unknown remote destination; critical process stopped; abnormal event frequency. ROS 2/DDS and CAN rules may initially use simulated events until an appropriate environment is available.

## Explicit non-goals
No automatic robot blocking/movement control/emergency stop/network isolation; no remote shell or arbitrary command execution; no exploit development or active production scanning; no custom PCB; no ML-based IDS or required LLM/external AI API; no Kafka, Kubernetes, Neo4j, SaaS billing, or long-term video/audio recording. Revisit only through explicit scope change.

## Technology baseline
- **Edge:** Python 3.12+, asyncio, Pydantic, SQLite WAL, psutil, Ed25519, pluggable collectors, JSON logging.
- **API:** Python 3.12+, FastAPI, Pydantic, SQLAlchemy 2, Alembic, PostgreSQL, OpenAPI, simple background worker.
- **Web:** Next.js, React, strict TypeScript; localization-ready for English/Chinese; no disconnected mock-data pages.
- **Infrastructure:** Docker Compose, PostgreSQL/API/web/isolated simulator, local evidence-storage adapter with future MinIO/S3 boundary.
- Core product has no LLM or external AI API dependency.

## Architecture and contract principles
`Collectors → SecurityEvent → Edge SQLite queue → signed batch → API verification → PostgreSQL → IDS → alert/incident/timeline → evidence package → independent verification`.

The `SecurityEvent` contract is the integration boundary. Collectors must not write directly to the server database. Use UUIDs and UTC timestamps. Events should preserve identity, source/source environment, type, observed/received timestamps, sequence, severity, evidence status, attributes, schema version, and integrity references.

## Security requirements
- Generate Edge private keys locally; never transmit or log private keys.
- Bootstrap tokens are one-time and scoped; apply expiry where feasible.
- Reject token reuse, invalid signatures, replay/duplicates, sequence rollback, revoked devices, malformed events, and cross-tenant access.
- Audit enrollment, revocation, failed verification, evidence export, and sensitive operator actions.
- Do not silently discard queued events; surface storage exhaustion, corruption, collector failures, and gaps.
- Use event/batch hashes, signed batches, artifact hashes, manifests, and independent verification.
- Call evidence **tamper-evident**, not tamper-proof. A fully compromised central database may require future external immutable anchoring/WORM storage.
- Never execute arbitrary commands from remote requests or untrusted events.
- Commit `.env.example`, never `.env` or secrets.

## Simulator provenance
Simulator emits events only and never controls a robot. All simulator events must be marked `SIMULATED` with simulator source/environment, including in API responses, UI, and exports. If ROS 2/CAN or hardware is absent, report it as unavailable; never fabricate real collection.

## Engineering workflow
Use feature branches and pull requests; do not develop directly on `production`. Proposed flow: `feature/* → test → production`. Every task needs acceptance criteria and validation evidence. Trace each requirement to design, task, PR/commit, test, result, and release. Update `PLANS.md` and `STATUS.md` at each milestone. Never report tests/hardware/stability as passed unless actually run. Client review every two weeks; requirements can change through impact analysis, backlog prioritization, testing, documentation, and approval.

## Definition of Done
- Clean checkout starts from documented instructions using Docker Compose.
- Login and robot/Edge management work.
- One-time enrollment works; private key stays on Edge.
- Heartbeat and real host health events work where supported.
- SQLite queue survives restart and recovers after outage.
- Ingestion verifies signatures, sequence, and deduplication.
- At least four deterministic rules are tested.
- UI displays robots, Edge health, events, alerts, and incident timeline from real API.
- Evidence export verifies; modifying protected files fails verification.
- Relevant tests pass and limitations are documented.
- Simulator provenance is unmistakable; no automatic robot-control behavior exists.

## Schedule policy
Four weeks is a target for a tightly scoped demonstrable vertical slice, not a guarantee of all V0.1 requirements, security hardening, or 72-hour stability validation.
