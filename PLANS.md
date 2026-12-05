# Implementation Plan

**Baseline:** V0.1 | **Cadence:** 3-day sprints, with client review at each sprint boundary.

## Working agreements

Kanban: `BACKLOG -> READY -> IN PROGRESS -> CODE REVIEW -> TEST/QA -> CLIENT REVIEW -> APPROVED -> PRODUCTION -> DONE`.

Intended release workflow (not yet configured locally): use feature/bugfix branches and PRs into `test`; promote validated, client-approved releases to `production` after the remote, CI, and branch protections are established.

Story points: 1, 2, 3, 5, 8; split tasks above 8. Completion requires acceptance criteria, review, tests, documentation, and evidence. Update this file and `STATUS.md` after each milestone.

## M0 - Repository and engineering foundation

**Tasks:** create GitHub repo/branches; add baseline docs; configure independent Edge/API Python packages; configure Next.js strict TypeScript; add shared event schema; add Docker Compose, `.env.example`, `.gitignore`, health endpoints, and CI checks.

**Acceptance criteria:** clean checkout can follow setup steps; Python environments are independently installable; API health endpoint responds without leaking secrets; web strict type-check/build succeeds; PostgreSQL health check succeeds; no secrets or virtual environments are tracked; baseline docs are present.

**Validation:** `python --version` (3.12+), `node --version` (LTS), `npm --version`, `docker compose config`, `docker compose up --build`, request `/health`, API/Edge `pytest`, and web `npm run lint`, `npx tsc --noEmit`, `npm run build`.

## M1 - Robot and Edge identity

Implement organization/site/robot/Edge models and migrations, one-time bootstrap tokens, local Ed25519 keys, enrollment, heartbeat, revocation, and audit records.

**Acceptance:** enrollment succeeds once; token reuse is rejected; private keys never appear in requests or server storage; revoked/invalid credentials fail; tenant ownership is enforced; sensitive actions are audited.

**Validation:** happy-path integration tests; token reuse/expiry/scope, invalid key, revoked key, and tenant isolation tests; migration upgrade test.

## M2 - Event pipeline and offline resilience

Finalize versioned Pydantic/JSON Schema contract; add collector interface and `SystemHealthCollector`; SQLite WAL queue and sequence; signed batches; API verification, sequence checks, idempotency, retry, ordered replay, and health status.

**Acceptance:** valid events pass schema validation; queue survives restart; offline collection does not silently lose events; recovery is ordered; replay does not duplicate events; tampered batches and rollback are rejected; unavailable collectors are explicit.

**Validation:** schema/queue/signature/order/retry unit tests; ingestion, replay, invalid-signature, outage, and recovery integration tests.

## M3 - Deterministic IDS and alerts

Implement configurable rules for Edge offline, collector failure, unknown destination, critical process stopped, and abnormal frequency, plus alert persistence/lifecycle.

**Acceptance:** at least four rules have positive/negative tests; alerts link rules and supporting events; replay does not create uncontrolled duplicates.

**Validation:** rule unit/boundary tests and integration tests.

## M4 - Investigation and timeline

Implement the incident lifecycle:

`open -> acknowledged -> investigating -> resolved -> closed`

Add event/alert association, a deterministic chronological timeline, investigation APIs, and web views.

**Acceptance:** timeline has stable ordering; provenance is visible; analyst actions are authorized and audited; UI uses real API data.

**Validation:** API integration, authorization, and ordering tests; web lint/type/build.

## M5 - Evidence export

Add storage adapter, manifest and incident/timeline/event exports, artifact hashes, signature-verification report, independent verifier, and audit records.

**Acceptance:** clean package verifies; modified/missing file fails verification; provenance and limitations are recorded; claims say tamper-evident, not tamper-proof.

**Validation:** clean-package, tamper, missing-file, manifest-mismatch, and invalid-signature tests.

## M6 - Simulator, end-to-end, hardening

Implement isolated simulator scenarios; enrollment-to-evidence E2E; offline and tamper fault injection; security tests; operational docs; stability run.

**Acceptance:** all simulator events are marked `SIMULATED`; simulator cannot control hardware; golden demo repeats; tampering fails verification; CI passes; limitations are recorded. Claim 72-hour stability only if it was actually run and logged.

**Validation:** `docker compose up --build`; Edge/API pytest; web lint/type/build; E2E suite; clean/tampered evidence verification; recorded stability result.

## Current execution note (2026-10-15)

A narrow API vertical slice has been implemented ahead of the original dependency-based sequence: telemetry-event CRUD plus persisted alert creation for the `safety.violation` event type. The `security_alerts` migration is applied, and a live API/PostgreSQL check verified event and alert persistence.

The shared `packages/contracts/security-event.schema.json` now has automated Draft 2020-12 validation tests, including valid and invalid event cases, required fields, extra fields, UUID/date-time formats, enums, nullable metadata, and sequence bounds. The API runtime dependency for `jsonschema` is declared. Latest observed verification: `28 passed` for the full API test suite and Ruff passed for API `src` and `tests`; one non-blocking Starlette/httpx deprecation warning remains.

Historical implementation-stage note (superseded by the current acceptance matrix in STATUS.md): these tests validate the shared schema itself; they do not establish that the API's existing Pydantic models, ingestion behavior, or persisted representation fully match that contract. M1 identity, M2 signed/offline ingestion, and the full M3 detection scope remain incomplete. The simulator and frontend/API integration also remain incomplete. Continue with the smallest core-MVP dependency that reduces these gaps, and update `STATUS.md` with observed evidence after each verified change.
## Current execution note (2026-10-16)

The contract-aware security-event ingestion slice is implemented:
`POST /v1/security-events` validates incoming documents against the shared Draft 2020-12
contract, persists the complete document in the dedicated `security_events` model, and
returns the stored document. `GET /v1/security-events/{event_id}` retrieves it. Duplicate
event IDs return HTTP 409 without overwriting the original record; invalid documents return
HTTP 422, and missing IDs return HTTP 404. Provenance fields remain independent, and nullable
metadata is preserved.

Verification observed on 2026-10-16:
- Focused security-event HTTP tests: 9 passed.
- Full API regression suite: 39 passed; five non-blocking warnings.
- Ruff passed for API `src`, `tests`, and the new migration.
- `git diff --check` passed.
- Alembic reports `2026101601` as the single head, following `b7d3e1a92c40`.

The migration file exists but has **not** been applied or verified against the intended
persistent database. Do not claim the database contains `security_events` until the database
target and current revision are verified and the migration is successfully applied.
**Verification update (2026-10-16, after the historical note above):**

The earlier pending-migration statement is superseded by subsequent live-stack verification.
The Compose database was identified as `staryan`, with user `staryan`. Alembic reports
revision `2026101601`; the `security_events` table and columns `event_id`,
`event_document`, and `received_at` were verified. The API health endpoint returned HTTP 200,
and the shared schema loaded in the API container.

The post-migration regression checks were reported successful:
- Full API test suite: 39 passed, with 5 non-blocking warnings (2026-10-16).
- Ruff check for API `src` and `tests`: passed.
- Container Alembic heads check: `2026101601 (head)`.

**Live persistence update (2026-10-16):**

A contract-valid simulated smoke-test event was posted to the running API and retrieved by
event ID. POST returned HTTP 201; GET returned HTTP 200. All six checks passed: event ID,
event type, independent `source_environment` and `evidence_status`, nested attributes, and
complete document equality.

Test event ID: `383d71eb-e36c-4b71-a4cb-b9c5179547d8`.

This verifies the live API round trip, but does not establish cryptographic signing, replay
protection, tamper detection, production-grade identity management, or evidence verification.
Sequence enforcement and the broader end-to-end workflow remain outside this verified slice.


## Recommended vertical-slice order

1. Shared event contract.
2. Edge identity/signing primitives.
3. SQLite queue.
4. API enrollment and batch ingestion.
5. PostgreSQL persistence/idempotency.
6. Real `SystemHealthCollector`.
7. One deterministic rule and alert.
8. Minimal incident/timeline API.
9. Evidence export/verifier.
10. Minimal real-API UI.
11. Expand rules, simulator cases, security tests, and UX.

## Two-week demonstration target (limited vertical slice; not full V0.1)

**Week 1:** repository, docs, CI, local stack, DB/migrations, contract, API/web shells, Edge signing/queue skeleton.

**Week 2:** system health collection, signed upload/verification, offline queue/recovery, one rule/alert, basic incident timeline, initial evidence verification, demo/test report.

Do not promise full V0.1, ROS 2/CAN hardware validation, or 72-hour stability within four weeks without evidence.

## Full V0.1 projection

The eight-sprint sequence below is a dependency-based projection, not a committed deadline. Keep the three-day sprint cadence and estimate the full-release duration after measuring observed velocity and resolving environment risks.

| Sprint | Focus | Exit deliverable |
|---|---|---|
| 1 | Foundation/contracts/local stack | Reproducible baseline |
| 2 | Identity/enrollment | Enrolled Edge with heartbeat |
| 3 | Event pipeline/offline queue | Signed durable ingestion |
| 4 | IDS/alerts | Tested detections |
| 5 | Investigation/timeline | Usable investigation flow |
| 6 | Evidence export/verification | Tamper-evident package |
| 7 | Simulator/E2E | Repeatable golden demo |
| 8 | Hardening/docs/stability | Release candidate |

## Golden demonstration

1. Start the stack.
2. Create a robot and bootstrap token.
3. Enroll the Edge agent.
4. Verify heartbeat and system events.
5. Simulate an outage.
6. Verify events are buffered locally.
7. Reconnect and verify ordered recovery with no duplicates.
8. Submit a suspicious simulated event.
9. Verify rule evaluation and alert creation.
10. Inspect the incident timeline.
11. Export evidence and verify that the result is `PASS`.
12. Alter a protected evidence file and verify that the result is `FAIL`.

The demonstration must distinguish simulated evidence from real hardware observations. Do not report a step as successful unless the result was actually observed and recorded.

## Traceability

For every requirement, record:

`Requirement ID -> design/component -> task -> PR/commit -> test case -> observed result -> release`

Example: private key never leaves Edge -> identity design -> enrollment task -> reviewed PR -> security test -> actual test result -> release note.

Traceability records must reference actual implementation and test evidence. Planned work, unexecuted tests, and unverified claims must not be presented as completed.

## Change control

1. Record the change request and rationale.
2. Assess impact on scope, architecture, schema, threat model, security, schedule, tests, and documentation.
3. Classify the request as a defect, clarification, small change, or scope change.
4. Prioritize it against existing work.
5. Update acceptance criteria and documentation as needed.
6. Implement, review, and test the approved change.
7. Record client approval at the agreed review point.

Changes that contradict project non-goals require an explicit scope decision before implementation.

## Sprint review package

Include planned/completed tasks; demo evidence; commands and actual test results; defects, security findings, risks, and blockers; changes and schedule impact; the next sprint plan; and decisions/approval required.

## Release gate

Promote `test` to `production` only when acceptance criteria are met, checks pass, security changes are reviewed, known limitations are documented, the test report is updated, required client approval is recorded, and release/rollback references exist.

## Clean-checkout foundation verification (2026-10-16)

A separate clean checkout at commit `860e87ecf4042424e5cca913f3117ad3243dcc72` was used to validate reproducibility without resetting or modifying the original development database.

- API: 39 tests passed with five non-blocking warnings; Ruff passed.
- Edge agent: test suite and Ruff passed.
- Web: `npm ci`, lint, TypeScript validation, and production build passed.
- Docker Compose configuration validated; the isolated API and web returned HTTP 200, and PostgreSQL became healthy.
- Applied Alembic migrations through `2026101601 (head)` to the isolated database. Confirmed the security-event table exists.
- Security-event HTTP smoke test: POST returned HTTP 201, GET retrieved the stored event, and a duplicate ID returned HTTP 409 without overwriting the original.
- Updated README setup instructions to start Compose in detached mode and explicitly run `docker compose exec api alembic upgrade head`.
- Git hygiene: 44 tracked files and an existing initial commit; no tracked local `.env` or virtual-environment paths were found in the checks performed.

Historical scope note (2026-10-16): At the time of this clean-checkout verification, the checks covered the foundation and a narrow API persistence path, not the full end-to-end product. Frontend/API integration, simulator scenarios, identity and authorization, signed/offline ingestion, broader detection, and evidence verification were still future work at that point. The original development stack and its PostgreSQL data volume were kept separate from the clean-checkout validation. See the 2026-10-19 latest execution note below for subsequently verified product progress and remaining gaps.

## Latest execution note (2026-10-19)

The local product has progressed beyond the initial M0/API slice. Current observed results:

- API regression suite: 59 passed, 6 non-blocking warnings.
- Edge Agent regression suite: 14 passed.
- Web production build: passed with lint and TypeScript checks; dashboard, login/authentication, robot enrollment-token, security-event, evidence-export, evidence-verification, and telemetry routes were included.
- Live enrolled Edge Agent heartbeat was accepted; a real `system.health` event was collected and uploaded, leaving zero queued events.
- The dashboard safety-alert link traced to the original simulated telemetry payload; the event remained marked `SIMULATED`.
- Exported evidence for the real system-health event passed package-integrity verification, while authenticity remained `NOT_VERIFIED`.
- Live enrolled-agent outage/recovery test passed: an event remained queued while the API was unreachable, then one queued event uploaded after the API was restored; the final queue depth was zero. The recovered sequence-4 system.health event was visible in TRACE, and its exported evidence package passed integrity verification with authenticity NOT_VERIFIED. Automated negative package tests passed; live UI verification of a deliberately modified ZIP was subsequently completed on 2026-10-22.
- Latest observed migration head: `2026101901 (head)`.

Do not equate successful package-integrity verification with authenticity or physical origin. The enrolled-agent outage/recovery upload cycle is verified, but automatic retry, ordered multi-event replay, and duplicate-free delivery under all failure conditions are not established. Automated negative package tests passed, and live UI verification of a deliberately modified ZIP was later confirmed on 2026-10-22. Complete end-to-end acceptance, hardware validation, and stability testing remain incomplete. The project database and its persistent volume must be preserved. Do not stage, commit, or push changes without explicit approval.

## Current MVP Execution (2026-10-22)

Use the acceptance matrix in `STATUS.md` as the current assessment. The earlier sprint descriptions remain the intended scope, not proof that their acceptance criteria are still outstanding or already complete.

### Priority order

1. Complete the repeatable end-to-end demonstration across login, robot/token setup, enrollment, health collection, event/alert/incident views, and evidence verification; record any remaining UI or authorization gaps.
2. Complete signed-ingestion, replay protection, sequence validation, authorization, and idempotency acceptance under failure conditions.
3. Confirm all four implemented detection rules end to end, including rule evaluation, persisted alert creation, and source-event traceability; expand coverage only where required.
4. Complete multi-event offline recovery tests, including ordering and duplicate handling.
5. Record the live UI rejection of a deliberately modified evidence package as verified; retain the distinction between integrity verification and authenticity.
6. Run a repeatable end-to-end demonstration: login, robot/token setup, enrollment, health collection, offline recovery, detection, incident investigation, and evidence verification.
7. Finish documentation reconciliation and capture actual outputs from the remaining acceptance checks.

The latest recorded regression baseline is 75 API tests passed with 6 warnings and 22 Edge Agent tests passed. Ruff checks passed for API and Edge Agent source/tests; web lint and production build passed. The standalone evidence verifier CLI rejected a structurally tampered package in a smoke test. Live service checks returned API health HTTP 200 and web login HTTP 200; the observed migration head was `2026102102 (head)`. These results do not establish full end-to-end acceptance, and this documentation update does not rerun those checks.

Do not create redundant planning or handoff files. Preserve migration history, PostgreSQL data, backups, `.env`, and all existing uncommitted changes. Do not stage, commit, push, reset, or clean Git state without explicit approval. Physical robot validation and 72-hour stability remain unverified.

## Current execution note (2026-10-23)

The latest frontend UI update was built into the web Docker image and deployed by restarting the web service. The build completed successfully, the container started, and the dashboard returned HTTP 200.

The update covered dashboard branding and introductory copy, removal of the specified footer sentence from the targeted pages, desktop navigation-label alignment, and sign-out button styling. The existing logout behavior was retained. These checks establish a successful production build and dashboard response; they do not independently prove full visual acceptance across all routes or end-to-end logout behavior.

Continue with the current priorities and acceptance gaps recorded in `STATUS.md`. Do not treat this UI update as completion of the full golden demonstration, signed-ingestion/replay acceptance, broader authorization testing, physical-hardware validation, or stability testing.

## Outstanding RBAC-Adjacent Capabilities

- [ ] Implement organization and site management as proper resources, with Admin-only mutations and audit logging.
- [ ] Implement detection-rule management with Admin-only mutations, audit logging, and regression tests.
- [ ] Preserve deterministic, observational-only detection behavior; do not add automatic robot control.
## Current Execution Note (2026-10-24)

### User management and RBAC verification

The Admin-only user-management interface is implemented at `/users`, with frontend API routes for listing users, changing roles, and deactivating accounts. The interface supports creating Analyst and Viewer accounts through the registration and role-update workflow. Navigation and page access are role-aware; backend authorization remains the security boundary.

The user confirmed that they created and verified the Analyst and Viewer accounts in the running application and that the role behavior was correct. Record this as user-confirmed live verification, distinct from automated test results.

Recorded supporting checks:
- API authentication and incident test subset: 37 passed, 1 non-blocking warning in the previously recorded run.
- Frontend ESLint and production build: passed in the latest recorded run; the build included `/users` and its supporting API routes.
- Web-only Docker image rebuild and redeployment: succeeded.
- `http://localhost:3100/login` returned HTTP 200 after redeployment.

Do not claim that these checks alone establish complete V0.1 acceptance. The current record does not establish a complete repeatable golden demonstration or full acceptance of signed ingestion, replay protection, sequence enforcement, multi-event recovery, tenant isolation, physical hardware, or stability requirements.

### Remaining implementation-plan items

- [ ] Implement organization/site administration with authorization, audit logging, and regression tests.
- [ ] Implement detection-rule management with Admin-only mutations, audit logging, and regression tests.
- [ ] Complete the outstanding signed-ingestion, replay/sequence, multi-event recovery, and end-to-end acceptance work listed in `STATUS.md`.
- [ ] Complete final submission review using actual test and runtime evidence.

Preserve the observational-only product boundary: detection must not automatically control, block, stop, isolate, or disable robots. Evidence integrity must not be represented as proof of authenticity or physical origin.
