# Project Status

**Updated:** 2026-10-23
**Milestone:** Local MVP implemented; full end-to-end security acceptance remains in progress
**Release:** V0.1 planned; not released

## Current State

The local development stack has been built and started. The API, web, and PostgreSQL services were observed running; PostgreSQL was healthy in the latest recorded Compose status.

The implementation now includes login, robot and enrollment-token workflows, Edge Agent enrollment and heartbeat, real host system-health collection, SQLite offline queuing, contract-validated security-event ingestion, four deterministic detection rules, incident and trace workflows, and evidence export and verification. Automated checks pass, but several end-to-end security and reliability requirements remain unverified.

The repository has an existing initial commit (`860e87ecf4042424e5cca913f3117ad3243dcc72`) on `main`. The working tree contains multiple tracked modifications and untracked implementation files; preserve them. No remote is configured, and public repository publication remains pending.

## MVP Acceptance Reconciliation (2026-10-22)

**Current assessment:** The product has progressed well beyond the original foundation slice. Approximately 80% implementation completion is a working estimate, not a measured acceptance score. Do not equate implemented features or passing unit tests with complete end-to-end acceptance.

### Acceptance matrix

| Requirement | Current assessment | Remaining proof or work |
|---|---|---|
| Independent project and Docker Compose setup | Previously verified | Preserve clean-checkout verification as historical evidence |
| Login and administrator access | Implemented | Broader authorization acceptance |
| Robot creation and one-time bootstrap tokens | Implemented | Token expiry/reuse and authorization tests |
| Edge enrollment and heartbeat | Live verified | Broader invalid/revoked credential tests |
| Real system-health collection | Live verified | Physical robot hardware remains unverified |
| SQLite offline event queue | Live verified | Restart/crash and multi-event recovery acceptance |
| Upload after API recovery | Live verified | Ordered replay and duplicate-free delivery under failures |
| Signed event-batch verification | Not fully accepted | Verify signatures, replay protection, sequence rules, and idempotency end to end |
| Detection and alerts | Four deterministic rules implemented and covered by automated tests | Broader IDS coverage and repeatable live end-to-end rule-to-alert acceptance remain open |
| Event trace and alert navigation | Implemented and exercised | Include in repeatable end-to-end demonstration |
| Robot, Edge node, event, alert, and timeline UI | Partial acceptance | Audit each required view against real API data and authorization |
| Incident lifecycle and timeline | Implemented | Complete lifecycle, ordering, authorization, and audit acceptance |
| Evidence export and verification | Event evidence packages and verification workflows implemented; CLI structural-tampering smoke test and live UI modified-ZIP rejection verified | Integrity does not establish authenticity or physical origin |
| Automated regression tests | API 75 passed; Edge Agent 22 passed | Passing suites do not independently establish complete MVP acceptance |
| README and repeatable demonstration | Documentation exists | Reconcile instructions and record the complete golden demonstration |
| Provenance and authenticity limitations | Distinctions implemented | Preserve REAL/SIMULATED/UNAVAILABLE/UNVERIFIED semantics and avoid authenticity overclaims |
| Public repository review/publication | Pending | Review and publish only with explicit approval |
| Physical hardware and 72-hour stability | Unverified | Do not claim completion without recorded results |

### Latest recorded verification

- API tests: 75 passed, 6 warnings.
- Edge Agent tests: 22 passed.
- Ruff checks for API source/tests and Edge Agent source/tests: passed.
- Web lint and production build: passed in the latest recorded verification; the production build includes TypeScript validation.
- Live Edge Agent sequence 10 and sequence 11 system-health ingestion was verified. Sequence 11 was observed in SQLite, uploaded, persisted in PostgreSQL, and acknowledged locally.
- Earlier offline recovery verified retention while the API was unreachable and upload after recovery.
- Latest observed migration head: `2026102102 (head)`.

### Important limits

Live UI verification confirmed that a deliberately modified evidence ZIP is rejected. The standalone verifier CLI also rejected a structurally tampered package in a smoke test. These results support the tested integrity checks but do not establish authenticity or physical origin. Signed-ingestion, replay, sequence, multi-event ordering, duplicate-free delivery, broader authorization, and full end-to-end acceptance still require separate proof.

Evidence integrity PASS does not prove authenticity, physical robot origin, or tamper-proof storage. No physical ROS 2/CAN validation or 72-hour stability run is established.

## Verified

- [x] Core project documentation and engineering rules exist.
- [x] API and Edge agent Python packages and tests are present.
- [x] Web dependencies were installed.
- [x] Docker Compose stack was built and started.
- [x] API health endpoint returned HTTP 200 in recorded live-stack verification.
- [x] Full API test suite: 39 passed, with 5 non-blocking warnings in the latest recorded run on 2026-10-16.
- [x] Ruff passed for API `src`, `tests`, and the new security-events migration. A broad check of all historical migrations still reports pre-existing issues in two older migration files.
- [x] Shared `packages/contracts/security-event.schema.json` is checked against Draft 2020-12, with automated tests for valid events, required fields, unexpected fields, UUID/date-time formats, enums, nullable metadata, and non-negative sequence values.
- [x] API runtime dependencies include `jsonschema>=4.23,<5.0`; the reusable validator is integrated into contract-aware security-event ingestion.
- [x] Edge agent test command exited successfully in an earlier recorded run.
- [x] Telemetry events can be created, listed, and retrieved through the API.
- [x] `safety.violation` telemetry creates a persisted `HIGH` alert using rule `safety-violation-v1`.
- [x] A normal telemetry event does not create that alert.
- [x] Alert retrieval and missing-alert `404` behavior are covered by API tests.
- [x] Live API/PostgreSQL verification confirmed that the test safety event and linked alert persisted, while the normal event had no alert.
- [x] Migration `2026101601` is applied to the verified Compose PostgreSQL database `staryan`; the `security_events` table and its three expected columns were verified.
- [x] `POST /v1/security-events` validates events against the shared Draft 2020-12 contract and persists the complete document in the dedicated `security_events` model.
- [x] `GET /v1/security-events/{event_id}` retrieves stored documents; duplicate IDs return HTTP 409 without overwriting the original, invalid documents return HTTP 422, and missing IDs return HTTP 404.
- [x] Integration tests cover contract failures, round-trip persistence, provenance-field independence, duplicate handling, and missing records.
- [x] `.env` is excluded from Git, and public-file exclusions for local backups and SQLite databases have been configured.
- [x] A first-pass public repository scan found no matches for the checked secret patterns.

These results describe recorded checks, not a claim that every project check was rerun on this date. Live verification used test events; it does not establish production readiness.

## Current Local Services

Based on the latest observed Compose status:

- API: running; host port 18010 mapped to container port 8000.
- PostgreSQL: running and healthy; host port 5433 mapped to container port 5432.
- Web: running; host port 3100 mapped to container port 3000.
- Simulator: not listed as running in the latest observed Compose output.

Local URLs:

- API health: `http://localhost:18010/health`
- API documentation: `http://localhost:18010/docs`
- Web landing page: `http://localhost:3100`

## Implemented API Scope

- `GET /health`
- `POST /v1/telemetry/events`
- `GET /v1/telemetry/events`
- `GET /v1/telemetry/events/{event_id}`
- `GET /v1/alerts`
- `GET /v1/alerts/{alert_id}`

The implemented detection rule is `safety-violation-v1`: it creates a `HIGH` alert when the telemetry event type is `safety.violation`. The alert is linked to its source event and persisted in `security_alerts` in the same transaction as event creation.

This is one deterministic rule only. It is not the full planned intrusion-detection system.

The web application now includes an authenticated dashboard, security-event detail and trace views, robot enrollment-token management routes, evidence export, and evidence-package verification. These paths have been exercised in the live local workflow. The simulator can generate a safety-violation scenario; broader scenario coverage and full end-to-end acceptance remain outstanding.

## Not Yet Verified

- [x] Web ESLint, TypeScript validation, and production build passed on 2026-10-19; the build includes the dashboard, authentication, evidence verification, event detail, and telemetry routes.
- [x] Clean-checkout setup and isolated Docker validation completed: API and web containers started, PostgreSQL became healthy, migrations applied, and security-event persistence/retrieval and duplicate rejection passed.
- [x] Live enrolled Edge Agent offline-to-online recovery verified on 2026-10-19: one event remained queued while the API was unreachable, then uploaded successfully after recovery; final queue depth was zero.
- [x] Recovered sequence-4 system.health event was visible in TRACE with the expected robot and Edge Agent IDs; its exported evidence package passed live integrity verification and reported authenticity NOT_VERIFIED.
- [x] Automated negative evidence-package tests passed, including modified event content, missing/unexpected files, event-ID and provenance mismatches, invalid manifest hashes, and duplicate ZIP entries.
- [x] Live UI verification of a deliberately modified exported ZIP was completed on 2026-10-22; the live UI rejected the modified package.
- [ ] Complete end-to-end acceptance and broader security acceptance remain incomplete.
- [ ] Final public repository file review.
- [x] Initial Git commit exists; no remote is configured and public repository publication remains pending.

Do not mark these items complete until the corresponding checks have actually run and their results have been recorded.

## Remaining Product Work

- Broader organization/site administration, identity lifecycle management, and revocation coverage.
- Additional authorization, tenant-isolation, token-expiry/reuse, and revocation acceptance coverage.

- Complete signed event-batch protocol and its end-to-end acceptance; the Edge Agent collector, persistent SQLite queue, sequence persistence, and retry path are implemented, with unit tests and live collection/upload evidence.
- Signed batch verification, replay protection, sequence validation, and idempotency.
- Additional deterministic detection rules and alert lifecycle.
- Incident association, investigation APIs, and timelines.
- Additional independent-verifier, tampering, missing-file, manifest-mismatch, and invalid-signature acceptance tests.
- Broader UI workflow and full-stack acceptance testing beyond the verified dashboard, event trace, and evidence paths.
- Simulator scenarios and cross-service security testing.

These are planned capabilities, not claims of completed functionality.

## Decisions and Constraints

- Keep the MVP local-first and manufacturer-independent.
- Preserve REAL, SIMULATED, UNAVAILABLE, and UNVERIFIED provenance distinctions.
- Do not automatically control, block, or stop robots.
- Do not require an LLM or external AI API for core MVP functionality.
- Describe evidence as tamper-evident, not tamper-proof.
- Preserve the PostgreSQL data volume and migration history unless a deliberate, separately reviewed operation requires otherwise.

## Blockers and Risks

- GitHub repository creation/publication remains pending.
- The Compose frontend API URL variable is currently unused by the scaffold; review browser-versus-server API access and the actual host port when implementing frontend API integration.
- Production-grade device identity, authorization, signed ingestion, and evidence authenticity remain incomplete. Evidence-package integrity verification is implemented, but a successful integrity result does not authenticate the event or prove physical robot origin.
- ROS 2/CAN hardware availability and real-hardware validation remain unverified.

## M0 Exit Criteria

M0 foundation exit criteria were verified on 2026-10-16 using a separate clean checkout at the same initial commit. API and Edge agent Python tests and Ruff checks passed; web lint, TypeScript validation, and production build passed; Docker Compose configuration validated; the isolated API and web returned HTTP 200; PostgreSQL became healthy; and the documented migration command was tested against a fresh isolated database. A security event persisted and could be retrieved, while a duplicate ID returned HTTP 409 without overwriting the original. Git inspection confirmed 44 tracked files, an existing initial commit, and no tracked local `.env` or virtual-environment paths. The README now documents explicit database migration after starting the stack. M0 verification does not mean the complete product or full end-to-end robot-security workflow is implemented. Frontend/API integration, simulator scenarios, and broader security workflows remain outstanding.

## Latest Regression and Database Verification (2026-10-16)

- Full API regression suite: 39 passed, 5 non-blocking warnings; Ruff passed for API `src` and `tests` in the latest recorded run on 2026-10-16.
- Ruff passed for API `src` and `tests`.
- The latest observed API migration head is `2026101901 (head)`; earlier `2026101601` references in this document describe the historical verification state.
- Live-stack checks confirmed API health HTTP 200, successful shared-schema loading, and the applied migration and expected `security_events` columns in the Compose database.
- [x] Live HTTP persistence test passed against the running Compose API on 2026-10-16: POST returned HTTP 201 and GET returned HTTP 200.
- [x] All six live checks passed: event ID, event type, source environment, evidence status, nested attributes, and complete document equality.
- Test event ID: `383d71eb-e36c-4b71-a4cb-b9c5179547d8` (`SIMULATOR` / `SIMULATED`, smoke-test event).
- [x] Live duplicate verification passed: a second POST using the same event ID returned HTTP 409; the follow-up GET returned HTTP 200; the original complete document remained unchanged, and the duplicate-only probe was not persisted.
- [x] Git hygiene inspection confirmed 44 tracked files, an existing initial commit, and no tracked local `.env` or virtual-environment paths among the checked paths. The separate clean-checkout validation established setup reproducibility for the checks recorded above.
## Latest Frontend Verification (2026-10-16)

- [x] `npm run lint` passed from `apps/web` using the Windows `npm.cmd` shim (exit code 0).
- [x] `npm run build` passed from `apps/web` on 2026-10-19 (exit code 0); Next.js compiled successfully, validated types, generated static pages, and included the current dynamic API and application routes.
- [x] Frontend-to-API integration is demonstrated for the local dashboard, authentication, event detail/trace, evidence export, and evidence verification paths. Broader end-to-end and production security acceptance remains unverified.
- [x] Clean-checkout setup and isolated-stack smoke tests passed.
- [ ] Full end-to-end acceptance and production-grade security behavior remain unverified.

## Latest Verified Product Progress (2026-10-19)

### Automated regression checks

- API tests: **59 passed**, 6 non-blocking warnings.
- Edge Agent tests: **14 passed**.
- Web production build: passed; compilation, linting, TypeScript validation, page generation, and route collection completed successfully.
- Total across the API and Edge Agent suites: **73 passing tests**. These are suite totals, not proof that all MVP acceptance criteria pass.

### Identity and live Edge Agent workflow

- The local deployment has an active administrator and an enrolled Edge Agent associated with robot `route-diagnostic`.
- A live heartbeat was accepted.
- The Edge Agent collected and uploaded a `system.health` event with sequence 3. The queue reported zero remaining events after successful upload.
- The persisted event recorded `source_environment=REAL` and `evidence_status=REAL`, with Edge Agent and robot identifiers and system-health attributes.
- These observations verify a local system-health collection/upload path; they do not constitute physical robot hardware validation.

### Detection and traceability

- The simulator generated a safety-violation event marked `SIMULATOR` / `SIMULATED`.
- The existing deterministic safety detector generated a HIGH alert.
- The dashboard's alert link opened the associated source telemetry event, whose payload retained the simulated provenance.
- The simulator event did not populate all identity metadata fields. Do not describe this test as full tenant/robot attribution acceptance.

### Evidence export and verification

- Evidence export and the web verification flow were exercised with the live system-health event.
- The verifier returned **integrity PASS** and explicitly reported **authenticity NOT_VERIFIED**.
- The result means the package contents and manifest were internally consistent. It does not prove event authenticity, physical origin, or tamper-proof storage.
- Historical note: at the time of this entry, a deliberately modified exported ZIP had not yet been submitted through the live UI verifier. Subsequent live UI verification rejected the modified package on 2026-10-22.

### Offline queue and recovery

- With the existing enrolled Edge Agent and its existing local database, an upload attempt against an unreachable API left one event queued.
- After restoring the normal API URL, the agent heartbeat was accepted, one queued event uploaded successfully, and the queue returned to zero.
- The recovered event (`2a58cce5-0c42-477f-a59b-71a673fe5d41`, sequence 4) was visible in TRACE with the expected robot and Edge Agent IDs.
- Its exported evidence package passed the live integrity check and correctly reported authenticity `NOT_VERIFIED`.
- This verifies a manually initiated outage/recovery upload cycle. It does not independently establish automatic retry, crash consistency, ordered replay across multiple queued events, or duplicate-free delivery under all failure conditions.

### Remaining acceptance gaps

- [x] Live UI verification of a deliberately modified exported evidence ZIP (rejected by the verifier on 2026-10-22).
- Ordered replay and duplicate-free delivery under multi-event and failure/retry scenarios.
- Broader signed-ingestion, replay/sequence, authorization, revocation, and tenant-isolation acceptance.
- Complete golden demonstration and final submission/repository review.
- Real ROS 2/CAN or other physical robot validation; 72-hour stability testing; and public repository publication remain unverified or pending.

The project is a functioning local MVP slice with meaningful automated and live evidence, but it is not yet justified to claim every V0.1 acceptance criterion is complete.

## Latest Frontend UI Update (2026-10-23)

The requested dashboard and navigation polish was applied to the existing web application. The web Docker image built successfully, the web container started, and the dashboard returned HTTP 200.

Recorded UI changes:
- Updated the product branding to **Staryan Robot Blackbox** and the dashboard introduction to describe monitoring robot security events, investigating alerts, and tracing incidents using structured evidence.
- Removed the `Local-first deployment · Observational only · No robot control actions` footer sentence from the targeted dashboard, incidents, and telemetry event-detail pages.
- Adjusted the desktop `WORKSPACE` navigation-label alignment.
- Restyled the sign-out button to better match the existing navigation UI without changing its logout request and redirect behavior.

Verification scope: the production Docker image build completed and the dashboard HTTP check returned 200. This confirms the build and route response, not full visual acceptance of every page or end-to-end logout behavior. Broader end-to-end and security acceptance gaps recorded above remain open.

## RBAC Verification — 2026-10-23

- API regression suite: 127 passed; 6 warnings.
- Ruff: passed.
- Live PostgreSQL migration revision: 2026102301 (head).
- Admin-only user, Robot/enrollment-token, and Edge-node revocation operations are implemented.
- Analyst/Admin incident investigation and evidence export are enforced.
- Event, telemetry, and alert reads require authentication.
- Reviewed sensitive actions include audit logging.
- Organization/site management and detection-rule management remain unimplemented.
## Latest Verified Progress (2026-10-24)

### User management and role-based access

The Admin user-management page and supporting frontend routes are implemented. The user confirmed that both Analyst and Viewer accounts were created and tested in the running application and that their expected permissions behaved correctly. This is user-confirmed live verification; no additional Admin-access test is required for this milestone.

The intended role boundaries are:
- **Admin:** manage users and privileged platform resources.
- **Analyst:** view events and investigate alerts/incidents; access authorized evidence; cannot manage users or enrollment credentials.
- **Viewer:** read permitted information; cannot perform privileged mutations or export sensitive raw evidence without separate authorization.

Sensitive actions must be audited. The existing API tests cover important authorization and audit behavior, but this role verification does not by itself establish every possible authorization, tenant-isolation, or audit-path acceptance criterion.

### Frontend build and deployment

- [x] Frontend ESLint and production build passed in the latest recorded run.
- [x] The production build included `/users` and its supporting user-management API routes.
- [x] The web Docker image rebuilt and the web container restarted successfully.
- [x] The post-deployment login endpoint returned HTTP 200.
- [x] User-confirmed Analyst and Viewer account/permission verification completed.

These results establish the recorded build, deployment, endpoint response, and user-confirmed role checks. They do not constitute proof that every page has been visually inspected or that the full golden demonstration has passed.

### Remaining acceptance work

- [ ] Organization/site management and its authorization/audit tests.
- [ ] Detection-rule management with Admin-only mutations, audit logging, and regression tests.
- [ ] Complete end-to-end golden demonstration and submission review.
- [ ] Signed-ingestion, replay protection, sequence validation, and idempotency acceptance under failure conditions.
- [ ] Multi-event offline recovery ordering and duplicate-free delivery acceptance.
- [ ] Broader tenant-isolation and security acceptance.
- [ ] Physical robot hardware validation and a recorded 72-hour stability run.

Do not mark these remaining items complete without observed evidence. Preserve the PostgreSQL data volume, migration history, backups, `.env`, and all existing uncommitted changes. Do not stage, commit, push, reset, or clean Git state without explicit approval.
