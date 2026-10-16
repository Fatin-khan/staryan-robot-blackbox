# Project Status

**Updated:** 2026-10-16
**Milestone:** M0 foundation in progress; initial telemetry/alert vertical slice implemented
**Release:** V0.1 planned; not released

## Current State

The local development stack has been built and started. The API, web, and PostgreSQL services were observed running; PostgreSQL was healthy in the latest recorded Compose status.

The API now supports telemetry-event persistence and one deterministic safety-violation alert rule. This is a narrow implemented slice, not completion of the full identity, event-pipeline, detection, investigation, or evidence workflow.

The repository files are currently shown as untracked by `git status --short`. Initial commit and public GitHub publication have not been completed.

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

The web application remains a landing-page scaffold and is not yet connected to the API. Simulator scenario generation is not implemented.

## Not Yet Verified

- [x] Web ESLint, TypeScript validation (via `next build`), and production build passed on 2026-10-16.
- [ ] Full clean-checkout setup from documented instructions.
- [ ] Full end-to-end workflow against the running stack.
- [ ] Final public repository file review.
- [ ] Initial Git commit and remote repository publication.

Do not mark these items complete until the corresponding checks have actually run and their results have been recorded.

## Remaining Product Work

- Robot, organization, site, and Edge identity management.
- Enrollment tokens, authentication, authorization, and revocation.

- Edge event collection, durable SQLite queue, signing, and retry.
- Signed batch verification, replay protection, sequence validation, and idempotency.
- Additional deterministic detection rules and alert lifecycle.
- Incident association, investigation APIs, and timelines.
- Evidence export and independent verification.
- Web integration with real API data.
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
- Production-grade device identity, authorization, signed ingestion, and evidence verification are not implemented.
- ROS 2/CAN hardware availability and real-hardware validation remain unverified.

## M0 Exit Criteria

M0 is complete only when a clean checkout can follow the documented setup, required checks pass, the local stack starts, and the API health endpoint responds. Web lint, TypeScript validation, and production build passed on 2026-10-16. Clean-checkout setup and the full end-to-end workflow remain unverified. The repository currently has zero tracked files, so the Git hygiene result does not establish reproducibility from a clean checkout. Record actual command results and remaining limitations before declaring M0 complete.

## Latest Regression and Database Verification (2026-10-16)

- Full API regression suite: 39 passed, 5 non-blocking warnings; Ruff passed for API `src` and `tests` in the latest recorded run on 2026-10-16.
- Ruff passed for API `src` and `tests`.
- The API container reports `2026101601 (head)`.
- Live-stack checks confirmed API health HTTP 200, successful shared-schema loading, and the applied migration and expected `security_events` columns in the Compose database.
- [x] Live HTTP persistence test passed against the running Compose API on 2026-10-16: POST returned HTTP 201 and GET returned HTTP 200.
- [x] All six live checks passed: event ID, event type, source environment, evidence status, nested attributes, and complete document equality.
- Test event ID: `383d71eb-e36c-4b71-a4cb-b9c5179547d8` (`SIMULATOR` / `SIMULATED`, smoke-test event).
- [x] Live duplicate verification passed: a second POST using the same event ID returned HTTP 409; the follow-up GET returned HTTP 200; the original complete document remained unchanged, and the duplicate-only probe was not persisted.
- [x] Read-only Git hygiene inspection found zero tracked files and zero tracked paths matching the checked sensitive-path patterns. All required setup files exist, but because the repository files are untracked, this does not establish clean-checkout reproducibility.
## Latest Frontend Verification (2026-10-16)

- [x] `npm run lint` passed from `apps/web` using the Windows `npm.cmd` shim (exit code 0).
- [x] `npm run build` passed from `apps/web` (exit code 0); Next.js compiled successfully, validated types, and generated static pages for `/` and `/_not-found`.
- [ ] Frontend-to-API integration remains unverified. The current scaffold does not consume `NEXT_PUBLIC_API_BASE_URL`; decide the intended browser/server request path before implementing integration.
- [ ] Clean-checkout setup and the full end-to-end workflow remain unverified.
