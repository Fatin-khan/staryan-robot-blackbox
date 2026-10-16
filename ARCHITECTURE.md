# Architecture

## 1. Purpose and Architectural Principles

Staryan Robot Blackbox is a manufacturer-independent, local-first robot
security observability system.

The intended product flow is:

SEE -> RECORD -> DETECT -> TRACE -> PROVE

The architecture is designed to collect security-relevant telemetry, preserve
its provenance, detect suspicious behavior, reconstruct incidents, and produce
independently verifiable evidence.

The flow describes the target product capability. It does not imply that every
stage is implemented in the current repository.

Architectural constraints:

- The MVP must not automatically control, block, or stop robots.
- Evidence provenance must distinguish REAL, SIMULATED, UNAVAILABLE, and
  UNVERIFIED states.
- Evidence should be described as tamper-evident, not tamper-proof.
- Core MVP functionality must not depend on external AI APIs or LLMs.
- Implemented behavior, planned capabilities, and unverified assumptions must
  remain explicitly distinguishable.

## 2. Current Implementation

### 2.1 API: `apps/api`

The API currently exposes:

- `GET /health`
- `POST /v1/telemetry/events`
- `GET /v1/telemetry/events`
- `GET /v1/telemetry/events/{event_id}`

The application uses SQLAlchemy and PostgreSQL in the local Docker Compose
environment, with Alembic for database migrations.

The presence of telemetry endpoints does not establish that device
authentication, tenant authorization, signed-batch verification, replay
protection, intrusion detection, or evidence verification is implemented.

### 2.2 Edge agent: `apps/edge-agent`

The Edge agent is currently a minimal Python package scaffold with a CLI and
a test.

The following target capabilities are not yet evidenced as implemented:

- Robot and Edge identity management.
- Telemetry collectors and event normalization.
- Durable SQLite WAL queue.
- Batch signing and upload.
- Retry handling and delivery guarantees.
- Enrollment, credential rotation, and revocation.

### 2.3 Shared event schema: `packages/contracts`

`security-event.schema.json` exists as an initial JSON Schema skeleton using
JSON Schema Draft 2020-12.

It defines fields including event identifiers, optional organization/site/
robot/Edge identifiers, source metadata, timestamps, sequence, severity,
evidence status, attributes, schema version, and optional hash references.

The schema explicitly describes itself as an initial skeleton that must be
finalized before ingestion implementation. Alignment with the API models and
complete validation behavior have not been established.

The `source_environment` field describes the source environment, while
`evidence_status` describes the evidence classification. These fields must
not be treated as interchangeable.

### 2.4 Simulator: `apps/simulator`

The current simulator prints a message indicating that scenario generation is
not implemented, then sleeps in a loop.

It does not currently generate telemetry events or execute security scenarios.
Its Dockerfile packages this minimal Python program.

Future simulator behavior must clearly label generated events as simulated and
must not imply that simulated activity came from physical robot hardware.

### 2.5 Web application: `apps/web`

The web application is a Next.js landing-page scaffold.

A functional operational console, real API-backed views, incident workflows,
and evidence-verification interfaces have not yet been established.

### 2.6 Local infrastructure and persistence

Docker Compose defines the local development stack. The API uses PostgreSQL
for persistence, and Alembic manages the database schema baseline and
migrations.

The existence of PostgreSQL persistence does not imply that the planned
evidence-storage abstraction, immutable artifact storage, or independent
evidence verifier is implemented.

## 3. Target Component Architecture

The following describes the intended architecture, not a claim that all
components currently exist.

### Edge agent

Intended responsibilities:

- Establish Edge identity and enroll with the deployment.
- Collect supported host, robot, and security telemetry.
- Normalize observations into a versioned SecurityEvent contract.
- Preserve provenance and source metadata.
- Persist events locally in a durable SQLite queue.
- Sign batches, retry delivery, and report operational health.

### API

Intended responsibilities:

- Authenticate and authorize enrolled Edge identities.
- Validate event schemas, device identity, signatures, sequencing, and
  replay/idempotency constraints.
- Enforce organization and site boundaries.
- Persist accepted telemetry.
- Run deterministic detection rules.
- Manage alerts, incidents, and timelines.
- Expose controlled evidence export and verification operations.

These responsibilities require explicit implementation and security testing.

### Web console

Intended responsibilities:

- Display telemetry and system health from the API.
- Present alerts, incidents, and event timelines.
- Support authorized investigation and evidence workflows.
- Clearly distinguish real, simulated, unavailable, and unverified data.

The browser interface must not be treated as an authorization boundary. The
API must enforce access control independently.

### Simulator

Intended responsibilities:

- Generate explicitly simulated events and reproducible security scenarios.
- Exercise event validation, ingestion, detection, and incident workflows.
- Avoid presenting simulated observations as real hardware telemetry.
- Avoid controlling physical robots.

### Shared contracts

Intended responsibilities:

- Maintain versioned event models and JSON Schemas.
- Define required fields, timestamps, identifiers, provenance, and validation
  rules.
- Keep Edge serialization, API validation, and test fixtures consistent.
- Specify canonicalization and hashing rules if cryptographic event integrity
  is introduced.

### Storage and evidence

Intended responsibilities:

- Use SQLite on the Edge for durable local queuing.
- Use PostgreSQL for central application data.
- Define an evidence-storage interface before adding filesystem or
  object-storage adapters.
- Specify canonical serialization, hashing, chain references, key management,
  and verification semantics before claiming cryptographic integrity.
- Support independent evidence verification with documented trust assumptions.

Ed25519 signatures, chained evidence, filesystem evidence adapters, and future
MinIO/S3 integration are design directions until their implementations and
tests are verified.

## 4. Intended Data Flow

The target telemetry and investigation flow is:

1. A supported host, robot integration, or simulator produces an observation.
2. An Edge collector normalizes the observation into a SecurityEvent.
3. The Edge agent records the event in its durable local queue.
4. The Edge agent batches and signs events when signing is implemented.
5. The API authenticates the sender and validates the batch and event contract.
6. Accepted events are persisted in PostgreSQL.
7. Deterministic detection rules evaluate events and produce alerts.
8. Related alerts and events are assembled into incident timelines.
9. Authorized users export evidence and verify it independently.

Only the API routes, persistence foundation, initial schema skeleton, and
minimal application scaffolds described above are currently evidenced.
The complete end-to-end flow is not yet implemented.

## 5. Trust Boundaries and Security Assumptions

The target design treats:

- Host and robot telemetry as untrusted input.
- Simulator output as simulated data, never proof of physical activity.
- An Edge agent as potentially compromised.
- Network transport as an untrusted boundary.
- API requests as untrusted until authenticated and validated.
- Database and artifact storage as requiring access controls, backup, and
  recovery procedures.
- Browser-side checks as insufficient for authorization.

Planned API controls include device authentication, signature and schema
validation, sequencing and replay defenses, tenant-scope enforcement, and
authorization. Their presence must be verified in implementation and tests
before being described as operational controls.

Cryptographic signatures can support authenticity and integrity only when
key custody, canonicalization, verification, rotation, revocation, and trust
anchors are defined and correctly implemented. A signature alone does not
establish that a telemetry observation is truthful.

## 6. Deployment and Dependencies

The MVP is intended to remain local-first and suitable for local development
and controlled deployments.

The core product should not require Kafka, Kubernetes, external AI APIs, or an
LLM. Additional infrastructure may be evaluated later if measured requirements
justify it.

Docker Compose is the current local development orchestration mechanism.
Production deployment architecture, hardening, and operational requirements
remain separate work.

## 7. Implementation Priorities

The next architectural increments should establish:

1. A finalized, versioned SecurityEvent contract aligned with API models.
2. Explicit provenance validation and deterministic event normalization.
3. Edge identity and enrollment with authentication and revocation.
4. Durable Edge queuing, signing, retries, and authenticated ingestion.
5. Replay protection, sequencing, idempotency, and tenant authorization.
6. Deterministic detection, alerts, incidents, and timelines.
7. Evidence export, documented trust assumptions, and independent verification.
8. Real frontend-to-API integration.
9. Reproducible simulator scenarios and cross-service security tests.

Each capability should be marked implemented only after its code, tests, and
relevant operational behavior have been inspected and verified.
