# Threat Model — Initial Inventory

## Scope and implementation status

This document records security threats, required controls, and validation priorities for the Staryan Robot Blackbox MVP.

Controls listed below are requirements, not proof of implementation. Verify implementation and test results against source code before claiming a security capability.

The current baseline includes a minimal FastAPI telemetry API, a minimal Edge-agent scaffold, a simulator placeholder, a Next.js scaffold, and an initial event-contract schema. Device enrollment, cryptographic batch verification, persistent offline queuing, comprehensive tenant isolation, and independent evidence verification must not be assumed to exist without verification.

The system is intended for local-first security observability and evidence collection. It must not automatically control, block, or stop robots.

## Assets

- Edge private keys and bootstrap tokens.
- Robot, Edge-agent, and user identities.
- Events and sequence state.
- Local queues and server database.
- Rules, alerts, incidents, and audit logs.
- Evidence artifacts, manifests, and signatures.
- Tenant data and deployment secrets.

## Threats and required controls

The controls below are requirements to validate. Their inclusion does not assert implementation or successful testing.

| Threat | Required control or mitigation | Status |
|---|---|---|
| Bootstrap token theft or reuse | One-time scoped tokens, expiry where feasible, and auditing of failed attempts | Required; implementation unverified |
| Private-key exfiltration | Generate keys locally; never transmit or log private keys; restrict filesystem access | Required; implementation unverified |
| Forged batches | Verify Ed25519 signatures against enrolled device keys | Required; implementation unverified |
| Replay, duplicate events, or sequence rollback | Idempotency, sequence validation, persistent state, and replay tests | Required; implementation unverified |
| Revoked device uploads | Check current device and key status | Required; implementation unverified |
| Cross-tenant access | API authorization, tenant-scoped queries, and negative tests | Required; implementation unverified |
| Malformed or oversized input | Schema validation, payload limits, and explicit error handling | Validate current coverage |
| Offline queue loss | SQLite WAL where applicable, acknowledgment before deletion, and restart/recovery tests | Required for a future persistent queue; implementation unverified |
| Queue exhaustion or corruption | Visible health and alarm states; no silent discard | Required; implementation unverified |
| Evidence modification | Hashes, signatures, manifests, an independent verifier, and tamper tests | Required; implementation unverified |
| Central database compromise | Document the trust limitation; consider external immutable anchoring or WORM storage later | Residual risk |
| Arbitrary command execution | No remote shell or event-driven command execution | Non-goal; verify implementation boundaries |
| Secret leakage | Ignore `.env`, review `.env.example`, and use secret scanning where available | Repository hygiene; revalidate before publication |
| Simulator data mistaken for real data | Preserve and validate provenance across ingestion, storage, UI, and exports | Required; end-to-end behavior unverified |
| False healthy collector status | Represent unavailable and error states explicitly | Required; implementation unverified |
| Audit manipulation | Restrict write and access paths and record sensitive operations | Required; implementation unverified |

## Evidence provenance

The initial event contract distinguishes:

- `source_environment`: `REAL`, `SIMULATOR`, `UNKNOWN`.
- `evidence_status`: `REAL`, `SIMULATED`, `UNAVAILABLE`, `UNVERIFIED`.

These fields represent different concepts and must not be conflated. Their alignment with API validation, persistence, UI rendering, and exports remains to be verified.

Missing, unavailable, simulated, or unverified evidence must not be silently represented as real evidence.

## Security validation priorities

Prioritize validation of:

1. Bootstrap token reuse and scope enforcement.
2. Invalid and revoked device keys.
3. Invalid signatures, replay attempts, and sequence rollback.
4. Tenant isolation and authorization boundaries.
5. Offline queue recovery and acknowledgment behavior, when implemented.
6. Evidence modification detection and independent verification.
7. Secret handling and sensitive-data redaction in logs.

These are validation priorities, not a claim that tests have passed. Record actual results and unresolved gaps separately.

## Assumptions and residual risks

- Device identity and cryptographic trust require a defined enrollment and key-management process.
- A compromised host, database administrator, or attacker controlling all trusted components and storage may be able to alter or destroy evidence.
- Hashes, signatures, and manifests alone do not guarantee that telemetry was truthful at collection time.
- Independent verification and external immutable anchoring can improve detection and accountability but do not eliminate every trust assumption.
- A security control must not be described as implemented solely because it is specified in this document.

## Evidence claim

The intended evidence model is tamper-evident, not tamper-proof. Do not claim cryptographic evidence integrity, trusted device identity, or end-to-end provenance guarantees until the corresponding implementations and tests have been verified.