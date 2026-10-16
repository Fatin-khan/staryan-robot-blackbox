# Repository Engineering Rules

- Read product and plan docs before substantial work.
- Keep Edge, API, web, contracts, and simulator boundaries clear.
- No LLM/external AI API, Kafka, Kubernetes, or automatic robot control in MVP.
- Never execute arbitrary shell commands from remote requests or event data.
- Never transmit Edge private keys or commit secrets, `.env`, credentials, or customer telemetry.
- Preserve REAL/SIMULATED/UNAVAILABLE/UNVERIFIED provenance end-to-end.
- Use UTC, UUIDs, strict typing, explicit errors, and migrations.
- Validate input; enforce authentication, authorization, tenant scope, signatures, sequence, and idempotency.
- Collectors use the shared contract and never write directly to server DB.
- Never silently discard queued events; expose collector/storage failures.
- Call evidence tamper-evident, not tamper-proof.
- Add tests for behavior changes, especially security properties.
- Never claim a check passed unless it actually ran and passed.
- Update `PLANS.md` and `STATUS.md` at each milestone and update architecture/threat docs when decisions change.
- Keep PRs focused and report validation plus known limitations.
