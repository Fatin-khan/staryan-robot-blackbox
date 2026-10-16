# ADR 0001: Initial technology stack

- **Status:** Accepted for MVP baseline
- **Decision:** Python 3.12+, FastAPI, Pydantic, SQLAlchemy 2, Alembic, PostgreSQL, Next.js, React, strict TypeScript, Docker Compose, SQLite WAL, Ed25519.
- **Context:** Keep private deployment straightforward and maintain testable boundaries.
- **Consequences:** Separate Python environments for Edge and API; share event definitions through `packages/contracts`; no Kafka or required external AI API in MVP.
