# Docker infrastructure

Root `docker-compose.yml` is the local orchestration entry point. Keep production secrets out of Compose files and `.env.example`; use a deployment-specific secret manager outside local development.
