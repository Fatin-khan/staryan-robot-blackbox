FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY apps/api/pyproject.toml ./pyproject.toml
COPY apps/api/alembic.ini ./alembic.ini
COPY apps/api/alembic ./alembic
COPY apps/api/src ./src
COPY packages/contracts ./packages/contracts
RUN pip install --no-cache-dir .
EXPOSE 8000
CMD ["uvicorn", "staryan_api.main:app", "--host", "0.0.0.0", "--port", "8000"]
