
import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import (
    JSON,
    DateTime,
    ForeignKey,
    String,
    UniqueConstraint,
    create_engine,
    func,
    select,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    sessionmaker,
)

from staryan_api.security_event_contract import ValidationError as SecurityEventValidationError
from staryan_api.security_event_contract import validate_security_event

DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./staryan_dev.db")

engine_options: dict[str, Any] = {"pool_pre_ping": True}
if DATABASE_URL.startswith("sqlite"):
    engine_options["connect_args"] = {"check_same_thread": False}

engine = create_engine(DATABASE_URL, **engine_options)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class TelemetryEvent(Base):
    __tablename__ = "telemetry_events"

    event_id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid4())
    )
    robot_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class SecurityEvent(Base):
    __tablename__ = "security_events"

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    event_document: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )


class SecurityAlert(Base):
    __tablename__ = "security_alerts"
    __table_args__ = (
        UniqueConstraint("event_id", "rule_id", name="uq_security_alert_event_rule"),
    )

    alert_id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid4())
    )
    event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("telemetry_events.event_id"), nullable=False, index=True
    )
    robot_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    summary: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(UTC),
    )


class TelemetryEventCreate(BaseModel):
    robot_id: str = Field(min_length=1, max_length=128)
    event_type: str = Field(min_length=1, max_length=128)
    observed_at: datetime
    source: str = Field(min_length=1, max_length=64)
    payload: dict[str, Any]


class TelemetryEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event_id: str
    robot_id: str
    event_type: str
    observed_at: datetime
    source: str
    payload: dict[str, Any]
    created_at: datetime


class SecurityAlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    alert_id: str
    event_id: str
    robot_id: str
    rule_id: str
    severity: str
    summary: str
    created_at: datetime


def get_db():
    with SessionLocal() as session:
        yield session


def detect_security_alert(event: TelemetryEvent) -> SecurityAlert | None:
    """Apply deterministic, observational-only detection rules."""
    if event.event_type != "safety.violation":
        return None

    return SecurityAlert(
        event_id=event.event_id,
        robot_id=event.robot_id,
        rule_id="safety-violation-v1",
        severity="HIGH",
        summary="Telemetry reported a safety violation; review the source event.",
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield


app = FastAPI(
    title="Staryan Robot Blackbox API",
    version="0.3.0",
    description=(
        "Local-first robot security observability and telemetry recording. "
        "Detection records evidence only and never controls robots."
    ),
    lifespan=lifespan,
)


@app.get("/health", tags=["operations"])
def health() -> dict[str, str]:
    return {"status": "ok", "service": "staryan-api"}


@app.post(
    "/v1/telemetry/events",
    response_model=TelemetryEventRead,
    status_code=status.HTTP_201_CREATED,
    tags=["telemetry"],
)
def create_telemetry_event(
    event: TelemetryEventCreate,
    db: Annotated[Session, Depends(get_db)],
) -> TelemetryEvent:
    record = TelemetryEvent(**event.model_dump())
    try:
        db.add(record)
        db.flush()

        alert = detect_security_alert(record)
        if alert is not None:
            db.add(alert)

        # Event and any resulting alert commit as one transaction.
        db.commit()
        db.refresh(record)
    except Exception:
        db.rollback()
        raise

    return record


@app.post("/v1/security-events", status_code=status.HTTP_201_CREATED)
def create_security_event(
    event: dict[str, Any],
    db: Session = Depends(get_db),  # noqa: B008 - FastAPI dependency injection
) -> dict[str, Any]:
    event_id = event.get("event_id")

    # Duplicate IDs always conflict, even when the submitted body is otherwise invalid.
    if isinstance(event_id, str) and db.get(SecurityEvent, event_id) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A security event with this event_id already exists.",
        )

    try:
        validate_security_event(event)
    except SecurityEventValidationError as exc:
        error_path = ".".join(str(part) for part in exc.absolute_path)
        detail: dict[str, str] = {
            "message": "Security event does not match the shared contract."
        }
        if error_path:
            detail["path"] = error_path
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=detail,
        ) from exc

    record = SecurityEvent(
        event_id=event["event_id"],
        event_document=event,
    )
    db.add(record)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A security event with this event_id already exists.",
        ) from exc

    db.refresh(record)
    return record.event_document


@app.get("/v1/security-events/{event_id}")
def get_security_event(
    event_id: str,
    db: Session = Depends(get_db),  # noqa: B008 - FastAPI dependency injection
) -> dict[str, Any]:
    record = db.get(SecurityEvent, event_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security event not found.",
        )
    return record.event_document


@app.get(
    "/v1/telemetry/events",
    response_model=list[TelemetryEventRead],
    tags=["telemetry"],
)
def list_telemetry_events(
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> list[TelemetryEvent]:
    statement = (
        select(TelemetryEvent)
        .order_by(TelemetryEvent.created_at.desc(), TelemetryEvent.event_id)
        .limit(limit)
    )
    return list(db.scalars(statement).all())


@app.get(
    "/v1/telemetry/events/{event_id}",
    response_model=TelemetryEventRead,
    tags=["telemetry"],
)
def get_telemetry_event(
    event_id: str,
    db: Annotated[Session, Depends(get_db)],
) -> TelemetryEvent:
    record = db.get(TelemetryEvent, event_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Telemetry event not found")
    return record


@app.get(
    "/v1/alerts",
    response_model=list[SecurityAlertRead],
    tags=["alerts"],
)
def list_security_alerts(
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> list[SecurityAlert]:
    statement = (
        select(SecurityAlert)
        .order_by(SecurityAlert.created_at.desc(), SecurityAlert.alert_id)
        .limit(limit)
    )
    return list(db.scalars(statement).all())


@app.get(
    "/v1/alerts/{alert_id}",
    response_model=SecurityAlertRead,
    tags=["alerts"],
)
def get_security_alert(
    alert_id: str,
    db: Annotated[Session, Depends(get_db)],
) -> SecurityAlert:
    record = db.get(SecurityAlert, alert_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Security alert not found")
    return record
