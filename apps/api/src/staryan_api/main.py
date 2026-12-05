
import base64
import json
import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.responses import Response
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

from staryan_api.auth_routes import build_auth_router
from staryan_api.evidence_package import (
    create_evidence_package,
    verify_evidence_package,
)
from staryan_api.identity_routes import _identity_models, build_identity_router
from staryan_api.incident_routes import build_incident_router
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


EdgeNode = _identity_models(Base)[2]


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


class SecurityEventAlert(Base):
    __tablename__ = "security_event_alerts"
    __table_args__ = (
        UniqueConstraint(
            "event_id", "rule_id", name="uq_security_event_alert_event_rule"
        ),
    )

    alert_id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid4())
    )
    event_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("security_events.event_id"),
        nullable=False,
        index=True,
    )
    robot_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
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
    robot_id: str | None
    rule_id: str
    severity: str
    summary: str
    created_at: datetime
    source_kind: str


def get_db():
    with SessionLocal() as session:
        yield session


def detect_security_alert(event: TelemetryEvent) -> SecurityAlert | None:
    """Apply deterministic, observational-only detection rules to legacy telemetry."""
    if event.event_type != "safety.violation":
        return None

    return SecurityAlert(
        event_id=event.event_id,
        robot_id=event.robot_id,
        rule_id="safety-violation-v1",
        severity="HIGH",
        summary="Telemetry reported a safety violation; review the source event.",
    )


def detect_contract_event_alert(event: dict[str, Any]) -> SecurityEventAlert | None:
    """Map known contract event types to deterministic, observational-only alerts."""
    event_type = event.get("event_type")
    rules: dict[str, tuple[str, str, str]] = {
        "safety.violation": (
            "safety-violation-v1",
            "HIGH",
            "A safety violation was reported; review the source security event.",
        ),
        "network.unknown_destination": (
            "unknown-network-destination-v1",
            "HIGH",
            "An unknown network destination was reported; review the source security event.",
        ),
        "process.critical_stopped": (
            "critical-process-stopped-v1",
            "CRITICAL",
            "A critical process was reported stopped; review the source security event.",
        ),
        "motion.command_frequency_anomaly": (
            "abnormal-command-frequency-v1",
            "HIGH",
            "Abnormal command frequency was reported; review the source security event.",
        ),
    }
    rule = rules.get(event_type)
    if rule is None:
        return None

    rule_id, default_severity, summary = rule
    severity = event.get("severity") or default_severity
    return SecurityEventAlert(
        event_id=event["event_id"],
        robot_id=event.get("robot_id"),
        rule_id=rule_id,
        severity=severity,
        summary=summary,
    )


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield


auth_router, require_api_auth = build_auth_router(Base, get_db)

app = FastAPI(
    title="Staryan Robot Blackbox API",
    version="0.3.0",
    description=(
        "Local-first robot security observability and telemetry recording. "
        "Detection records evidence only and never controls robots."
    ),
    lifespan=lifespan,
    dependencies=[Depends(require_api_auth)],
)


def require_ingestion_permission(
    actor: dict[str, str] | None = Depends(require_api_auth),
) -> dict[str, str]:
    """Allow trusted ingestion sources, not read-only human roles."""
    if actor is None or actor.get("role") not in {
        "admin",
        "edge_agent",
        "simulator",
    }:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This role cannot submit events.",
        )
    return actor


@app.get("/health", tags=["operations"])
def health() -> dict[str, str]:
    return {"status": "ok", "service": "staryan-api"}


@app.post(
    "/v1/telemetry/events",
    response_model=TelemetryEventRead,
    status_code=status.HTTP_201_CREATED,
    tags=["telemetry"],
    dependencies=[Depends(require_ingestion_permission)],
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


@app.post(
    "/v1/security-events",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_ingestion_permission)],
)
def create_security_event(
    event: dict[str, Any],
    db: Session = Depends(get_db),  # noqa: B008 - FastAPI dependency injection
    x_edge_node_id: str | None = Header(default=None),
    x_edge_signature: str | None = Header(default=None),
) -> dict[str, Any]:
    # When either Edge header is supplied, require and validate both.
    if x_edge_node_id is not None or x_edge_signature is not None:
        if not x_edge_node_id or not x_edge_signature:
            raise HTTPException(status_code=401, detail="Incomplete Edge Agent signature headers.")
        edge = db.get(EdgeNode, x_edge_node_id)
        if edge is None or not edge.is_active:
            raise HTTPException(status_code=401, detail="Edge Agent is unknown or revoked.")
        if event.get("edge_node_id") != edge.edge_node_id or event.get("robot_id") != edge.robot_id:
            raise HTTPException(
                status_code=401,
                detail="Event identity does not match the enrolled Edge Agent.",
            )
        try:
            public_key = base64.b64decode(edge.public_key, validate=True)
            signature = base64.b64decode(x_edge_signature, validate=True)
            canonical_event = json.dumps(
                event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, canonical_event)
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise HTTPException(
                status_code=401, detail="Invalid Edge Agent event signature."
            ) from exc

    event_id = event.get("event_id")

    # Check duplicates before contract validation so retries remain deterministic.
    # Only an identical document receives the exact response the Edge Agent
    # recognizes as a safe retry after a lost response.
    if isinstance(event_id, str):
        existing = db.get(SecurityEvent, event_id)
        if existing is not None:
            if existing.event_document == event:
                detail = "A security event with this event_id already exists."
            else:
                detail = "An event_id cannot be reused with different content."
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=detail,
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

    # Signed Edge events must advance a durable per-device sequence.
    # Lock the device row so concurrent uploads cannot both accept the same
    # sequence. The sequence update and event insert commit atomically below.
    if x_edge_node_id is not None and x_edge_signature is not None:
        sequence = event.get("sequence")
        if not isinstance(sequence, int) or isinstance(sequence, bool):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Signed Edge events require an integer sequence.",
            )

        locked_edge = db.scalar(
            select(EdgeNode)
            .where(EdgeNode.edge_node_id == x_edge_node_id)
            .with_for_update()
        )
        if locked_edge is None or not locked_edge.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Edge Agent is unknown or revoked.",
            )
        if (
            event.get("edge_node_id") != locked_edge.edge_node_id
            or event.get("robot_id") != locked_edge.robot_id
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Event identity does not match the enrolled Edge Agent.",
            )
        if (
            locked_edge.last_event_sequence is not None
            and sequence <= locked_edge.last_event_sequence
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Edge event sequence must increase monotonically.",
            )

        locked_edge.last_event_sequence = sequence

    record = SecurityEvent(
        event_id=event["event_id"],
        event_document=event,
    )
    db.add(record)

    alert = detect_contract_event_alert(event)
    if alert is not None:
        db.add(alert)

    try:
        # Persist the event and its detection result atomically.
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A security event with this event_id already exists.",
        ) from exc

    db.refresh(record)
    return record.event_document


@app.get("/v1/security-events")
def list_security_events(
    db: Session = Depends(get_db),  # noqa: B008 - FastAPI dependency injection
    limit: int = Query(default=50, ge=1, le=100),
    actor: dict[str, str] = Depends(require_api_auth),  # noqa: B008
) -> list[dict[str, Any]]:
    """List persisted contract-validated security events, newest first."""
    statement = (
        select(SecurityEvent)
        .order_by(SecurityEvent.received_at.desc(), SecurityEvent.event_id)
        .limit(limit)
    )
    records = db.scalars(statement).all()
    return [record.event_document for record in records]


@app.get("/v1/security-events/{event_id}")
def get_security_event(
    event_id: str,
    db: Session = Depends(get_db),  # noqa: B008 - FastAPI dependency injection
    actor: dict[str, str] = Depends(require_api_auth),  # noqa: B008
) -> dict[str, Any]:
    record = db.get(SecurityEvent, event_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security event not found.",
        )
    return record.event_document


@app.post("/v1/evidence/verify", tags=["evidence"])
async def verify_uploaded_evidence(
    request: Request,
    db: Session = Depends(get_db),
    actor: dict[str, str] = Depends(require_api_auth),
) -> dict[str, Any]:
    """Verify an uploaded evidence ZIP's internal consistency, not its origin."""
    package = await request.body()
    if not package:
        raise HTTPException(status_code=400, detail="Upload an evidence ZIP in the request body.")
    if len(package) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Evidence package exceeds the 10 MiB limit.")

    try:
        result = verify_evidence_package(package)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    from staryan_api.identity_routes import _identity_models

    IdentityAuditLog = _identity_models(Base)[3]
    db.add(
        IdentityAuditLog(
            audit_id=str(uuid4()),
            actor_id=actor["user_id"],
            action="evidence.verified",
            subject_id=result["event_id"],
        )
    )
    db.commit()
    return result

@app.get("/v1/security-events/{event_id}/evidence", tags=["evidence"])
def export_security_event_evidence(
    event_id: str,
    db: Session = Depends(get_db),  # noqa: B008 - FastAPI dependency injection
    actor: dict[str, str] = Depends(require_api_auth),  # noqa: B008
) -> Response:
    """Download an integrity-checkable package for a persisted security event."""
    if actor.get("role") not in {"admin", "analyst"}:
        raise HTTPException(
            status_code=403,
            detail="Evidence export requires analyst or administrator access.",
        )
    record = db.get(SecurityEvent, event_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Security event not found.",
        )

    try:
        package = create_evidence_package(record.event_document)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="The stored event could not be packaged as evidence.",
        ) from exc

    from staryan_api.identity_routes import _identity_models

    IdentityAuditLog = _identity_models(Base)[3]
    db.add(
        IdentityAuditLog(
            audit_id=str(uuid4()),
            actor_id=actor["user_id"],
            action="evidence.exported",
            subject_id=event_id,
        )
    )
    db.commit()

    return Response(
        content=package,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="staryan-evidence-{event_id}.zip"'
        },
    )

@app.get(
    "/v1/telemetry/events",
    response_model=list[TelemetryEventRead],
    tags=["telemetry"],
)
def list_telemetry_events(
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    actor: dict[str, str] = Depends(require_api_auth),  # noqa: B008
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
    actor: dict[str, str] = Depends(require_api_auth),  # noqa: B008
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
    actor: dict[str, str] = Depends(require_api_auth),  # noqa: B008
) -> list[dict[str, Any]]:
    telemetry_records = list(
        db.scalars(
            select(SecurityAlert)
            .order_by(SecurityAlert.created_at.desc(), SecurityAlert.alert_id)
            .limit(limit)
        ).all()
    )
    contract_records = list(
        db.scalars(
            select(SecurityEventAlert)
            .order_by(
                SecurityEventAlert.created_at.desc(),
                SecurityEventAlert.alert_id,
            )
            .limit(limit)
        ).all()
    )

    alerts: list[dict[str, Any]] = [
        {
            "alert_id": item.alert_id,
            "event_id": item.event_id,
            "robot_id": item.robot_id,
            "rule_id": item.rule_id,
            "severity": item.severity,
            "summary": item.summary,
            "created_at": item.created_at,
            "source_kind": "telemetry",
        }
        for item in telemetry_records
    ]
    alerts.extend(
        {
            "alert_id": item.alert_id,
            "event_id": item.event_id,
            "robot_id": item.robot_id,
            "rule_id": item.rule_id,
            "severity": item.severity,
            "summary": item.summary,
            "created_at": item.created_at,
            "source_kind": "security_event",
        }
        for item in contract_records
    )

    def sort_time(alert: dict[str, Any]) -> datetime:
        value = alert["created_at"]
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value

    alerts.sort(
        key=lambda item: (sort_time(item), item["alert_id"]),
        reverse=True,
    )
    return alerts[:limit]


@app.get(
    "/v1/alerts/{alert_id}",
    response_model=SecurityAlertRead,
    tags=["alerts"],
)
def get_security_alert(
    alert_id: str,
    db: Annotated[Session, Depends(get_db)],
    actor: dict[str, str] = Depends(require_api_auth),  # noqa: B008
) -> dict[str, Any]:
    telemetry = db.get(SecurityAlert, alert_id)
    if telemetry is not None:
        return {
            "alert_id": telemetry.alert_id,
            "event_id": telemetry.event_id,
            "robot_id": telemetry.robot_id,
            "rule_id": telemetry.rule_id,
            "severity": telemetry.severity,
            "summary": telemetry.summary,
            "created_at": telemetry.created_at,
            "source_kind": "telemetry",
        }

    contract = db.get(SecurityEventAlert, alert_id)
    if contract is not None:
        return {
            "alert_id": contract.alert_id,
            "event_id": contract.event_id,
            "robot_id": contract.robot_id,
            "rule_id": contract.rule_id,
            "severity": contract.severity,
            "summary": contract.summary,
            "created_at": contract.created_at,
            "source_kind": "security_event",
        }

    raise HTTPException(status_code=404, detail="Security alert not found")


identity_router = build_identity_router(Base, get_db, require_api_auth)
incident_router = build_incident_router(Base, get_db, require_api_auth)
app.include_router(identity_router)
app.include_router(incident_router)
app.include_router(auth_router)
