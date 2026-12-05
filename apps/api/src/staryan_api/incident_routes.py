"""Authenticated incident investigation and deterministic timeline API."""
# ruff: noqa: B008

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import DateTime, ForeignKey, String, Text, UniqueConstraint, func, select
from sqlalchemy.orm import Mapped, Session, mapped_column

VALID_STATUSES = ("open", "acknowledged", "investigating", "resolved", "closed")
TRANSITIONS = {
    "open": {"acknowledged"},
    "acknowledged": {"investigating", "resolved"},
    "investigating": {"resolved"},
    "resolved": {"investigating", "closed"},
    "closed": set(),
}


def _incident_models(Base: Any):
    class Incident(Base):
        __tablename__ = "incidents"

        incident_id: Mapped[str] = mapped_column(String(36), primary_key=True)
        title: Mapped[str] = mapped_column(String(200), nullable=False)
        description: Mapped[str] = mapped_column(Text, nullable=False, default="")
        status: Mapped[str] = mapped_column(String(24), nullable=False, default="open")
        created_by: Mapped[str] = mapped_column(String(36), nullable=False)
        created_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), nullable=False, server_default=func.now()
        )
        updated_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), nullable=False, server_default=func.now()
        )

    class IncidentEvent(Base):
        __tablename__ = "incident_events"

        association_id: Mapped[str] = mapped_column(String(36), primary_key=True)
        incident_id: Mapped[str] = mapped_column(
            String(36), ForeignKey("incidents.incident_id"), nullable=False, index=True
        )
        source_kind: Mapped[str] = mapped_column(String(24), nullable=False)
        event_id: Mapped[str] = mapped_column(String(36), nullable=False)
        linked_by: Mapped[str] = mapped_column(String(36), nullable=False)
        linked_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), nullable=False, server_default=func.now()
        )

    class IncidentAlert(Base):
        __tablename__ = "incident_alerts"
        __table_args__ = (
            UniqueConstraint(
                "incident_id", "source_kind", "alert_id",
                name="uq_incident_alert_source",
            ),
        )

        association_id: Mapped[str] = mapped_column(String(36), primary_key=True)
        incident_id: Mapped[str] = mapped_column(
            String(36), ForeignKey("incidents.incident_id"), nullable=False, index=True
        )
        source_kind: Mapped[str] = mapped_column(String(24), nullable=False)
        alert_id: Mapped[str] = mapped_column(String(36), nullable=False)
        linked_by: Mapped[str] = mapped_column(String(36), nullable=False)
        linked_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), nullable=False, server_default=func.now()
        )

    class IncidentTimelineEntry(Base):
        __tablename__ = "incident_timeline_entries"

        entry_id: Mapped[str] = mapped_column(String(36), primary_key=True)
        incident_id: Mapped[str] = mapped_column(
            String(36), ForeignKey("incidents.incident_id"), nullable=False, index=True
        )
        actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
        action: Mapped[str] = mapped_column(String(64), nullable=False)
        details: Mapped[str] = mapped_column(Text, nullable=False, default="")
        created_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), nullable=False, server_default=func.now()
        )

    return Incident, IncidentEvent, IncidentAlert, IncidentTimelineEntry


def build_incident_router(Base: Any, get_db: Any, require_api_auth: Any):
    Incident, IncidentEvent, IncidentAlert, IncidentTimelineEntry = _incident_models(Base)
    _, _, _, IdentityAuditLog = __import__(
        "staryan_api.identity_routes", fromlist=["_identity_models"]
    )._identity_models(Base)

    router = APIRouter(prefix="/v1/incidents", tags=["incidents"])

    def require_investigator(
        actor: dict[str, str] = Depends(require_api_auth),
    ) -> dict[str, str]:
        if actor.get("role") not in {"admin", "analyst"}:
            raise HTTPException(
                status_code=403,
                detail="Analyst or administrator role required.",
            )
        return actor


    class IncidentCreate(BaseModel):
        title: str = Field(min_length=1, max_length=200)
        description: str = Field(default="", max_length=10000)

    class IncidentStatusUpdate(BaseModel):
        status: str

    class EventAssociationCreate(BaseModel):
        source_kind: str
        event_id: str = Field(min_length=1, max_length=36)

    class AlertAssociationCreate(BaseModel):
        source_kind: str
        alert_id: str = Field(min_length=1, max_length=36)

    def add_audit(db: Session, actor_id: str, action: str, incident_id: str):
        db.add(IdentityAuditLog(
            audit_id=str(uuid4()),
            actor_id=actor_id,
            action=action[:64],
            subject_id=incident_id,
        ))

    def add_timeline(db: Session, actor_id: str, action: str, incident_id: str, details: str = ""):
        db.add(IncidentTimelineEntry(
            entry_id=str(uuid4()),
            incident_id=incident_id,
            actor_id=actor_id,
            action=action,
            details=details,
        ))

    def require_incident(db: Session, incident_id: str):
        incident = db.get(Incident, incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        return incident

    def serialize(incident: Incident):
        return {
            "incident_id": incident.incident_id,
            "title": incident.title,
            "description": incident.description,
            "status": incident.status,
            "created_by": incident.created_by,
            "created_at": incident.created_at,
            "updated_at": incident.updated_at,
        }

    @router.post("", status_code=201)
    def create_incident(
        body: IncidentCreate,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_investigator),
    ):
        incident_id = str(uuid4())
        incident = Incident(
            incident_id=incident_id,
            title=body.title.strip(),
            description=body.description,
            status="open",
            created_by=actor["user_id"],
        )
        if not incident.title:
            raise HTTPException(status_code=422, detail="Title must not be blank")
        db.add(incident)
        add_timeline(db, actor["user_id"], "incident.created", incident_id, incident.title)
        add_audit(db, actor["user_id"], "incident.created", incident_id)
        db.commit()
        db.refresh(incident)
        return serialize(incident)

    @router.get("")
    def list_incidents(
        limit: int = Query(default=50, ge=1, le=100),
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_api_auth),
    ):
        rows = db.scalars(
            select(Incident).order_by(
                Incident.created_at.desc(), Incident.incident_id
            ).limit(limit)
        ).all()
        return [serialize(row) for row in rows]

    @router.get("/{incident_id}")
    def get_incident(
        incident_id: str,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_api_auth),
    ):
        incident = require_incident(db, incident_id)
        associations = db.scalars(
            select(IncidentEvent).where(
                IncidentEvent.incident_id == incident_id
            ).order_by(IncidentEvent.linked_at, IncidentEvent.association_id)
        ).all()
        alert_associations = db.scalars(
            select(IncidentAlert).where(
                IncidentAlert.incident_id == incident_id
            ).order_by(IncidentAlert.linked_at, IncidentAlert.association_id)
        ).all()

        from staryan_api.main import SecurityAlert, SecurityEventAlert

        alerts = []
        for item in alert_associations:
            model = SecurityAlert if item.source_kind == "telemetry" else SecurityEventAlert
            alert = db.get(model, item.alert_id)
            alerts.append({
                "source_kind": item.source_kind,
                "alert_id": item.alert_id,
                "linked_by": item.linked_by,
                "linked_at": item.linked_at,
                "alert": None if alert is None else {
                    "event_id": alert.event_id,
                    "robot_id": alert.robot_id,
                    "rule_id": alert.rule_id,
                    "severity": alert.severity,
                    "summary": alert.summary,
                    "created_at": alert.created_at,
                },
            })

        return {
            **serialize(incident),
            "events": [
                {
                    "source_kind": item.source_kind,
                    "event_id": item.event_id,
                    "linked_by": item.linked_by,
                    "linked_at": item.linked_at,
                }
                for item in associations
            ],
            "alerts": alerts,
        }

    @router.post("/{incident_id}/events", status_code=201)
    def associate_event(
        incident_id: str,
        body: EventAssociationCreate,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_investigator),
    ):
        incident = require_incident(db, incident_id)
        if incident.status == "closed":
            raise HTTPException(status_code=409, detail="Closed incidents cannot be changed")
        if body.source_kind == "security_event":
            from staryan_api.main import SecurityEvent
            exists = db.get(SecurityEvent, body.event_id) is not None
        elif body.source_kind == "telemetry":
            from staryan_api.main import TelemetryEvent
            exists = db.get(TelemetryEvent, body.event_id) is not None
        else:
            raise HTTPException(
                status_code=422, detail="source_kind must be security_event or telemetry"
            )
        if not exists:
            raise HTTPException(status_code=404, detail="Source event not found")
        duplicate = db.scalar(select(IncidentEvent).where(
            IncidentEvent.incident_id == incident_id,
            IncidentEvent.source_kind == body.source_kind,
            IncidentEvent.event_id == body.event_id,
        ))
        if duplicate is not None:
            raise HTTPException(status_code=409, detail="Event is already associated")
        db.add(IncidentEvent(
            association_id=str(uuid4()),
            incident_id=incident_id,
            source_kind=body.source_kind,
            event_id=body.event_id,
            linked_by=actor["user_id"],
        ))
        add_timeline(
            db, actor["user_id"], "event.associated", incident_id,
            f"{body.source_kind}:{body.event_id}",
        )
        add_audit(db, actor["user_id"], "incident.event_associated", incident_id)
        db.commit()
        return {
            "incident_id": incident_id,
            "source_kind": body.source_kind,
            "event_id": body.event_id,
        }

    @router.post("/{incident_id}/alerts", status_code=201)
    def associate_alert(
        incident_id: str,
        body: AlertAssociationCreate,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_investigator),
    ):
        from staryan_api.main import SecurityAlert, SecurityEventAlert

        incident = require_incident(db, incident_id)
        if incident.status == "closed":
            raise HTTPException(
                status_code=409, detail="Closed incidents cannot be changed"
            )

        if body.source_kind == "telemetry":
            alert_model = SecurityAlert
        elif body.source_kind == "security_event":
            alert_model = SecurityEventAlert
        else:
            raise HTTPException(
                status_code=422,
                detail="source_kind must be telemetry or security_event",
            )

        alert = db.get(alert_model, body.alert_id)
        if alert is None:
            raise HTTPException(
                status_code=404, detail="Security alert not found"
            )

        duplicate = db.scalar(select(IncidentAlert).where(
            IncidentAlert.incident_id == incident_id,
            IncidentAlert.source_kind == body.source_kind,
            IncidentAlert.alert_id == body.alert_id,
        ))
        if duplicate is not None:
            raise HTTPException(
                status_code=409, detail="Alert is already associated"
            )

        db.add(IncidentAlert(
            association_id=str(uuid4()),
            incident_id=incident_id,
            source_kind=body.source_kind,
            alert_id=body.alert_id,
            linked_by=actor["user_id"],
        ))
        add_timeline(
            db, actor["user_id"], "alert.associated", incident_id,
            f"{body.source_kind}:{body.alert_id}",
        )
        add_audit(db, actor["user_id"], "incident.alert_associated", incident_id)
        db.commit()

        return {
            "incident_id": incident_id,
            "source_kind": body.source_kind,
            "alert_id": body.alert_id,
        }

    @router.patch("/{incident_id}/status")
    def update_status(
        incident_id: str,
        body: IncidentStatusUpdate,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_investigator),
    ):
        incident = require_incident(db, incident_id)
        if body.status not in VALID_STATUSES:
            raise HTTPException(status_code=422, detail="Unknown incident status")
        if body.status == incident.status:
            return serialize(incident)
        if body.status not in TRANSITIONS[incident.status]:
            raise HTTPException(
                status_code=409,
                detail=f"Invalid transition: {incident.status} -> {body.status}",
            )
        old_status = incident.status
        incident.status = body.status
        incident.updated_at = datetime.now(UTC)
        add_timeline(
            db, actor["user_id"], "incident.status_changed", incident_id,
            f"{old_status} -> {body.status}",
        )
        add_audit(db, actor["user_id"], "incident.status_changed", incident_id)
        db.commit()
        db.refresh(incident)
        return serialize(incident)

    @router.get("/{incident_id}/timeline")
    def get_timeline(
        incident_id: str,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_api_auth),
    ):
        incident = require_incident(db, incident_id)
        entries = db.scalars(
            select(IncidentTimelineEntry)
            .where(IncidentTimelineEntry.incident_id == incident_id)
            .order_by(IncidentTimelineEntry.created_at, IncidentTimelineEntry.entry_id)
        ).all()
        result = [
            {
                "entry_id": row.entry_id,
                "type": "action",
                "actor_id": row.actor_id,
                "action": row.action,
                "details": row.details,
                "created_at": row.created_at,
                "sort_id": row.entry_id,
            }
            for row in entries
        ]

        def normalized_time(value):
            return value.replace(tzinfo=UTC) if value.tzinfo is None else value

        for row in result:
            if row["action"] == "incident.created":
                row["created_at"] = incident.created_at

        def timeline_sort_key(row):
            if row["action"] == "incident.created":
                return (0, normalized_time(row["created_at"]), row["sort_id"])
            return (1, normalized_time(row["created_at"]), row["sort_id"])

        result.sort(key=timeline_sort_key)
        for row in result:
            row.pop("sort_id")
        return result

    return router