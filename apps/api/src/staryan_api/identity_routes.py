import base64
import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from functools import cache
from typing import Any
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, Session, mapped_column


@cache
def _identity_models(Base: Any):
    class Robot(Base):
        __tablename__ = "robots"

        robot_id: Mapped[str] = mapped_column(String(36), primary_key=True)
        name: Mapped[str] = mapped_column(String(128), nullable=False)
        organization_id: Mapped[str | None] = mapped_column(String(36))
        site_id: Mapped[str | None] = mapped_column(String(36))
        is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
        created_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), nullable=False, server_default=func.now()
        )

    class EnrollmentToken(Base):
        __tablename__ = "edge_enrollment_tokens"

        token_id: Mapped[str] = mapped_column(String(36), primary_key=True)
        robot_id: Mapped[str] = mapped_column(
            String(36), ForeignKey("robots.robot_id"), nullable=False, index=True
        )
        token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
        issued_by: Mapped[str] = mapped_column(String(36), nullable=False)
        expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
        used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
        created_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), nullable=False, server_default=func.now()
        )

    class EdgeNode(Base):
        __tablename__ = "edge_nodes"

        edge_node_id: Mapped[str] = mapped_column(String(36), primary_key=True)
        robot_id: Mapped[str] = mapped_column(
            String(36), ForeignKey("robots.robot_id"), nullable=False, index=True
        )
        name: Mapped[str] = mapped_column(String(128), nullable=False)
        public_key: Mapped[str] = mapped_column(String(128), nullable=False)
        is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
        enrolled_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), nullable=False, server_default=func.now()
        )
        last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
        last_event_sequence: Mapped[int | None] = mapped_column(Integer, nullable=True)

    class IdentityAuditLog(Base):
        __tablename__ = "identity_audit_logs"

        audit_id: Mapped[str] = mapped_column(String(36), primary_key=True)
        actor_id: Mapped[str] = mapped_column(String(36), nullable=False)
        action: Mapped[str] = mapped_column(String(64), nullable=False)
        subject_id: Mapped[str] = mapped_column(String(36), nullable=False)
        created_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), nullable=False, server_default=func.now()
        )

    return Robot, EnrollmentToken, EdgeNode, IdentityAuditLog


@cache
def _organization_site_models(Base: Any):
    class Organization(Base):
        __tablename__ = "organizations"

        organization_id: Mapped[str] = mapped_column(String(36), primary_key=True)
        name: Mapped[str] = mapped_column(String(128), nullable=False)
        created_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), nullable=False, server_default=func.now()
        )

    class Site(Base):
        __tablename__ = "sites"

        site_id: Mapped[str] = mapped_column(String(36), primary_key=True)
        organization_id: Mapped[str | None] = mapped_column(
            String(36), ForeignKey("organizations.organization_id"), nullable=True, index=True
        )
        name: Mapped[str] = mapped_column(String(128), nullable=False)
        created_at: Mapped[datetime] = mapped_column(
            DateTime(timezone=True), nullable=False, server_default=func.now()
        )

    return Organization, Site


def build_identity_router(Base: Any, get_db: Any, require_api_auth: Any):
    Robot, EnrollmentToken, EdgeNode, IdentityAuditLog = _identity_models(Base)
    Organization, Site = _organization_site_models(Base)
    class OrganizationCreate(BaseModel):
        name: str = Field(min_length=1, max_length=128)

    class SiteCreate(BaseModel):
        name: str = Field(min_length=1, max_length=128)
        organization_id: str | None = None

    class RobotCreate(BaseModel):
        name: str = Field(min_length=1, max_length=128)
        organization_id: str | None = None
        site_id: str | None = None

    class EnrollmentTokenCreate(BaseModel):
        expires_in_minutes: int = Field(default=30, ge=1, le=1440)

    class EnrollRequest(BaseModel):
        token: str = Field(min_length=32, max_length=512)
        name: str = Field(min_length=1, max_length=128)
        public_key: str = Field(min_length=40, max_length=128)

    class HeartbeatRequest(BaseModel):
        timestamp: datetime
        signature: str = Field(min_length=80, max_length=128)

    router = APIRouter(prefix="/v1", tags=["robot identity"])

    def require_admin(
        actor: dict[str, str] | None = Depends(require_api_auth),
    ) -> dict[str, str]:
        if actor is None or actor.get("role") != "admin":
            raise HTTPException(status_code=403, detail="Administrator role required.")
        return actor

    def audit(
        db: Session, actor_id: str, action: str, subject_id: str
    ) -> None:
        db.add(
            IdentityAuditLog(
                audit_id=str(uuid4()),
                actor_id=actor_id,
                action=action,
                subject_id=subject_id,
            )
        )

    @router.get("/organizations")
    def list_organizations(
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_api_auth),
    ) -> list[dict[str, Any]]:
        records = db.scalars(
            select(Organization).order_by(Organization.name, Organization.organization_id)
        ).all()
        return [
            {
                "organization_id": item.organization_id,
                "name": item.name,
                "created_at": item.created_at,
            }
            for item in records
        ]

    @router.post("/organizations", status_code=status.HTTP_201_CREATED)
    def create_organization(
        payload: OrganizationCreate,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_admin),
    ) -> dict[str, Any]:
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=422, detail="Organization name cannot be blank.")
        item = Organization(organization_id=str(uuid4()), name=name)
        db.add(item)
        audit(db, actor["user_id"], "organization.created", item.organization_id)
        db.commit()
        return {
            "organization_id": item.organization_id,
            "name": item.name,
            "created_at": item.created_at,
        }

    @router.get("/sites")
    def list_sites(
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_api_auth),
    ) -> list[dict[str, Any]]:
        records = db.scalars(select(Site).order_by(Site.name, Site.site_id)).all()
        return [
            {
                "site_id": item.site_id,
                "organization_id": item.organization_id,
                "name": item.name,
                "created_at": item.created_at,
            }
            for item in records
        ]

    @router.post("/sites", status_code=status.HTTP_201_CREATED)
    def create_site(
        payload: SiteCreate,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_admin),
    ) -> dict[str, Any]:
        name = payload.name.strip()
        if not name:
            raise HTTPException(status_code=422, detail="Site name cannot be blank.")
        if payload.organization_id is not None and db.get(
            Organization, payload.organization_id
        ) is None:
            raise HTTPException(status_code=404, detail="Organization not found.")
        item = Site(
            site_id=str(uuid4()),
            organization_id=payload.organization_id,
            name=name,
        )
        db.add(item)
        audit(db, actor["user_id"], "site.created", item.site_id)
        db.commit()
        return {
            "site_id": item.site_id,
            "organization_id": item.organization_id,
            "name": item.name,
            "created_at": item.created_at,
        }

    @router.get("/robots")
    def list_robots(
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_api_auth),
    ) -> list[dict[str, Any]]:
        records = db.scalars(
            select(Robot).order_by(Robot.created_at.desc(), Robot.robot_id)
        ).all()
        return [
            {
                "robot_id": robot.robot_id,
                "name": robot.name,
                "organization_id": robot.organization_id,
                "site_id": robot.site_id,
                "is_active": robot.is_active,
                "created_at": robot.created_at,
            }
            for robot in records
        ]

    @router.post("/robots", status_code=status.HTTP_201_CREATED)
    def create_robot(
        payload: RobotCreate,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_admin),
    ) -> dict[str, Any]:
        if payload.organization_id is not None and db.get(
            Organization, payload.organization_id
        ) is None:
            raise HTTPException(status_code=404, detail="Organization not found.")

        site = None
        if payload.site_id is not None:
            site = db.get(Site, payload.site_id)
            if site is None:
                raise HTTPException(status_code=404, detail="Site not found.")
            if (
                site.organization_id is not None
                and site.organization_id != payload.organization_id
            ):
                raise HTTPException(
                    status_code=422,
                    detail="Site belongs to a different organization.",
                )

        robot = Robot(
            robot_id=str(uuid4()),
            name=payload.name.strip(),
            organization_id=payload.organization_id,
            site_id=payload.site_id,
            is_active=True,
        )
        if not robot.name:
            raise HTTPException(status_code=422, detail="Robot name cannot be blank.")

        db.add(robot)
        audit(db, actor["user_id"], "robot.created", robot.robot_id)
        db.commit()
        return {
            "robot_id": robot.robot_id,
            "name": robot.name,
            "organization_id": robot.organization_id,
            "site_id": robot.site_id,
            "is_active": robot.is_active,
        }

    @router.post(
        "/robots/{robot_id}/enrollment-tokens",
        status_code=status.HTTP_201_CREATED,
    )
    def create_enrollment_token(
        robot_id: str,
        payload: EnrollmentTokenCreate,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_admin),
    ) -> dict[str, Any]:
        robot = db.get(Robot, robot_id)
        if robot is None:
            raise HTTPException(status_code=404, detail="Robot not found.")
        if not robot.is_active:
            raise HTTPException(status_code=409, detail="Robot is inactive.")

        plaintext = secrets.token_urlsafe(48)
        now = datetime.now(UTC)
        token = EnrollmentToken(
            token_id=str(uuid4()),
            robot_id=robot_id,
            token_hash=hashlib.sha256(plaintext.encode("utf-8")).hexdigest(),
            issued_by=actor["user_id"],
            expires_at=now + timedelta(minutes=payload.expires_in_minutes),
        )
        db.add(token)
        audit(db, actor["user_id"], "enrollment_token.created", token.token_id)
        db.commit()

        # The plaintext token is returned once; only its SHA-256 hash is persisted.
        return {
            "token_id": token.token_id,
            "robot_id": robot_id,
            "token": plaintext,
            "expires_at": token.expires_at.isoformat(),
            "single_use": True,
        }

    @router.get("/edge-nodes")
    def list_edge_nodes(
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_api_auth),
    ) -> list[dict[str, Any]]:
        records = db.scalars(
            select(EdgeNode).order_by(EdgeNode.enrolled_at.desc(), EdgeNode.edge_node_id)
        ).all()
        return [
            {
                "edge_node_id": edge.edge_node_id,
                "robot_id": edge.robot_id,
                "name": edge.name,
                "is_active": edge.is_active,
                "enrolled_at": edge.enrolled_at,
                "last_heartbeat_at": edge.last_heartbeat_at,
                "last_event_sequence": edge.last_event_sequence,
            }
            for edge in records
        ]

    @router.post("/edge/enroll", status_code=status.HTTP_201_CREATED)
    def enroll_edge(
        payload: EnrollRequest,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        token_hash = hashlib.sha256(payload.token.encode("utf-8")).hexdigest()
        token = db.scalar(
            select(EnrollmentToken)
            .where(EnrollmentToken.token_hash == token_hash)
            .with_for_update()
        )
        now = datetime.now(UTC)

        if token is None or token.used_at is not None:
            raise HTTPException(
                status_code=401, detail="Enrollment token is invalid or already used."
            )

        expires_at = token.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        if expires_at <= now:
            raise HTTPException(status_code=401, detail="Enrollment token has expired.")

        robot = db.get(Robot, token.robot_id)
        if robot is None or not robot.is_active:
            raise HTTPException(status_code=403, detail="Robot is inactive or unavailable.")

        try:
            public_key_bytes = base64.b64decode(payload.public_key, validate=True)
            if len(public_key_bytes) != 32:
                raise ValueError("Ed25519 public keys must be 32 bytes.")
            Ed25519PublicKey.from_public_bytes(public_key_bytes)
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=422, detail="Invalid Ed25519 public key.") from exc

        edge = EdgeNode(
            edge_node_id=str(uuid4()),
            robot_id=token.robot_id,
            name=payload.name.strip(),
            public_key=payload.public_key,
            is_active=True,
        )
        if not edge.name:
            raise HTTPException(status_code=422, detail="Agent name cannot be blank.")

        token.used_at = now
        db.add(edge)
        audit(db, token.issued_by, "edge.enrolled", edge.edge_node_id)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=409, detail="Enrollment could not be completed."
            ) from exc

        return {
            "edge_node_id": edge.edge_node_id,
            "robot_id": edge.robot_id,
            "name": edge.name,
            "enrolled_at": now.isoformat(),
        }

    @router.post("/edge/{edge_node_id}/heartbeat")
    def edge_heartbeat(
        edge_node_id: str,
        payload: HeartbeatRequest,
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        edge = db.get(EdgeNode, edge_node_id)
        if edge is None or not edge.is_active:
            raise HTTPException(status_code=401, detail="Edge Agent is unknown or revoked.")

        timestamp = payload.timestamp
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        now = datetime.now(UTC)
        if abs((now - timestamp.astimezone(UTC)).total_seconds()) > 300:
            raise HTTPException(status_code=401, detail="Heartbeat timestamp is stale.")

        try:
            key_bytes = base64.b64decode(edge.public_key, validate=True)
            signature = base64.b64decode(payload.signature, validate=True)
            signed_message = (
                f"staryan-heartbeat-v1\n{edge_node_id}\n"
                f"{payload.timestamp.isoformat()}"
            ).encode()
            Ed25519PublicKey.from_public_bytes(key_bytes).verify(
                signature, signed_message
            )
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise HTTPException(status_code=401, detail="Invalid heartbeat signature.") from exc

        edge.last_heartbeat_at = now
        db.commit()
        return {
            "edge_node_id": edge.edge_node_id,
            "status": "ok",
            "last_heartbeat_at": now.isoformat(),
        }

    @router.post("/edge/{edge_node_id}/revoke")
    def revoke_edge(
        edge_node_id: str,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_admin),
    ) -> dict[str, Any]:
        edge = db.get(EdgeNode, edge_node_id)
        if edge is None:
            raise HTTPException(status_code=404, detail="Edge Agent not found.")
        if edge.is_active:
            edge.is_active = False
            audit(db, actor["user_id"], "edge.revoked", edge_node_id)
            db.commit()
        return {"edge_node_id": edge_node_id, "is_active": edge.is_active}

    return router
