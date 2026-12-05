import hmac
import os
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import Boolean, CheckConstraint, Index, String, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, Session, mapped_column

_password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class BootstrapRequest(BaseModel):
    bootstrap_key: str = Field(min_length=32, max_length=512)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=256)

    @field_validator("password")
    @classmethod
    def validate_password_policy(cls, value: str) -> str:
        if not any(char.isdigit() for char in value):
            raise ValueError("Password must contain at least one number.")
        if not any(not char.isalnum() and not char.isspace() for char in value):
            raise ValueError("Password must contain at least one symbol.")
        return value

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        value = value.strip().lower()
        if not _EMAIL_PATTERN.fullmatch(value):
            raise ValueError("Enter a valid email address.")
        return value


class RegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=8, max_length=256)

    @field_validator("password")
    @classmethod
    def validate_password_policy(cls, value: str) -> str:
        if not any(char.isdigit() for char in value):
            raise ValueError("Password must contain at least one number.")
        if not any(not char.isalnum() and not char.isspace() for char in value):
            raise ValueError("Password must contain at least one symbol.")
        return value

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        value = value.strip().lower()
        if not _EMAIL_PATTERN.fullmatch(value):
            raise ValueError("Enter a valid email address.")
        return value

class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        value = value.strip().lower()
        if not _EMAIL_PATTERN.fullmatch(value):
            raise ValueError("Enter a valid email address.")
        return value


class UserRoleUpdate(BaseModel):
    role: str = Field(pattern=r"^(admin|analyst|viewer)$")


def _secret(name: str) -> str:
    value = os.environ.get(name, "")
    if len(value) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"{name} must be configured with at least 32 characters.",
        )
    return value


def _issue_token(user_id: str, role: str) -> str:
    now = datetime.now(UTC)
    claims = {
        "sub": user_id,
        "role": role,
        "iat": now,
        "exp": now + timedelta(hours=8),
    }
    return jwt.encode(claims, _secret("AUTH_SECRET"), algorithm="HS256")


def build_auth_router(Base: Any, get_db: Any) -> tuple[APIRouter, Any]:
    class User(Base):
        __tablename__ = "users"
        __table_args__ = (
            CheckConstraint(
                "role IN ('admin', 'analyst', 'viewer')",
                name="ck_users_role",
            ),
            Index(
                "uq_users_single_admin",
                "role",
                unique=True,
                postgresql_where=text("role = 'admin'"),
                sqlite_where=text("role = 'admin'"),
            ),
        )

        user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
        email: Mapped[str] = mapped_column(String(254), unique=True, nullable=False)
        password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
        role: Mapped[str] = mapped_column(String(16), nullable=False)
        is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
        created_at: Mapped[datetime] = mapped_column(
            nullable=False, server_default=func.now()
        )


    def require_api_auth(
        request: Request,
        authorization: str | None = Header(default=None),
        x_simulator_token: str | None = Header(default=None),
        x_edge_node_id: str | None = Header(default=None),
        x_edge_signature: str | None = Header(default=None),
        db: Session = Depends(get_db),
    ) -> dict[str, str] | None:
        path = request.url.path

        # Non-versioned routes such as /health remain public.
        if not path.startswith("/v1/"):
            return None

        # Login is public. Bootstrap additionally requires its secret and
        # the endpoint itself rejects requests after the first user exists.
        if path in {"/v1/auth/login", "/v1/auth/bootstrap", "/v1/auth/register"}:
            return None

        # Edge enrollment authenticates with its one-time enrollment token.
        if request.method == "POST" and path == "/v1/edge/enroll":
            return None

        # Heartbeats authenticate through the enrolled Edge Agent's Ed25519 signature.
        path_parts = path.split("/")
        if (
            request.method == "POST"
            and len(path_parts) == 5
            and path_parts[1:3] == ["v1", "edge"]
            and path_parts[4] == "heartbeat"
        ):
            return None

        # Edge headers only permit reaching the route; the route verifies the signature.
        if (
            request.method == "POST"
            and path == "/v1/security-events"
            and x_edge_node_id is not None
            and x_edge_signature is not None
        ):
            return {"user_id": x_edge_node_id, "role": "edge_agent"}

        # Simulator credentials are limited to event-ingestion POSTs.
        if (
            request.method == "POST"
            and path in {"/v1/security-events", "/v1/telemetry/events"}
        ):
            expected_simulator_token = os.environ.get("SIMULATOR_INGEST_TOKEN", "")
            if (
                len(expected_simulator_token) >= 32
                and x_simulator_token is not None
                and hmac.compare_digest(x_simulator_token, expected_simulator_token)
            ):
                return {"user_id": "simulator", "role": "simulator"}

        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Authentication required.")

        token = authorization.removeprefix("Bearer ").strip()
        # Keep configuration failures (503) distinct from invalid JWTs (401).
        secret = _secret("AUTH_SECRET")
        try:
            claims = jwt.decode(
                token,
                secret,
                algorithms=["HS256"],
                options={"require": ["sub", "role", "iat", "exp"]},
            )
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=401, detail="Invalid or expired session."
            ) from exc

        user = db.get(User, claims.get("sub"))
        if (
            user is None
            or not user.is_active
            or user.role != claims.get("role")
        ):
            raise HTTPException(status_code=401, detail="Session is no longer valid.")

        return {"user_id": user.user_id, "email": user.email, "role": user.role}

    router = APIRouter(tags=["authentication"])

    @router.post("/v1/auth/bootstrap", status_code=status.HTTP_201_CREATED)
    def bootstrap_admin(
        payload: BootstrapRequest,
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        expected = _secret("AUTH_BOOTSTRAP_KEY")
        if not hmac.compare_digest(payload.bootstrap_key, expected):
            raise HTTPException(status_code=403, detail="Invalid bootstrap key.")

        existing = db.scalar(select(User.user_id).limit(1))
        if existing is not None:
            raise HTTPException(
                status_code=409,
                detail="Bootstrap is closed because a user already exists.",
            )

        import uuid

        user = User(
            user_id=str(uuid.uuid4()),
            email=payload.email,
            password_hash=_password_hasher.hash(payload.password),
            role="admin",
            is_active=True,
        )
        db.add(user)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="Bootstrap could not create the initial administrator.",
            ) from exc

        return {"user_id": user.user_id, "email": user.email, "role": user.role}

    @router.post("/v1/auth/register", status_code=status.HTTP_201_CREATED)
    def register(
        payload: RegisterRequest,
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        _secret("AUTH_SECRET")

        import uuid

        user = User(
            user_id=str(uuid.uuid4()),
            email=payload.email,
            password_hash=_password_hasher.hash(payload.password),
            role="viewer",
            is_active=True,
        )
        db.add(user)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="An account with this email address already exists.",
            ) from exc

        return {"user_id": user.user_id, "email": user.email, "role": user.role}
    @router.post("/v1/auth/login")
    def login(
        payload: LoginRequest,
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        # Validate configuration before accepting credentials.
        _secret("AUTH_SECRET")
        user = db.scalar(select(User).where(User.email == payload.email))

        valid = False
        if user is not None and user.is_active:
            try:
                valid = _password_hasher.verify(
                    user.password_hash, payload.password
                )
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                valid = False

        if not valid or user is None:
            raise HTTPException(status_code=401, detail="Invalid email or password.")

        return {"access_token": _issue_token(user.user_id, user.role)}

    @router.get("/v1/auth/me")
    def current_user(
        authorization: str | None = Header(default=None),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Authentication required.")

        token = authorization.removeprefix("Bearer ").strip()
        try:
            claims = jwt.decode(
                token,
                _secret("AUTH_SECRET"),
                algorithms=["HS256"],
                options={"require": ["sub", "role", "iat", "exp"]},
            )
        except (jwt.PyJWTError, HTTPException) as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired session.") from exc

        user = db.get(User, claims.get("sub"))
        if (
            user is None
            or not user.is_active
            or user.role != claims.get("role")
        ):
            raise HTTPException(status_code=401, detail="Session is no longer valid.")

        return {"user_id": user.user_id, "email": user.email, "role": user.role}

    def require_admin(
        actor: dict[str, str] | None = Depends(require_api_auth),
    ) -> dict[str, str]:
        if actor is None or actor.get("role") != "admin":
            raise HTTPException(
                status_code=403,
                detail="Administrator role required.",
            )
        return actor

    def audit_user_action(
        db: Session, actor_id: str, action: str, subject_id: str
    ) -> None:
        from uuid import uuid4

        from staryan_api.identity_routes import _identity_models

        _, _, _, IdentityAuditLog = _identity_models(Base)
        db.add(
            IdentityAuditLog(
                audit_id=str(uuid4()),
                actor_id=actor_id,
                action=action,
                subject_id=subject_id,
            )
        )

    @router.get("/v1/auth/users")
    def list_users(
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_admin),
    ) -> list[dict[str, Any]]:
        users = db.scalars(
            select(User).order_by(User.created_at, User.user_id)
        ).all()
        return [
            {
                "user_id": user.user_id,
                "email": user.email,
                "role": user.role,
                "is_active": user.is_active,
                "created_at": user.created_at,
            }
            for user in users
        ]

    @router.patch("/v1/auth/users/{user_id}/role")
    def update_user_role(
        user_id: str,
        payload: UserRoleUpdate,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_admin),
    ) -> dict[str, Any]:
        target = db.get(User, user_id)
        if target is None:
            raise HTTPException(status_code=404, detail="User not found.")

        if target.role == payload.role:
            return {
                "user_id": target.user_id,
                "email": target.email,
                "role": target.role,
                "is_active": target.is_active,
            }

        if target.role == "admin" and payload.role != "admin":
            raise HTTPException(
                status_code=409,
                detail=(
                    "The sole administrator cannot be demoted. "
                    "Promote another user to transfer administrator access."
                ),
            )

        if payload.role == "admin":
            if not target.is_active:
                raise HTTPException(
                    status_code=409,
                    detail="An inactive user cannot become administrator.",
                )

            current_admin = db.scalar(
                select(User).where(User.role == "admin").limit(1)
            )
            if current_admin is not None and current_admin.user_id != target.user_id:
                current_admin.role = "analyst"
                audit_user_action(
                    db,
                    actor["user_id"],
                    "user.role_changed_to_analyst",
                    current_admin.user_id,
                )
                # Release the unique admin-role index before promoting the target.
                db.flush()

        target.role = payload.role
        audit_user_action(
            db,
            actor["user_id"],
            f"user.role_changed_to_{payload.role}",
            target.user_id,
        )

        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="The role change conflicts with account constraints.",
            ) from exc

        return {
            "user_id": target.user_id,
            "email": target.email,
            "role": target.role,
            "is_active": target.is_active,
        }

    @router.post("/v1/auth/users/{user_id}/deactivate")
    def deactivate_user(
        user_id: str,
        db: Session = Depends(get_db),
        actor: dict[str, str] = Depends(require_admin),
    ) -> dict[str, Any]:
        target = db.get(User, user_id)
        if target is None:
            raise HTTPException(status_code=404, detail="User not found.")

        if target.role == "admin":
            raise HTTPException(
                status_code=409,
                detail="The sole administrator cannot be deactivated.",
            )

        if target.is_active:
            target.is_active = False
            audit_user_action(
                db, actor["user_id"], "user.deactivated", target.user_id
            )
            db.commit()

        return {
            "user_id": target.user_id,
            "email": target.email,
            "role": target.role,
            "is_active": target.is_active,
        }

    return router, require_api_auth
