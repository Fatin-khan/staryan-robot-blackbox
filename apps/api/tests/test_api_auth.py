import base64
import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from staryan_api.main import Base, app, get_db

TEST_AUTH_SECRET = "test-only-auth-secret-0123456789-ABC"
TEST_BOOTSTRAP_KEY = "test-only-bootstrap-key-0123456789-XYZ"
TEST_SIMULATOR_TOKEN = "test-only-simulator-token-0123456789"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("AUTH_SECRET", TEST_AUTH_SECRET)
    monkeypatch.setenv("AUTH_BOOTSTRAP_KEY", TEST_BOOTSTRAP_KEY)
    monkeypatch.delenv("SIMULATOR_INGEST_TOKEN", raising=False)

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    test_session_local = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    Base.metadata.create_all(bind=engine)
    had_test_session_local = hasattr(app.state, 'test_session_local')
    previous_test_session_local = getattr(app.state, 'test_session_local', None)
    app.state.test_session_local = test_session_local

    def override_get_db():
        with test_session_local() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db

    # Deliberately do NOT override require_api_auth in this test suite.
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_db, None)
        if had_test_session_local:
            app.state.test_session_local = previous_test_session_local
        elif hasattr(app.state, 'test_session_local'):
            delattr(app.state, 'test_session_local')
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def bootstrap_admin(client: TestClient) -> None:
    response = client.post(
        "/v1/auth/bootstrap",
        json={
            "bootstrap_key": TEST_BOOTSTRAP_KEY,
            "email": "auth-test@example.com",
            "password": "Test-password-123!",
        },
    )
    assert response.status_code == 201, response.text


def login(client: TestClient) -> str:
    response = client.post(
        "/v1/auth/login",
        json={
            "email": "auth-test@example.com",
            "password": "Test-password-123!",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def valid_security_event() -> dict:
    return {
        "event_id": str(uuid4()),
        "organization_id": "11111111-1111-4111-8111-111111111111",
        "site_id": None,
        "robot_id": "22222222-2222-4222-8222-222222222222",
        "edge_node_id": None,
        "source_type": "simulator",
        "source_name": "auth-test-simulator",
        "source_environment": "SIMULATOR",
        "event_type": "motion.observed",
        "observed_at": datetime.now(UTC).isoformat(),
        "received_at": None,
        "sequence": 0,
        "severity": "INFO",
        "evidence_status": "SIMULATED",
        "attributes": {"test": True},
        "schema_version": "1.0.0",
        "previous_hash": None,
        "event_hash": None,
    }


def test_health_is_public_and_protected_routes_reject_anonymous_requests(client):
    health = client.get("/health")
    assert health.status_code == 200

    requests = [
        ("GET", "/v1/security-events"),
        ("GET", "/v1/alerts"),
        ("GET", "/v1/telemetry/events"),
        ("GET", "/v1/auth/me"),
        ("GET", f"/v1/security-events/{uuid4()}/evidence"),
        ("POST", "/v1/evidence/verify"),
    ]

    for method, path in requests:
        response = client.request(method, path)
        assert response.status_code == 401, (
            f"{method} {path}: expected 401, got "
            f"{response.status_code}: {response.text}"
        )


def test_bootstrap_is_one_time_and_login_authorizes_api_requests(client):
    bootstrap_admin(client)

    second_bootstrap = client.post(
        "/v1/auth/bootstrap",
        json={
            "bootstrap_key": TEST_BOOTSTRAP_KEY,
            "email": "second-admin@example.com",
            "password": "Another-password-456!",
        },
    )
    assert second_bootstrap.status_code == 409

    token = login(client)
    headers = {"Authorization": f"Bearer {token}"}

    me = client.get("/v1/auth/me", headers=headers)
    assert me.status_code == 200, me.text
    assert me.json()["email"] == "auth-test@example.com"
    assert me.json()["role"] == "admin"

    for path in (
        "/v1/security-events",
        "/v1/alerts",
        "/v1/telemetry/events",
    ):
        response = client.get(path, headers=headers)
        assert response.status_code == 200, (
            f"GET {path}: {response.status_code}: {response.text}"
        )


def test_simulator_token_allows_ingestion_only(client, monkeypatch):
    monkeypatch.setenv("SIMULATOR_INGEST_TOKEN", TEST_SIMULATOR_TOKEN)
    headers = {"X-Simulator-Token": TEST_SIMULATOR_TOKEN}

    security_response = client.post(
        "/v1/security-events",
        json=valid_security_event(),
        headers=headers,
    )
    assert security_response.status_code == 201, security_response.text

    telemetry_response = client.post(
        "/v1/telemetry/events",
        json={
            "robot_id": "sim-robot-auth-test",
            "event_type": "motion.observed",
            "observed_at": datetime.now(UTC).isoformat(),
            "source": "simulator",
            "payload": {"test": True},
        },
        headers=headers,
    )
    assert telemetry_response.status_code == 201, telemetry_response.text

    for path in (
        "/v1/security-events",
        "/v1/alerts",
        "/v1/telemetry/events",
    ):
        response = client.get(path, headers=headers)
        assert response.status_code == 401, (
            f"Simulator token must not authorize GET {path}; got "
            f"{response.status_code}"
        )


def test_invalid_simulator_token_is_rejected(client, monkeypatch):
    monkeypatch.setenv("SIMULATOR_INGEST_TOKEN", TEST_SIMULATOR_TOKEN)

    response = client.post(
        "/v1/security-events",
        json=valid_security_event(),
        headers={"X-Simulator-Token": "wrong-simulator-token"},
    )
    assert response.status_code == 401

def test_anonymous_ingestion_requires_credentials(client, monkeypatch):
    monkeypatch.delenv("SIMULATOR_INGEST_TOKEN", raising=False)

    security_response = client.post(
        "/v1/security-events",
        json=valid_security_event(),
    )
    assert security_response.status_code == 401, security_response.text

    telemetry_response = client.post(
        "/v1/telemetry/events",
        json={
            "robot_id": "anonymous-auth-test-robot",
            "event_type": "motion.observed",
            "observed_at": datetime.now(UTC).isoformat(),
            "source": "simulator",
            "payload": {"test": True},
        },
    )
    assert telemetry_response.status_code == 401, telemetry_response.text


def test_robot_enrollment_signed_heartbeat_and_revocation(client):
    bootstrap_admin(client)
    headers = {"Authorization": f"Bearer {login(client)}"}

    # Only an authenticated administrator may register a robot.
    anonymous = client.post("/v1/robots", json={"name": "identity-test-robot"})
    assert anonymous.status_code == 401

    created = client.post(
        "/v1/robots",
        headers=headers,
        json={
            "name": "identity-test-robot",
            "organization_id": None,
            "site_id": None,
        },
    )
    assert created.status_code == 201, created.text
    robot_id = created.json()["robot_id"]
    assert "robot.created" in _recovered_audit_actions(client, robot_id)

    token_response = client.post(
        f"/v1/robots/{robot_id}/enrollment-tokens",
        headers=headers,
        json={"expires_in_minutes": 10},
    )
    assert token_response.status_code == 201, token_response.text
    enrollment_token = token_response.json()["token"]
    assert token_response.json()["single_use"] is True
    token_id = token_response.json()["token_id"]
    assert "enrollment_token.created" in _recovered_audit_actions(client, token_id)

    private_key = Ed25519PrivateKey.generate()
    public_key_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_key = base64.b64encode(public_key_bytes).decode("ascii")

    enrolled = client.post(
        "/v1/edge/enroll",
        json={
            "token": enrollment_token,
            "name": "identity-test-edge",
            "public_key": public_key,
        },
    )
    assert enrolled.status_code == 201, enrolled.text
    edge_id = enrolled.json()["edge_node_id"]
    assert enrolled.json()["robot_id"] == robot_id
    assert "edge.enrolled" in _recovered_audit_actions(client, edge_id)

    # The same enrollment token must not enroll another Edge Agent.
    replay = client.post(
        "/v1/edge/enroll",
        json={
            "token": enrollment_token,
            "name": "identity-test-edge-replay",
            "public_key": public_key,
        },
    )
    assert replay.status_code == 401, replay.text

    timestamp = datetime.now(UTC).isoformat()
    message = f"staryan-heartbeat-v1\n{edge_id}\n{timestamp}".encode()
    signature = base64.b64encode(private_key.sign(message)).decode("ascii")
    heartbeat_payload = {"timestamp": timestamp, "signature": signature}

    bad_signature = client.post(
        f"/v1/edge/{edge_id}/heartbeat",
        json={
            "timestamp": timestamp,
            "signature": base64.b64encode(b"\x00" * 64).decode("ascii"),
        },
    )
    assert bad_signature.status_code == 401, bad_signature.text

    heartbeat = client.post(
        f"/v1/edge/{edge_id}/heartbeat",
        json=heartbeat_payload,
    )
    assert heartbeat.status_code == 200, heartbeat.text
    assert heartbeat.json()["status"] == "ok"

    revoked = client.post(
        f"/v1/edge/{edge_id}/revoke",
        headers=headers,
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["is_active"] is False
    assert "edge.revoked" in _recovered_audit_actions(client, edge_id)

    heartbeat_after_revocation = client.post(
        f"/v1/edge/{edge_id}/heartbeat",
        json=heartbeat_payload,
    )
    assert heartbeat_after_revocation.status_code == 401


def test_edge_signed_event_ingestion_and_revocation(client):
    bootstrap_admin(client)
    admin_headers = {"Authorization": f"Bearer {login(client)}"}

    robot_response = client.post(
        "/v1/robots",
        headers=admin_headers,
        json={"name": "signed-ingestion-test-robot"},
    )
    assert robot_response.status_code == 201, robot_response.text
    robot_id = robot_response.json()["robot_id"]

    token_response = client.post(
        f"/v1/robots/{robot_id}/enrollment-tokens",
        headers=admin_headers,
        json={"expires_in_minutes": 10},
    )
    assert token_response.status_code == 201, token_response.text

    private_key = Ed25519PrivateKey.generate()
    public_key = base64.b64encode(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")

    enrollment = client.post(
        "/v1/edge/enroll",
        json={
            "token": token_response.json()["token"],
            "name": "signed-ingestion-test-edge",
            "public_key": public_key,
        },
    )
    assert enrollment.status_code == 201, enrollment.text
    edge_id = enrollment.json()["edge_node_id"]

    def signed_headers(event):
        canonical = json.dumps(
            event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return {
            "X-Edge-Node-Id": edge_id,
            "X-Edge-Signature": base64.b64encode(
                private_key.sign(canonical)
            ).decode("ascii"),
        }

    event = valid_security_event()
    event["event_id"] = str(uuid4())
    event["robot_id"] = robot_id
    event["edge_node_id"] = edge_id

    # Incomplete Edge headers must not authorize ingestion.
    incomplete_headers = client.post(
        "/v1/security-events",
        json=event,
        headers={"X-Edge-Node-Id": edge_id},
    )
    assert incomplete_headers.status_code == 401, incomplete_headers.text

    # Invalid signatures must be rejected even when both headers exist.
    invalid_signature_headers = {
        "X-Edge-Node-Id": edge_id,
        "X-Edge-Signature": base64.b64encode(bytes(64)).decode("ascii"),
    }
    invalid_signature = client.post(
        "/v1/security-events",
        json=event,
        headers=invalid_signature_headers,
    )
    assert invalid_signature.status_code == 401, invalid_signature.text

    accepted = client.post(
        "/v1/security-events",
        json=event,
        headers=signed_headers(event),
    )
    assert accepted.status_code == 201, accepted.text
    assert accepted.json() == event

    # Exact retries are safe when the original response was lost.
    exact_retry = client.post(
        "/v1/security-events",
        json=event,
        headers=signed_headers(event),
    )
    assert exact_retry.status_code == 409
    assert exact_retry.json()["detail"] == (
        "A security event with this event_id already exists."
    )

    # A new event must advance the sequence.
    next_event = dict(event)
    next_event["event_id"] = str(uuid4())
    next_event["sequence"] = event["sequence"] + 1
    next_response = client.post(
        "/v1/security-events",
        json=next_event,
        headers=signed_headers(next_event),
    )
    assert next_response.status_code == 201, next_response.text

    # A new event ID cannot replay a previously accepted sequence.
    replayed_event = dict(event)
    replayed_event["event_id"] = str(uuid4())
    replay = client.post(
        "/v1/security-events",
        json=replayed_event,
        headers=signed_headers(replayed_event),
    )
    assert replay.status_code == 409, replay.text
    assert replay.json()["detail"] == (
        "Edge event sequence must increase monotonically."
    )

    # A signature for the original document must not authorize a changed body.
    changed_event = dict(event)
    changed_event["attributes"] = {**event["attributes"], "tampered": True}
    tampered = client.post(
        "/v1/security-events",
        json=changed_event,
        headers=signed_headers(event),
    )
    assert tampered.status_code == 401, tampered.text

    # An enrolled agent may not claim a different robot identity.
    wrong_robot_event = dict(event)
    wrong_robot_event["event_id"] = str(uuid4())
    wrong_robot_event["robot_id"] = str(uuid4())
    wrong_robot = client.post(
        "/v1/security-events",
        json=wrong_robot_event,
        headers=signed_headers(wrong_robot_event),
    )
    assert wrong_robot.status_code == 401, wrong_robot.text

    revoked = client.post(
        f"/v1/edge/{edge_id}/revoke",
        headers=admin_headers,
    )
    assert revoked.status_code == 200, revoked.text

    revoked_event = dict(event)
    revoked_event["event_id"] = str(uuid4())
    rejected_after_revocation = client.post(
        "/v1/security-events",
        json=revoked_event,
        headers=signed_headers(revoked_event),
    )
    assert rejected_after_revocation.status_code == 401, (
        rejected_after_revocation.text
    )


def test_recovered_registration_and_login(client):
    registration = client.post(
        "/v1/auth/register",
        json={
            "email": "recovery-viewer@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert registration.status_code == 201, registration.text
    assert registration.json()["role"] == "viewer"

    login_response = client.post(
        "/v1/auth/login",
        json={
            "email": "recovery-viewer@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert login_response.status_code == 200, login_response.text
    token = login_response.json()["access_token"]

    me = client.get(
        "/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert me.status_code == 200, me.text
    assert me.json()["role"] == "viewer"


def test_recovered_registration_rejects_duplicate_email(client):
    payload = {
        "email": "duplicate-recovery@example.com",
        "password": "Viewer-password-123!",
    }
    first = client.post("/v1/auth/register", json=payload)
    assert first.status_code == 201, first.text

    duplicate = client.post(
        "/v1/auth/register",
        json={
            "email": "DUPLICATE-RECOVERY@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert duplicate.status_code == 409, duplicate.text


def test_recovered_registration_cannot_grant_admin(client):
    registration = client.post(
        "/v1/auth/register",
        json={
            "email": "unprivileged-recovery@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert registration.status_code == 201, registration.text
    assert registration.json()["role"] == "viewer"

    token_response = client.post(
        "/v1/auth/login",
        json={
            "email": "unprivileged-recovery@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert token_response.status_code == 200, token_response.text

    users = client.get(
        "/v1/auth/users",
        headers={
            "Authorization": (
                f"Bearer {token_response.json()['access_token']}"
            )
        },
    )
    assert users.status_code == 403, users.text


def test_recovered_admin_user_list_never_exposes_password_hash(client):
    bootstrap_admin(client)
    admin_token = login(client)
    registration = client.post(
        "/v1/auth/register",
        json={
            "email": "listed-recovery@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert registration.status_code == 201, registration.text

    response = client.get(
        "/v1/auth/users",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert response.status_code == 200, response.text
    users = response.json()
    assert any(
        user["email"] == "listed-recovery@example.com"
        and user["role"] == "viewer"
        for user in users
    )
    assert all("password_hash" not in user for user in users)


def _recovered_audit_actions(client, subject_id):
    from staryan_api.identity_routes import _identity_models

    _, _, _, IdentityAuditLog = _identity_models(Base)
    with client.app.state.test_session_local() as session:
        rows = session.query(IdentityAuditLog).filter(
            IdentityAuditLog.subject_id == subject_id
        ).all()
        return [row.action for row in rows]


def test_recovered_deactivation_invalidates_user_session(client):
    bootstrap_admin(client)
    admin_token = login(client)

    registration = client.post(
        "/v1/auth/register",
        json={
            "email": "deactivated-recovery@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert registration.status_code == 201, registration.text
    user_id = registration.json()["user_id"]

    user_login = client.post(
        "/v1/auth/login",
        json={
            "email": "deactivated-recovery@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert user_login.status_code == 200, user_login.text
    user_token = user_login.json()["access_token"]

    deactivated = client.post(
        f"/v1/auth/users/{user_id}/deactivate",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert deactivated.status_code == 200, deactivated.text
    assert deactivated.json()["is_active"] is False
    assert "user.deactivated" in _recovered_audit_actions(client, user_id)

    me = client.get(
        "/v1/auth/me",
        headers={"Authorization": f"Bearer {user_token}"},
    )
    assert me.status_code == 401, me.text

def test_recovered_validation_and_admin_boundaries(client):
    invalid_payloads = [
        {
            "email": "invalid-email",
            "password": "New-user-password-123!",
        },
        {
            "email": "valid-recovery@example.com",
            "password": "short",
        },
        {
            "email": "valid-recovery@example.com",
            "password": "Password-without-digits!",
        },
        {
            "email": "valid-recovery@example.com",
            "password": "Passwordwithoutsymbols123",
        },
    ]

    for payload in invalid_payloads:
        response = client.post("/v1/auth/register", json=payload)
        assert response.status_code == 422, (
            f"Expected invalid registration to return 422; "
            f"got {response.status_code}: {response.text}"
        )


def test_recovered_admin_role_transfer(client):
    bootstrap_admin(client)
    old_admin_token = login(client)
    old_admin_me_before = client.get(
        "/v1/auth/me", headers={"Authorization": f"Bearer {old_admin_token}"}
    )
    assert old_admin_me_before.status_code == 200, old_admin_me_before.text
    old_admin_id = old_admin_me_before.json()["user_id"]

    registration = client.post(
        "/v1/auth/register",
        json={
            "email": "role-transfer-recovery@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert registration.status_code == 201, registration.text
    target_user_id = registration.json()["user_id"]

    target_login = client.post(
        "/v1/auth/login",
        json={
            "email": "role-transfer-recovery@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert target_login.status_code == 200, target_login.text
    target_token = target_login.json()["access_token"]

    transfer = client.patch(
        f"/v1/auth/users/{target_user_id}/role",
        headers={"Authorization": f"Bearer {old_admin_token}"},
        json={"role": "admin"},
    )
    assert transfer.status_code == 200, transfer.text
    assert "user.role_changed_to_admin" in _recovered_audit_actions(
        client, target_user_id
    )
    assert "user.role_changed_to_analyst" in _recovered_audit_actions(
        client, old_admin_id
    )

    old_admin_me = client.get(
        "/v1/auth/me",
        headers={"Authorization": f"Bearer {old_admin_token}"},
    )
    assert old_admin_me.status_code == 401, old_admin_me.text

    stale_target_session = client.get(
        "/v1/auth/me",
        headers={"Authorization": f"Bearer {target_token}"},
    )
    assert stale_target_session.status_code == 401, stale_target_session.text

    fresh_admin_login = client.post(
        "/v1/auth/login",
        json={
            "email": "role-transfer-recovery@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert fresh_admin_login.status_code == 200, fresh_admin_login.text

    new_admin_me = client.get(
        "/v1/auth/me",
        headers={
            "Authorization": (
                f"Bearer {fresh_admin_login.json()['access_token']}"
            )
        },
    )
    assert new_admin_me.status_code == 200, new_admin_me.text
    assert new_admin_me.json()["role"] == "admin"


def test_recovered_sole_admin_protection(client):
    bootstrap_admin(client)
    admin_token = login(client)
    headers = {"Authorization": f"Bearer {admin_token}"}

    me = client.get("/v1/auth/me", headers=headers)
    assert me.status_code == 200, me.text
    admin_user_id = me.json()["user_id"]

    demotion = client.patch(
        f"/v1/auth/users/{admin_user_id}/role",
        headers=headers,
        json={"role": "analyst"},
    )
    assert demotion.status_code == 409, demotion.text

    deactivation = client.post(
        f"/v1/auth/users/{admin_user_id}/deactivate",
        headers=headers,
    )
    assert deactivation.status_code == 409, deactivation.text

@pytest.mark.parametrize(
    "path",
    [
        "/v1/security-events",
        "/v1/security-events/434d3125-3796-4b91-9235-3ee6a61bae67",
        "/v1/telemetry/events",
        "/v1/telemetry/events/434d3125-3796-4b91-9235-3ee6a61bae67",
        "/v1/alerts",
        "/v1/alerts/434d3125-3796-4b91-9235-3ee6a61bae67",
    ],
)
def test_event_alert_read_endpoints_require_authentication(client, path):
    response = client.get(path)
    assert response.status_code == 401, response.text

def test_organization_site_crud_and_robot_consistency(client):
    bootstrap_admin(client)
    headers = {"Authorization": f"Bearer {login(client)}"}

    organization_response = client.post(
        "/v1/organizations",
        headers=headers,
        json={"name": "Test Organization"},
    )
    assert organization_response.status_code == 201, organization_response.text
    organization_id = organization_response.json()["organization_id"]
    assert "organization.created" in _recovered_audit_actions(client, organization_id)

    site_response = client.post(
        "/v1/sites",
        headers=headers,
        json={"name": "Test Site", "organization_id": organization_id},
    )
    assert site_response.status_code == 201, site_response.text
    site_id = site_response.json()["site_id"]
    assert site_response.json()["organization_id"] == organization_id
    assert "site.created" in _recovered_audit_actions(client, site_id)

    organizations = client.get("/v1/organizations", headers=headers)
    assert organizations.status_code == 200, organizations.text
    assert any(
        item["organization_id"] == organization_id
        for item in organizations.json()
    )

    sites = client.get("/v1/sites", headers=headers)
    assert sites.status_code == 200, sites.text
    assert any(item["site_id"] == site_id for item in sites.json())

    robot_response = client.post(
        "/v1/robots",
        headers=headers,
        json={
            "name": "Organization Site Test Robot",
            "organization_id": organization_id,
            "site_id": site_id,
        },
    )
    assert robot_response.status_code == 201, robot_response.text
    assert robot_response.json()["organization_id"] == organization_id
    assert robot_response.json()["site_id"] == site_id

    missing_organization = client.post(
        "/v1/sites",
        headers=headers,
        json={"name": "Invalid Site", "organization_id": "missing-org"},
    )
    assert missing_organization.status_code == 404

    missing_site = client.post(
        "/v1/robots",
        headers=headers,
        json={"name": "Invalid Robot", "site_id": "missing-site"},
    )
    assert missing_site.status_code == 404

    missing_robot_organization = client.post(
        "/v1/robots",
        headers=headers,
        json={"name": "Invalid Robot", "organization_id": "missing-org"},
    )
    assert missing_robot_organization.status_code == 404

    other_organization = client.post(
        "/v1/organizations",
        headers=headers,
        json={"name": "Other Organization"},
    )
    assert other_organization.status_code == 201, other_organization.text

    mismatch = client.post(
        "/v1/robots",
        headers=headers,
        json={
            "name": "Mismatched Robot",
            "organization_id": other_organization.json()["organization_id"],
            "site_id": site_id,
        },
    )
    assert mismatch.status_code == 422, mismatch.text


def test_organization_site_routes_require_authentication(client):
    for path in ("/v1/organizations", "/v1/sites"):
        response = client.get(path)
        assert response.status_code == 401, (
            f"GET {path}: expected 401, got {response.status_code}: "
            f"{response.text}"
        )

    for path, payload in (
        ("/v1/organizations", {"name": "Unauthorized Organization"}),
        ("/v1/sites", {"name": "Unauthorized Site"}),
    ):
        response = client.post(path, json=payload)
        assert response.status_code in (401, 403), (
            f"POST {path}: expected authentication/authorization rejection, "
            f"got {response.status_code}: {response.text}"
        )



@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_analyst_and_viewer_cannot_submit_events(client, role):
    bootstrap_admin(client)
    admin_headers = {"Authorization": f"Bearer {login(client)}"}

    email = f"ingestion-boundary-{role}@example.com"
    password = "Ingestion-boundary-password-123!"
    registration = client.post(
        "/v1/auth/register",
        json={"email": email, "password": password},
    )
    assert registration.status_code == 201, registration.text

    if role == "analyst":
        promoted = client.patch(
            f"/v1/auth/users/{registration.json()['user_id']}/role",
            headers=admin_headers,
            json={"role": "analyst"},
        )
        assert promoted.status_code == 200, promoted.text

    user_login = client.post(
        "/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert user_login.status_code == 200, user_login.text
    role_headers = {
        "Authorization": f"Bearer {user_login.json()['access_token']}"
    }

    telemetry_response = client.post(
        "/v1/telemetry/events",
        headers=role_headers,
        json={
            "robot_id": "role-boundary-robot",
            "event_type": "motion.observed",
            "observed_at": datetime.now(UTC).isoformat(),
            "source": "manual",
            "payload": {"role_test": role},
        },
    )
    assert telemetry_response.status_code == 403, telemetry_response.text

    security_response = client.post(
        "/v1/security-events",
        headers=role_headers,
        json=valid_security_event(),
    )
    assert security_response.status_code == 403, security_response.text


@pytest.mark.parametrize("role", ["analyst", "viewer"])
def test_analyst_and_viewer_cannot_manage_users_or_robot_identity(client, role):
    bootstrap_admin(client)
    admin_headers = {"Authorization": f"Bearer {login(client)}"}

    registration = client.post(
        "/v1/auth/register",
        json={
            "email": f"role-boundary-{role}@example.com",
            "password": "Role-boundary-password-123!",
        },
    )
    assert registration.status_code == 201, registration.text
    target_user_id = registration.json()["user_id"]

    if role == "analyst":
        promoted = client.patch(
            f"/v1/auth/users/{target_user_id}/role",
            headers=admin_headers,
            json={"role": "analyst"},
        )
        assert promoted.status_code == 200, promoted.text

    user_login = client.post(
        "/v1/auth/login",
        json={
            "email": f"role-boundary-{role}@example.com",
            "password": "Role-boundary-password-123!",
        },
    )
    assert user_login.status_code == 200, user_login.text
    role_headers = {
        "Authorization": f"Bearer {user_login.json()['access_token']}"
    }

    fake_id = str(uuid4())
    denied_requests = [
        ("GET", "/v1/auth/users", None),
        ("PATCH", f"/v1/auth/users/{target_user_id}/role", {"role": "viewer"}),
        ("POST", f"/v1/auth/users/{target_user_id}/deactivate", None),
        ("POST", "/v1/organizations", {"name": "Unauthorized Organization"}),
        ("POST", "/v1/sites", {"name": "Unauthorized Site"}),
        ("POST", "/v1/robots", {"name": "Unauthorized Robot"}),
        ("POST", f"/v1/robots/{fake_id}/enrollment-tokens", {}),
        ("POST", f"/v1/edge/{fake_id}/revoke", None),
    ]

    for method, path, payload in denied_requests:
        response = client.request(
            method,
            path,
            headers=role_headers,
            json=payload,
        )
        assert response.status_code == 403, (
            f"role={role} {method} {path}: expected 403, "
            f"got {response.status_code}: {response.text}"
        )
