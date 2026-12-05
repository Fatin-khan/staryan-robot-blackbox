from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from staryan_api.main import Base, app, get_db

TEST_AUTH_SECRET = "test-only-auth-secret-0123456789-ABC"
TEST_BOOTSTRAP_KEY = "test-only-bootstrap-key-0123456789-XYZ"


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

    def override_get_db():
        with test_session_local() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def admin_headers(client):
    bootstrap = client.post(
        "/v1/auth/bootstrap",
        json={
            "bootstrap_key": TEST_BOOTSTRAP_KEY,
            "email": "incident-test@example.com",
            "password": "Test-password-123!",
        },
    )
    assert bootstrap.status_code == 201, bootstrap.text

    login = client.post(
        "/v1/auth/login",
        json={
            "email": "incident-test@example.com",
            "password": "Test-password-123!",
        },
    )
    assert login.status_code == 200, login.text
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def valid_security_event():
    return {
        "event_id": str(uuid4()),
        "organization_id": "11111111-1111-4111-8111-111111111111",
        "site_id": None,
        "robot_id": "22222222-2222-4222-8222-222222222222",
        "edge_node_id": None,
        "source_type": "simulator",
        "source_name": "incident-test-simulator",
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


def test_incident_requires_authentication(client):
    response = client.post(
        "/v1/incidents",
        json={"title": "Unauthorized incident", "description": "Test"},
    )
    assert response.status_code == 401

    assert client.get("/v1/incidents").status_code == 401

    incident_id = str(uuid4())
    assert client.get(
        f"/v1/incidents/{incident_id}"
    ).status_code == 401
    assert client.get(
        f"/v1/incidents/{incident_id}/timeline"
    ).status_code == 401



def test_viewer_can_read_incidents_but_cannot_mutate(client):
    admin = admin_headers(client)
    created = client.post(
        "/v1/incidents",
        headers=admin,
        json={"title": "Viewer RBAC test", "description": "Authorization test"},
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["incident_id"]

    registration = client.post(
        "/v1/auth/register",
        json={
            "email": "viewer-rbac@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert registration.status_code == 201, registration.text
    assert registration.json()["role"] == "viewer"

    login = client.post(
        "/v1/auth/login",
        json={
            "email": "viewer-rbac@example.com",
            "password": "Viewer-password-123!",
        },
    )
    assert login.status_code == 200, login.text
    viewer = {"Authorization": f"Bearer {login.json()['access_token']}"}

    assert client.get("/v1/incidents", headers=viewer).status_code == 200
    assert client.get(
        f"/v1/incidents/{incident_id}", headers=viewer
    ).status_code == 200

    denied_create = client.post(
        "/v1/incidents",
        headers=viewer,
        json={"title": "Forbidden", "description": ""},
    )
    assert denied_create.status_code == 403, denied_create.text

    denied_status = client.patch(
        f"/v1/incidents/{incident_id}/status",
        headers=viewer,
        json={"status": "acknowledged"},
    )
    assert denied_status.status_code == 403, denied_status.text

    denied_event_link = client.post(
        f"/v1/incidents/{incident_id}/events",
        headers=viewer,
        json={"source_kind": "security_event", "event_id": str(uuid4())},
    )
    assert denied_event_link.status_code == 403, denied_event_link.text

    denied_alert_link = client.post(
        f"/v1/incidents/{incident_id}/alerts",
        headers=viewer,
        json={"source_kind": "security_event", "alert_id": str(uuid4())},
    )
    assert denied_alert_link.status_code == 403, denied_alert_link.text


def test_analyst_can_create_investigate_and_audit_incidents(client):
    admin = admin_headers(client)

    registration = client.post(
        "/v1/auth/register",
        json={
            "email": "analyst-rbac@example.com",
            "password": "Analyst-password-123!",
        },
    )
    assert registration.status_code == 201, registration.text
    user_id = registration.json()["user_id"]

    promoted = client.patch(
        f"/v1/auth/users/{user_id}/role",
        headers=admin,
        json={"role": "analyst"},
    )
    assert promoted.status_code == 200, promoted.text
    assert promoted.json()["role"] == "analyst"

    login = client.post(
        "/v1/auth/login",
        json={
            "email": "analyst-rbac@example.com",
            "password": "Analyst-password-123!",
        },
    )
    assert login.status_code == 200, login.text
    analyst = {"Authorization": f"Bearer {login.json()['access_token']}"}

    created = client.post(
        "/v1/incidents",
        headers=analyst,
        json={
            "title": "Analyst investigation",
            "description": "RBAC positive-path regression test",
        },
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["incident_id"]
    assert created.json()["created_by"] == user_id

    detail = client.get(f"/v1/incidents/{incident_id}", headers=analyst)
    assert detail.status_code == 200, detail.text

    updated = client.patch(
        f"/v1/incidents/{incident_id}/status",
        headers=analyst,
        json={"status": "acknowledged"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["status"] == "acknowledged"

    timeline = client.get(
        f"/v1/incidents/{incident_id}/timeline",
        headers=analyst,
    )
    assert timeline.status_code == 200, timeline.text
    actions = [item["action"] for item in timeline.json()]
    assert "incident.created" in actions
    assert "incident.status_changed" in actions


def test_incident_lifecycle_and_audit_timeline(client):
    headers = admin_headers(client)

    created = client.post(
        "/v1/incidents",
        headers=headers,
        json={"title": "  Investigate robot alert  ", "description": "Test incident"},
    )
    assert created.status_code == 201, created.text
    incident = created.json()
    incident_id = incident["incident_id"]
    assert incident["title"] == "Investigate robot alert"
    assert incident["status"] == "open"

    acknowledged = client.patch(
        f"/v1/incidents/{incident_id}/status",
        headers=headers,
        json={"status": "acknowledged"},
    )
    assert acknowledged.status_code == 200, acknowledged.text
    assert acknowledged.json()["status"] == "acknowledged"

    investigating = client.patch(
        f"/v1/incidents/{incident_id}/status",
        headers=headers,
        json={"status": "investigating"},
    )
    assert investigating.status_code == 200, investigating.text
    assert investigating.json()["status"] == "investigating"

    resolved = client.patch(
        f"/v1/incidents/{incident_id}/status",
        headers=headers,
        json={"status": "resolved"},
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["status"] == "resolved"

    closed = client.patch(
        f"/v1/incidents/{incident_id}/status",
        headers=headers,
        json={"status": "closed"},
    )
    assert closed.status_code == 200, closed.text
    assert closed.json()["status"] == "closed"

    invalid_reopen = client.patch(
        f"/v1/incidents/{incident_id}/status",
        headers=headers,
        json={"status": "open"},
    )
    assert invalid_reopen.status_code == 409

    timeline = client.get(
        f"/v1/incidents/{incident_id}/timeline",
        headers=headers,
    )
    assert timeline.status_code == 200, timeline.text
    actions = [row["action"] for row in timeline.json()]
    assert actions[0] == "incident.created"
    assert actions.count("incident.status_changed") == 4

    detail = client.get(f"/v1/incidents/{incident_id}", headers=headers)
    assert detail.status_code == 200, detail.text
    assert detail.json()["status"] == "closed"

    listed = client.get("/v1/incidents", headers=headers)
    assert listed.status_code == 200, listed.text
    assert any(row["incident_id"] == incident_id for row in listed.json())


def test_event_association_rejects_duplicates_and_timeline_has_one_link(client):
    headers = admin_headers(client)

    event = valid_security_event()
    ingested = client.post("/v1/security-events", headers=headers, json=event)
    assert ingested.status_code == 201, ingested.text

    created = client.post(
        "/v1/incidents",
        headers=headers,
        json={"title": "Investigate event", "description": ""},
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["incident_id"]

    association_body = {
        "source_kind": "security_event",
        "event_id": event["event_id"],
    }
    associated = client.post(
        f"/v1/incidents/{incident_id}/events",
        headers=headers,
        json=association_body,
    )
    assert associated.status_code == 201, associated.text

    duplicate = client.post(
        f"/v1/incidents/{incident_id}/events",
        headers=headers,
        json=association_body,
    )
    assert duplicate.status_code == 409

    detail = client.get(f"/v1/incidents/{incident_id}", headers=headers)
    assert detail.status_code == 200, detail.text
    assert len(detail.json()["events"]) == 1

    timeline = client.get(
        f"/v1/incidents/{incident_id}/timeline",
        headers=headers,
    )
    assert timeline.status_code == 200, timeline.text
    matching_links = [
        row for row in timeline.json()
        if row["action"] == "event.associated"
        and row["details"] == f"security_event:{event['event_id']}"
    ]
    assert len(matching_links) == 1, (
        f"Expected one timeline link, got {len(matching_links)}: {timeline.json()}"
    )


def test_closed_incident_cannot_accept_event_association(client):
    headers = admin_headers(client)

    event = valid_security_event()
    ingested = client.post("/v1/security-events", headers=headers, json=event)
    assert ingested.status_code == 201, ingested.text

    created = client.post(
        "/v1/incidents",
        headers=headers,
        json={"title": "Closed investigation", "description": ""},
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["incident_id"]

    for status in ("acknowledged", "investigating", "resolved", "closed"):
        response = client.patch(
            f"/v1/incidents/{incident_id}/status",
            headers=headers,
            json={"status": status},
        )
        assert response.status_code == 200, response.text

    association = client.post(
        f"/v1/incidents/{incident_id}/events",
        headers=headers,
        json={
            "source_kind": "security_event",
            "event_id": event["event_id"],
        },
    )
    assert association.status_code == 409


def test_incident_alert_association_supports_both_sources(client):
    headers = admin_headers(client)

    # Create a telemetry alert.
    telemetry_payload = {
        "robot_id": "incident-telemetry-robot",
        "event_type": "safety.violation",
        "observed_at": datetime.now(UTC).isoformat(),
        "source": "simulator",
        "payload": {"reason": "incident association test"},
    }
    telemetry_created = client.post(
        "/v1/telemetry/events",
        headers=headers,
        json=telemetry_payload,
    )
    assert telemetry_created.status_code == 201, telemetry_created.text
    telemetry_event_id = telemetry_created.json()["event_id"]

    # Create a contract security-event alert.
    security_event = valid_security_event()
    security_event["event_type"] = "safety.violation"
    security_event["severity"] = "CRITICAL"
    security_created = client.post(
        "/v1/security-events",
        headers=headers,
        json=security_event,
    )
    assert security_created.status_code == 201, security_created.text

    alerts_response = client.get("/v1/alerts", headers=headers)
    assert alerts_response.status_code == 200, alerts_response.text
    alerts = alerts_response.json()

    telemetry_alerts = [
        item for item in alerts
        if item["source_kind"] == "telemetry"
        and item["event_id"] == telemetry_event_id
    ]
    security_alerts = [
        item for item in alerts
        if item["source_kind"] == "security_event"
        and item["event_id"] == security_event["event_id"]
    ]
    assert len(telemetry_alerts) == 1
    assert len(security_alerts) == 1

    created_incident = client.post(
        "/v1/incidents",
        headers=headers,
        json={"title": "Investigate linked alerts", "description": ""},
    )
    assert created_incident.status_code == 201, created_incident.text
    incident_id = created_incident.json()["incident_id"]

    for source_kind, alert in (
        ("telemetry", telemetry_alerts[0]),
        ("security_event", security_alerts[0]),
    ):
        body = {
            "source_kind": source_kind,
            "alert_id": alert["alert_id"],
        }
        linked = client.post(
            f"/v1/incidents/{incident_id}/alerts",
            headers=headers,
            json=body,
        )
        assert linked.status_code == 201, linked.text
        assert linked.json()["source_kind"] == source_kind
        assert linked.json()["alert_id"] == alert["alert_id"]

        duplicate = client.post(
            f"/v1/incidents/{incident_id}/alerts",
            headers=headers,
            json=body,
        )
        assert duplicate.status_code == 409, duplicate.text

    detail = client.get(
        f"/v1/incidents/{incident_id}",
        headers=headers,
    )
    assert detail.status_code == 200, detail.text
    linked_alerts = detail.json()["alerts"]
    assert {
        (item["source_kind"], item["alert_id"])
        for item in linked_alerts
    } == {
        ("telemetry", telemetry_alerts[0]["alert_id"]),
        ("security_event", security_alerts[0]["alert_id"]),
    }

    timeline = client.get(
        f"/v1/incidents/{incident_id}/timeline",
        headers=headers,
    )
    assert timeline.status_code == 200, timeline.text
    timeline_rows = timeline.json()
    for source_kind, alert in (
        ("telemetry", telemetry_alerts[0]),
        ("security_event", security_alerts[0]),
    ):
        matching = [
            row for row in timeline_rows
            if row["action"] == "alert.associated"
            and row["details"] == f"{source_kind}:{alert['alert_id']}"
        ]
        assert len(matching) == 1


def test_incident_alert_association_rejects_missing_alert(client):
    headers = admin_headers(client)
    created = client.post(
        "/v1/incidents",
        headers=headers,
        json={"title": "Missing alert test", "description": ""},
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["incident_id"]

    response = client.post(
        f"/v1/incidents/{incident_id}/alerts",
        headers=headers,
        json={
            "source_kind": "security_event",
            "alert_id": str(uuid4()),
        },
    )
    assert response.status_code == 404, response.text


def test_closed_incident_cannot_accept_alert_association(client):
    headers = admin_headers(client)

    event = valid_security_event()
    event["event_type"] = "safety.violation"
    event["severity"] = "CRITICAL"
    ingested = client.post(
        "/v1/security-events",
        headers=headers,
        json=event,
    )
    assert ingested.status_code == 201, ingested.text

    alerts_response = client.get("/v1/alerts", headers=headers)
    assert alerts_response.status_code == 200, alerts_response.text
    matching = [
        item for item in alerts_response.json()
        if item["source_kind"] == "security_event"
        and item["event_id"] == event["event_id"]
    ]
    assert len(matching) == 1

    created = client.post(
        "/v1/incidents",
        headers=headers,
        json={"title": "Closed incident alert test", "description": ""},
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["incident_id"]

    for status in ("acknowledged", "investigating", "resolved", "closed"):
        response = client.patch(
            f"/v1/incidents/{incident_id}/status",
            headers=headers,
            json={"status": status},
        )
        assert response.status_code == 200, response.text

    association = client.post(
        f"/v1/incidents/{incident_id}/alerts",
        headers=headers,
        json={
            "source_kind": "security_event",
            "alert_id": matching[0]["alert_id"],
        },
    )
    assert association.status_code == 409, association.text


def test_all_incident_mutations_write_audit_records(client):
    from staryan_api.identity_routes import _identity_models

    headers = admin_headers(client)

    created = client.post(
        "/v1/incidents",
        headers=headers,
        json={"title": "Audit regression test", "description": ""},
    )
    assert created.status_code == 201, created.text
    incident = created.json()
    incident_id = incident["incident_id"]
    actor_id = incident["created_by"]

    event = valid_security_event()
    event["event_type"] = "safety.violation"
    event["severity"] = "CRITICAL"

    ingested = client.post(
        "/v1/security-events",
        headers=headers,
        json=event,
    )
    assert ingested.status_code == 201, ingested.text

    alerts_response = client.get("/v1/alerts", headers=headers)
    assert alerts_response.status_code == 200, alerts_response.text
    matching_alerts = [
        item for item in alerts_response.json()
        if item["source_kind"] == "security_event"
        and item["event_id"] == event["event_id"]
    ]
    assert len(matching_alerts) == 1

    event_link = client.post(
        f"/v1/incidents/{incident_id}/events",
        headers=headers,
        json={
            "source_kind": "security_event",
            "event_id": event["event_id"],
        },
    )
    assert event_link.status_code == 201, event_link.text

    alert_link = client.post(
        f"/v1/incidents/{incident_id}/alerts",
        headers=headers,
        json={
            "source_kind": "security_event",
            "alert_id": matching_alerts[0]["alert_id"],
        },
    )
    assert alert_link.status_code == 201, alert_link.text

    status_update = client.patch(
        f"/v1/incidents/{incident_id}/status",
        headers=headers,
        json={"status": "acknowledged"},
    )
    assert status_update.status_code == 200, status_update.text

    IdentityAuditLog = _identity_models(Base)[3]
    db_generator = app.dependency_overrides[get_db]()
    db = next(db_generator)
    try:
        rows = db.query(IdentityAuditLog).filter(
            IdentityAuditLog.subject_id == incident_id,
            IdentityAuditLog.actor_id == actor_id,
        ).all()
        actions = [row.action for row in rows]
    finally:
        try:
            next(db_generator)
        except StopIteration:
            pass

    expected_actions = [
        "incident.created",
        "incident.event_associated",
        "incident.alert_associated",
        "incident.status_changed",
    ]
    for action in expected_actions:
        assert actions.count(action) == 1, (
            f"Expected exactly one {action!r} audit record for incident "
            f"{incident_id}; got {actions!r}"
        )