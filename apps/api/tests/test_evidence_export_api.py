import io
import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from staryan_api.evidence_package import verify_evidence_package
from staryan_api.identity_routes import _identity_models
from staryan_api.main import Base, app, get_db, require_api_auth


@pytest.fixture
def client():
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
        db = test_session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[require_api_auth] = lambda: {
        "user_id": "test-user",
        "email": "test@example.com",
        "role": "admin",
    }
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(require_api_auth, None)
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
def valid_event():
    return {
        "event_id": "434d3125-3796-4b91-9235-3ee6a61bae67",
        "organization_id": "11111111-1111-4111-8111-111111111111",
        "site_id": None,
        "robot_id": "22222222-2222-4222-8222-222222222222",
        "edge_node_id": None,
        "source_type": "simulator",
        "source_name": "local-simulator",
        "source_environment": "SIMULATOR",
        "event_type": "motion.observed",
        "observed_at": "2026-10-15T12:30:00Z",
        "received_at": None,
        "sequence": 0,
        "severity": "INFO",
        "evidence_status": "SIMULATED",
        "attributes": {"velocity": 0.42},
        "schema_version": "1.0.0",
        "previous_hash": None,
        "event_hash": None,
    }



def test_viewer_cannot_export_sensitive_evidence(client, valid_event):
    created = client.post("/v1/security-events", json=valid_event)
    assert created.status_code == 201, created.text

    # The fixture uses a dependency override; change it to model an authenticated Viewer.

    app.dependency_overrides[require_api_auth] = lambda: {
        "user_id": "viewer-user",
        "email": "viewer@example.com",
        "role": "viewer",
    }

    response = client.get(
        f"/v1/security-events/{valid_event['event_id']}/evidence"
    )
    assert response.status_code == 403, response.text


def test_evidence_export_returns_valid_download(client, valid_event):
    created = client.post("/v1/security-events", json=valid_event)
    assert created.status_code == 201

    response = client.get(
        f"/v1/security-events/{valid_event['event_id']}/evidence"
    )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/zip")
    assert "attachment;" in response.headers["content-disposition"]
    assert f"staryan-evidence-{valid_event['event_id']}.zip" in (
        response.headers["content-disposition"]
    )

    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        assert sorted(archive.namelist()) == ["event.json", "manifest.json"]

    verification = verify_evidence_package(response.content)
    assert verification["valid"] is True
    assert verification["integrity"] == "PASS"
    assert verification["authenticity"] == "NOT_VERIFIED"


def test_evidence_export_preserves_event_provenance(client, valid_event):
    assert client.post("/v1/security-events", json=valid_event).status_code == 201

    response = client.get(
        f"/v1/security-events/{valid_event['event_id']}/evidence"
    )
    assert response.status_code == 200

    verification = verify_evidence_package(response.content)
    assert verification["valid"] is True

    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        import json
        event_document = json.loads(archive.read("event.json"))

    assert event_document["source_environment"] == "SIMULATOR"
    assert event_document["evidence_status"] == "SIMULATED"


def test_evidence_export_unknown_event_returns_404(client):
    response = client.get(
        "/v1/security-events/434d3125-3796-4b91-9235-3ee6a61bae67/evidence"
    )
    assert response.status_code == 404

def test_successful_evidence_export_is_audited(client, valid_event):
    created = client.post("/v1/security-events", json=valid_event)
    assert created.status_code == 201, created.text

    response = client.get(
        f"/v1/security-events/{valid_event['event_id']}/evidence"
    )
    assert response.status_code == 200, response.text

    IdentityAuditLog = _identity_models(Base)[3]
    db_generator = app.dependency_overrides[get_db]()
    db = next(db_generator)
    try:
        audit = db.scalar(
            select(IdentityAuditLog).where(
                IdentityAuditLog.action == "evidence.exported",
                IdentityAuditLog.subject_id == valid_event["event_id"],
                IdentityAuditLog.actor_id == "test-user",
            )
        )
        assert audit is not None, "Successful evidence export was not audited."
    finally:
        try:
            next(db_generator)
        except StopIteration:
            pass



def test_analyst_can_export_sensitive_evidence(client, valid_event):
    created = client.post("/v1/security-events", json=valid_event)
    assert created.status_code == 201, created.text

    app.dependency_overrides[require_api_auth] = lambda: {
        "user_id": "analyst-user",
        "email": "analyst@example.com",
        "role": "analyst",
    }

    response = client.get(
        f"/v1/security-events/{valid_event['event_id']}/evidence"
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("application/zip")

    IdentityAuditLog = _identity_models(Base)[3]
    db_generator = app.dependency_overrides[get_db]()
    db = next(db_generator)
    try:
        audit = db.scalar(
            select(IdentityAuditLog).where(
                IdentityAuditLog.action == "evidence.exported",
                IdentityAuditLog.subject_id == valid_event["event_id"],
                IdentityAuditLog.actor_id == "analyst-user",
            )
        )
        assert audit is not None, "Analyst evidence export was not audited."
    finally:
        try:
            next(db_generator)
        except StopIteration:
            pass

def test_successful_evidence_verification_is_audited(client, valid_event):
    created = client.post("/v1/security-events", json=valid_event)
    assert created.status_code == 201, created.text

    exported = client.get(
        f"/v1/security-events/{valid_event['event_id']}/evidence"
    )
    assert exported.status_code == 200, exported.text

    verified = client.post(
        "/v1/evidence/verify",
        content=exported.content,
        headers={"Content-Type": "application/zip"},
    )
    assert verified.status_code == 200, verified.text
    assert verified.json()["valid"] is True
    assert verified.json()["authenticity"] == "NOT_VERIFIED"

    IdentityAuditLog = _identity_models(Base)[3]
    db_generator = app.dependency_overrides[get_db]()
    db = next(db_generator)
    try:
        audit = db.scalar(
            select(IdentityAuditLog).where(
                IdentityAuditLog.action == "evidence.verified",
                IdentityAuditLog.subject_id == valid_event["event_id"],
                IdentityAuditLog.actor_id == "test-user",
            )
        )
        assert audit is not None, "Successful evidence verification was not audited."
    finally:
        try:
            next(db_generator)
        except StopIteration:
            pass
