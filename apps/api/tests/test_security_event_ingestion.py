from copy import deepcopy

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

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


def test_security_event_post_persists_and_get_returns_complete_document(client, valid_event):
    response = client.post("/v1/security-events", json=valid_event)

    assert response.status_code == 201
    assert response.json() == valid_event

    retrieved = client.get(f"/v1/security-events/{valid_event['event_id']}")
    assert retrieved.status_code == 200
    assert retrieved.json() == valid_event


@pytest.mark.parametrize(
    "mutation",
    [
        lambda event: event.pop("event_type"),
        lambda event: event.update({"unexpected_field": True}),
        lambda event: event.update({"source_environment": "NOT_A_VALID_ENVIRONMENT"}),
        lambda event: event.update({"event_id": "not-a-uuid"}),
    ],
    ids=["missing-required-field", "unexpected-field", "invalid-enum", "invalid-uuid"],
)
def test_security_event_post_rejects_contract_violations(client, valid_event, mutation):
    invalid_event = deepcopy(valid_event)
    mutation(invalid_event)

    response = client.post("/v1/security-events", json=invalid_event)

    assert response.status_code == 422
    assert "detail" in response.json()


def test_security_event_preserves_independent_provenance_and_nullable_metadata(
    client, valid_event
):
    event = deepcopy(valid_event)
    event["source_environment"] = "UNKNOWN"
    event["evidence_status"] = "REAL"
    event["site_id"] = None
    event["edge_node_id"] = None
    event["robot_id"] = None

    response = client.post("/v1/security-events", json=event)

    assert response.status_code == 201
    assert response.json() == event
    assert response.json()["source_environment"] == "UNKNOWN"
    assert response.json()["evidence_status"] == "REAL"
    assert response.json()["robot_id"] is None


def test_duplicate_security_event_id_returns_409_and_preserves_original(
    client, valid_event
):
    assert client.post("/v1/security-events", json=valid_event).status_code == 201

    conflicting = deepcopy(valid_event)
    conflicting["attributes"] = {"velocity": 99.0}
    duplicate = client.post("/v1/security-events", json=conflicting)

    assert duplicate.status_code == 409
    retrieved = client.get(f"/v1/security-events/{valid_event['event_id']}")
    assert retrieved.status_code == 200
    assert retrieved.json() == valid_event


def test_duplicate_id_returns_409_even_when_duplicate_body_is_invalid(client, valid_event):
    assert client.post("/v1/security-events", json=valid_event).status_code == 201

    invalid_duplicate = deepcopy(valid_event)
    invalid_duplicate.pop("event_type")
    response = client.post("/v1/security-events", json=invalid_duplicate)

    assert response.status_code == 409


def test_missing_security_event_returns_404(client):
    response = client.get("/v1/security-events/434d3125-3796-4b91-9235-3ee6a61bae67")

    assert response.status_code == 404

@pytest.mark.parametrize(
    ("event_type", "severity", "rule_id", "expected_severity"),
    [
        (
            "safety.violation",
            "CRITICAL",
            "safety-violation-v1",
            "CRITICAL",
        ),
        (
            "network.unknown_destination",
            "HIGH",
            "unknown-network-destination-v1",
            "HIGH",
        ),
        (
            "process.critical_stopped",
            "CRITICAL",
            "critical-process-stopped-v1",
            "CRITICAL",
        ),
        (
            "motion.command_frequency_anomaly",
            "HIGH",
            "abnormal-command-frequency-v1",
            "HIGH",
        ),
    ],
)
def test_contract_event_detection_creates_retrievable_alert(
    client, valid_event, event_type, severity, rule_id, expected_severity
):
    event = deepcopy(valid_event)
    event["event_type"] = event_type
    event["severity"] = severity

    created = client.post("/v1/security-events", json=event)
    assert created.status_code == 201, created.text

    response = client.get("/v1/alerts")
    assert response.status_code == 200, response.text
    alerts = response.json()

    matching = [
        alert
        for alert in alerts
        if alert["event_id"] == event["event_id"]
    ]
    assert len(matching) == 1

    alert = matching[0]
    assert alert["rule_id"] == rule_id
    assert alert["severity"] == expected_severity
    assert alert["source_kind"] == "security_event"
    assert alert["robot_id"] == event["robot_id"]

    retrieved = client.get(f"/v1/alerts/{alert['alert_id']}")
    assert retrieved.status_code == 200, retrieved.text
    assert retrieved.json()["alert_id"] == alert["alert_id"]
    assert retrieved.json()["source_kind"] == "security_event"


def test_contract_event_detection_supports_null_robot_id(client, valid_event):
    event = deepcopy(valid_event)
    event["robot_id"] = None
    event["event_type"] = "network.unknown_destination"
    event["severity"] = "HIGH"

    created = client.post("/v1/security-events", json=event)
    assert created.status_code == 201, created.text

    response = client.get("/v1/alerts")
    assert response.status_code == 200, response.text
    matching = [
        alert
        for alert in response.json()
        if alert["event_id"] == event["event_id"]
    ]

    assert len(matching) == 1
    assert matching[0]["robot_id"] is None
    assert matching[0]["source_kind"] == "security_event"


def test_unrecognized_contract_event_does_not_create_alert(client, valid_event):
    event = deepcopy(valid_event)
    event["event_type"] = "motion.observed"

    created = client.post("/v1/security-events", json=event)
    assert created.status_code == 201, created.text

    response = client.get("/v1/alerts")
    assert response.status_code == 200, response.text
    assert not any(
        alert["event_id"] == event["event_id"]
        for alert in response.json()
    )
