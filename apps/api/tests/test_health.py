
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from staryan_api.main import Base, app, get_db, require_api_auth

test_engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestSessionLocal = sessionmaker(bind=test_engine, expire_on_commit=False)


@pytest.fixture(autouse=True)
def isolated_database():
    Base.metadata.drop_all(bind=test_engine)
    Base.metadata.create_all(bind=test_engine)

    def override_get_db():
        with TestSessionLocal() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[require_api_auth] = lambda: {
        "user_id": "test-user",
        "email": "test@example.com",
        "role": "admin",
    }
    yield
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=test_engine)


client = TestClient(app)


def test_health_returns_ok() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "staryan-api"}


def test_create_and_retrieve_telemetry_event() -> None:
    payload = {
        "robot_id": "sim-robot-001",
        "event_type": "motion.observed",
        "observed_at": datetime.now(UTC).isoformat(),
        "source": "simulator",
        "payload": {"velocity": 0.42, "battery_percent": 87},
    }

    created = client.post("/v1/telemetry/events", json=payload)
    assert created.status_code == 201

    event = created.json()
    assert event["event_id"]
    assert event["robot_id"] == payload["robot_id"]
    assert event["event_type"] == payload["event_type"]
    assert event["source"] == "simulator"
    assert event["payload"] == payload["payload"]
    assert event["created_at"]

    retrieved = client.get(f"/v1/telemetry/events/{event['event_id']}")
    assert retrieved.status_code == 200
    assert retrieved.json()["event_id"] == event["event_id"]


def test_list_telemetry_events() -> None:
    payload = {
        "robot_id": "sim-robot-002",
        "event_type": "security.observed",
        "observed_at": datetime.now(UTC).isoformat(),
        "source": "simulator",
        "payload": {"signal": "test"},
    }

    assert client.post("/v1/telemetry/events", json=payload).status_code == 201

    response = client.get("/v1/telemetry/events?limit=10")
    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["robot_id"] == "sim-robot-002"


def test_invalid_telemetry_is_rejected() -> None:
    response = client.post(
        "/v1/telemetry/events",
        json={
            "robot_id": "",
            "event_type": "motion.observed",
            "observed_at": datetime.now(UTC).isoformat(),
            "source": "simulator",
            "payload": {},
        },
    )
    assert response.status_code == 422


def test_missing_event_returns_404() -> None:
    response = client.get(
        "/v1/telemetry/events/00000000-0000-0000-0000-000000000000"
    )
    assert response.status_code == 404

def test_safety_violation_creates_retrievable_alert() -> None:
    payload = {
        "robot_id": "sim-robot-safety-001",
        "event_type": "safety.violation",
        "observed_at": datetime.now(UTC).isoformat(),
        "source": "simulator",
        "payload": {"reason": "test violation"},
    }

    created = client.post("/v1/telemetry/events", json=payload)
    assert created.status_code == 201
    event = created.json()

    response = client.get("/v1/alerts")
    assert response.status_code == 200
    alerts = response.json()
    assert len(alerts) == 1

    alert = alerts[0]
    assert alert["event_id"] == event["event_id"]
    assert alert["robot_id"] == payload["robot_id"]
    assert alert["rule_id"] == "safety-violation-v1"
    assert alert["severity"] == "HIGH"

    retrieved = client.get(f"/v1/alerts/{alert['alert_id']}")
    assert retrieved.status_code == 200
    assert retrieved.json()["alert_id"] == alert["alert_id"]


def test_normal_telemetry_does_not_create_alert() -> None:
    payload = {
        "robot_id": "sim-robot-normal-001",
        "event_type": "motion.observed",
        "observed_at": datetime.now(UTC).isoformat(),
        "source": "simulator",
        "payload": {"velocity": 0.42},
    }

    created = client.post("/v1/telemetry/events", json=payload)
    assert created.status_code == 201

    response = client.get("/v1/alerts")
    assert response.status_code == 200
    assert response.json() == []


def test_missing_alert_returns_404() -> None:
    response = client.get(
        "/v1/alerts/00000000-0000-0000-0000-000000000000"
    )
    assert response.status_code == 404
