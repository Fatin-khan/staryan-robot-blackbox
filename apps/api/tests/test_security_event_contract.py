import copy

import pytest

from staryan_api.security_event_contract import (
    ValidationError,
    get_security_event_validator,
    validate_security_event,
)


@pytest.fixture(scope="module")
def validator():
    return get_security_event_validator()


@pytest.fixture
def valid_event() -> dict:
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


def test_reusable_validator_accepts_valid_event(valid_event) -> None:
    validate_security_event(valid_event)


def test_reusable_validator_rejects_invalid_event(valid_event) -> None:
    event = {**valid_event, "event_id": "not-a-uuid"}

    with pytest.raises(ValidationError):
        validate_security_event(event)


def test_shared_schema_is_valid_draft_2020_12(validator) -> None:
    assert validator.schema["$schema"] == (
        "https://json-schema.org/draft/2020-12/schema"
    )


def test_valid_security_event_passes(validator, valid_event) -> None:
    assert list(validator.iter_errors(valid_event)) == []


@pytest.mark.parametrize(
    "field",
    [
        "event_id",
        "event_type",
        "observed_at",
        "source_type",
        "source_name",
        "evidence_status",
        "schema_version",
        "attributes",
    ],
)
def test_missing_required_field_is_rejected(validator, valid_event, field) -> None:
    event = copy.deepcopy(valid_event)
    del event[field]

    assert list(validator.iter_errors(event))


def test_unexpected_field_is_rejected(validator, valid_event) -> None:
    event = {**valid_event, "unrecognized_field": True}

    assert list(validator.iter_errors(event))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("event_id", "not-a-uuid"),
        ("robot_id", "not-a-uuid"),
        ("observed_at", "yesterday"),
    ],
)
def test_invalid_uuid_or_timestamp_is_rejected(
    validator, valid_event, field, value
) -> None:
    event = {**valid_event, field: value}

    assert list(validator.iter_errors(event))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("source_environment", "UNVERIFIED"),
        ("evidence_status", "SIMULATOR"),
        ("severity", "EXTREME"),
    ],
)
def test_invalid_enum_value_is_rejected(
    validator, valid_event, field, value
) -> None:
    event = {**valid_event, field: value}

    assert list(validator.iter_errors(event))


def test_negative_sequence_is_rejected(validator, valid_event) -> None:
    event = {**valid_event, "sequence": -1}

    assert list(validator.iter_errors(event))


def test_nullable_identity_metadata_is_allowed(validator, valid_event) -> None:
    event = {
        **valid_event,
        "organization_id": None,
        "site_id": None,
        "robot_id": None,
        "edge_node_id": None,
        "received_at": None,
        "sequence": None,
        "previous_hash": None,
        "event_hash": None,
    }

    assert list(validator.iter_errors(event)) == []


def test_source_environment_and_evidence_status_are_independent(
    validator, valid_event
) -> None:
    event = {
        **valid_event,
        "source_environment": "REAL",
        "evidence_status": "UNVERIFIED",
    }

    assert list(validator.iter_errors(event)) == []
