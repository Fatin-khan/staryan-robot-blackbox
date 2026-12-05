import json
import zipfile
from io import BytesIO

import pytest

from staryan_api.evidence_package import (
    create_evidence_package,
    verify_evidence_package,
)


@pytest.fixture
def event():
    return {
        "event_id": "434d3125-3796-4b91-9235-3ee6a61bae67",
        "source_type": "simulator",
        "source_name": "local-simulator",
        "source_environment": "SIMULATOR",
        "event_type": "motion.observed",
        "observed_at": "2026-10-15T12:30:00Z",
        "evidence_status": "SIMULATED",
        "attributes": {"velocity": 0.42},
        "schema_version": "1.0.0",
    }


def _read_entries(package: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(BytesIO(package)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def _make_zip(entries: dict[str, bytes]) -> bytes:
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return output.getvalue()


def test_clean_package_verifies_and_preserves_provenance(event):
    package = create_evidence_package(event)

    result = verify_evidence_package(package)

    assert result["valid"] is True
    assert result["event_id"] == event["event_id"]
    assert result["source_environment"] == "SIMULATOR"
    assert result["evidence_status"] == "SIMULATED"
    assert result["integrity"] == "PASS"
    assert result["authenticity"] == "NOT_VERIFIED"


def test_package_is_deterministic(event):
    assert create_evidence_package(event) == create_evidence_package(event)


def test_package_contains_only_event_and_manifest(event):
    with zipfile.ZipFile(BytesIO(create_evidence_package(event))) as archive:
        assert set(archive.namelist()) == {"event.json", "manifest.json"}


def test_modified_event_file_fails_verification(event):
    entries = _read_entries(create_evidence_package(event))
    changed = json.loads(entries["event.json"])
    changed["attributes"]["velocity"] = 99.0
    entries["event.json"] = json.dumps(changed).encode()

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_evidence_package(_make_zip(entries))


def test_missing_event_file_fails_verification(event):
    entries = _read_entries(create_evidence_package(event))
    del entries["event.json"]

    with pytest.raises(ValueError, match="exactly event.json"):
        verify_evidence_package(_make_zip(entries))


def test_unexpected_file_fails_verification(event):
    entries = _read_entries(create_evidence_package(event))
    entries["extra.txt"] = b"unexpected"

    with pytest.raises(ValueError, match="exactly event.json"):
        verify_evidence_package(_make_zip(entries))


def test_manifest_event_id_mismatch_fails_verification(event):
    entries = _read_entries(create_evidence_package(event))
    manifest = json.loads(entries["manifest.json"])
    manifest["event_id"] = "different-event"
    entries["manifest.json"] = json.dumps(manifest).encode()

    with pytest.raises(ValueError, match="event_id"):
        verify_evidence_package(_make_zip(entries))


def test_manifest_provenance_mismatch_fails_verification(event):
    entries = _read_entries(create_evidence_package(event))
    manifest = json.loads(entries["manifest.json"])
    manifest["evidence_status"] = "REAL"
    entries["manifest.json"] = json.dumps(manifest).encode()

    with pytest.raises(ValueError, match="evidence_status"):
        verify_evidence_package(_make_zip(entries))


def test_missing_manifest_hash_fails_verification(event):
    entries = _read_entries(create_evidence_package(event))
    manifest = json.loads(entries["manifest.json"])
    manifest["files"]["event.json"]["sha256"] = "0" * 64
    entries["manifest.json"] = json.dumps(manifest).encode()

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        verify_evidence_package(_make_zip(entries))


def test_duplicate_zip_entry_fails_verification(event):
    entries = _read_entries(create_evidence_package(event))
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("event.json", entries["event.json"])
        archive.writestr("event.json", entries["event.json"])
        archive.writestr("manifest.json", entries["manifest.json"])

    with pytest.raises(ValueError, match="duplicate ZIP entries"):
        verify_evidence_package(output.getvalue())


def test_missing_provenance_is_rejected(event):
    del event["source_environment"]

    with pytest.raises(ValueError, match="provenance labels"):
        create_evidence_package(event)
