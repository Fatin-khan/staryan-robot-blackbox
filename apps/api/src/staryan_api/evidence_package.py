"""Create and verify local Staryan security-event evidence packages.

The SHA-256 manifest detects accidental changes and inconsistencies. It does
not authenticate the source or protect against an attacker rewriting the
event and manifest together.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from io import BytesIO
from typing import Any

PACKAGE_FORMAT = "staryan-evidence-package/v1"
EVENT_FILENAME = "event.json"
MANIFEST_FILENAME = "manifest.json"
EXPECTED_FILES = {EVENT_FILENAME, MANIFEST_FILENAME}
_FIXED_ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)


def _canonical_json(document: dict[str, Any]) -> bytes:
    """Serialize a JSON document deterministically."""
    return json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _zip_entry(archive: zipfile.ZipFile, name: str, content: bytes) -> None:
    """Write a stable ZIP entry without filesystem metadata."""
    info = zipfile.ZipInfo(name, date_time=_FIXED_ZIP_TIMESTAMP)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    archive.writestr(info, content)


def create_evidence_package(event: dict[str, Any]) -> bytes:
    """Return a deterministic ZIP package for a persisted security event."""
    event_id = event.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        raise ValueError("Event must contain a non-empty event_id.")

    source_environment = event.get("source_environment")
    evidence_status = event.get("evidence_status")
    if not isinstance(source_environment, str) or not isinstance(
        evidence_status, str
    ):
        raise ValueError("Event must preserve both provenance labels.")

    event_bytes = _canonical_json(event)
    manifest = {
        "package_format": PACKAGE_FORMAT,
        "event_id": event_id,
        "source_environment": source_environment,
        "evidence_status": evidence_status,
        "files": {
            EVENT_FILENAME: {
                "sha256": hashlib.sha256(event_bytes).hexdigest(),
            }
        },
    }
    manifest_bytes = _canonical_json(manifest)

    output = BytesIO()
    with zipfile.ZipFile(output, mode="w") as archive:
        _zip_entry(archive, EVENT_FILENAME, event_bytes)
        _zip_entry(archive, MANIFEST_FILENAME, manifest_bytes)
    return output.getvalue()


def verify_evidence_package(package: bytes) -> dict[str, Any]:
    """Verify package structure, manifest metadata, and event-file digest.

    Raises ValueError for any verification failure. A successful result means
    only that the package is internally consistent, not that it is authentic.
    """
    try:
        with zipfile.ZipFile(BytesIO(package), mode="r") as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise ValueError("Package contains duplicate ZIP entries.")
            if set(names) != EXPECTED_FILES or len(names) != len(EXPECTED_FILES):
                raise ValueError(
                    "Package must contain exactly event.json and manifest.json."
                )

            event_bytes = archive.read(EVENT_FILENAME)
            manifest_bytes = archive.read(MANIFEST_FILENAME)
        event = json.loads(event_bytes)
        manifest = json.loads(manifest_bytes)
    except ValueError:
        raise
    except (zipfile.BadZipFile, KeyError, OSError, json.JSONDecodeError) as exc:
        raise ValueError("Package is not a valid evidence ZIP.") from exc

    if not isinstance(event, dict) or not isinstance(manifest, dict):
        raise ValueError("Event and manifest must both be JSON objects.")

    if manifest.get("package_format") != PACKAGE_FORMAT:
        raise ValueError("Unsupported or missing package format.")

    event_id = event.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        raise ValueError("Event has no valid event_id.")
    if manifest.get("event_id") != event_id:
        raise ValueError("Manifest event_id does not match event.json.")

    for field in ("source_environment", "evidence_status"):
        if not isinstance(event.get(field), str):
            raise ValueError(f"Event is missing provenance field {field}.")
        if manifest.get(field) != event[field]:
            raise ValueError(f"Manifest {field} does not match event.json.")

    files = manifest.get("files")
    if not isinstance(files, dict) or set(files) != {EVENT_FILENAME}:
        raise ValueError("Manifest file list is missing or unexpected.")

    event_record = files[EVENT_FILENAME]
    if not isinstance(event_record, dict):
        raise ValueError("Manifest event.json entry is invalid.")

    expected_digest = event_record.get("sha256")
    actual_digest = hashlib.sha256(event_bytes).hexdigest()
    if not isinstance(expected_digest, str) or expected_digest != actual_digest:
        raise ValueError("SHA-256 mismatch for event.json.")

    return {
        "valid": True,
        "event_id": event_id,
        "source_environment": event["source_environment"],
        "evidence_status": event["evidence_status"],
        "integrity": "PASS",
        "authenticity": "NOT_VERIFIED",
        "message": (
            "Package contents and manifest are internally consistent; "
            "event authenticity and origin are not verified."
        ),
    }
