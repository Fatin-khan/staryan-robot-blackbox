import json

from staryan_api.evidence_package import create_evidence_package
from staryan_api.verify_evidence_cli import main


def _event():
    return {
        "event_id": "434d3125-3796-4b91-9235-3ee6a61bae67",
        "source_environment": "SIMULATOR",
        "evidence_status": "SIMULATED",
        "event_type": "motion.observed",
    }


def test_cli_verifies_valid_package(tmp_path, capsys):
    package_path = tmp_path / "evidence.zip"
    package_path.write_bytes(create_evidence_package(_event()))

    result = main([str(package_path)])

    output = json.loads(capsys.readouterr().out)
    assert result == 0
    assert output["valid"] is True
    assert output["integrity"] == "PASS"
    assert output["authenticity"] == "NOT_VERIFIED"
    assert output["event_id"] == _event()["event_id"]


def test_cli_rejects_invalid_package(tmp_path, capsys):
    package_path = tmp_path / "tampered.zip"
    package_path.write_bytes(b"not a valid evidence ZIP")

    result = main([str(package_path)])

    output = json.loads(capsys.readouterr().out)
    assert result == 1
    assert output["valid"] is False
    assert output["integrity"] == "FAIL"
    assert "error" in output


def test_cli_rejects_oversized_package_without_reading_it(tmp_path, capsys):
    package_path = tmp_path / "oversized.zip"
    with package_path.open("wb") as handle:
        handle.truncate(10 * 1024 * 1024 + 1)

    result = main([str(package_path)])

    output = json.loads(capsys.readouterr().out)
    assert result == 1
    assert output["valid"] is False
    assert "10 MiB" in output["error"]