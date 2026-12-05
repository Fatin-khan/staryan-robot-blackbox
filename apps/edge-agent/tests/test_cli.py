import base64
import json
import sqlite3
from pathlib import Path
from urllib.error import URLError

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from staryan_edge_agent import cli


def _configure_enrolled_agent(database: str, key_file: str) -> Ed25519PrivateKey:
    private_key = Ed25519PrivateKey.generate()
    raw_key = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    Path(key_file).write_bytes(raw_key)
    cli._config_set(database, "edge_node_id", "11111111-1111-4111-8111-111111111111")
    cli._config_set(database, "robot_id", "22222222-2222-4222-8222-222222222222")
    cli._config_set(database, "key_file", str(Path(key_file).resolve()))
    return private_key


def test_collect_system_health_persists_contract_event(tmp_path) -> None:
    database = str(tmp_path / "edge.db")

    event = cli.collect_system_health(database)

    assert event["event_type"] == "system.health"
    assert event["source_environment"] == "REAL"
    assert event["evidence_status"] == "REAL"
    assert event["sequence"] == 1
    assert event["attributes"]["agent_status"] == "running"
    assert cli.pending_count(database) == 1

    with sqlite3.connect(database) as connection:
        row = connection.execute(
            "SELECT event_id, event_document FROM queued_events"
        ).fetchone()

    assert row[0] == event["event_id"]
    assert json.loads(row[1]) == event


def test_collection_uses_increasing_sequences(tmp_path) -> None:
    database = str(tmp_path / "edge.db")

    first = cli.collect_system_health(database)
    second = cli.collect_system_health(database)

    assert second["sequence"] == first["sequence"] + 1
    assert second["event_id"] != first["event_id"]
    assert cli.pending_count(database) == 2


def test_upload_removes_event_after_server_accepts(tmp_path, monkeypatch) -> None:
    database = str(tmp_path / "edge.db")
    event = cli.collect_system_health(database)
    private_key = _configure_enrolled_agent(database, str(tmp_path / "agent.key"))

    class Response:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["body"] = request.data
        captured["event"] = json.loads(request.data.decode("utf-8"))
        headers = {key.lower(): value for key, value in request.header_items()}
        captured["edge_id"] = headers.get("x-edge-node-id")
        captured["signature"] = headers.get("x-edge-signature")
        return Response()

    monkeypatch.setattr(cli, "urlopen", fake_urlopen)

    assert cli.upload_pending(database, "http://api.test") == 1
    assert captured["url"] == "http://api.test/v1/security-events"
    assert captured["event"]["event_id"] == event["event_id"]
    assert captured["event"]["edge_node_id"] == "11111111-1111-4111-8111-111111111111"
    assert captured["event"]["robot_id"] == "22222222-2222-4222-8222-222222222222"
    assert captured["edge_id"] == captured["event"]["edge_node_id"]
    assert captured["signature"] is not None
    canonical = json.dumps(
        captured["event"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    assert captured["body"] == canonical
    private_key.public_key().verify(
        base64.b64decode(captured["signature"]), canonical
    )
    assert cli.pending_count(database) == 0



def test_enrollment_reuses_key_after_transport_failure(tmp_path, monkeypatch) -> None:
    database = str(tmp_path / "edge.db")
    key_file = tmp_path / "agent.key"
    seen_public_keys = []

    def offline(request, timeout):
        seen_public_keys.append(json.loads(request.data.decode("utf-8"))["public_key"])
        raise URLError("network unavailable")

    monkeypatch.setattr(cli, "urlopen", offline)
    with pytest.raises(URLError):
        cli.enroll_agent(database, "http://api.test", "token", "test-agent", str(key_file))

    original_key = key_file.read_bytes()

    class Response:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({
                "edge_node_id": "11111111-1111-4111-8111-111111111111",
                "robot_id": "22222222-2222-4222-8222-222222222222",
            }).encode("utf-8")

    def online(request, timeout):
        seen_public_keys.append(json.loads(request.data.decode("utf-8"))["public_key"])
        return Response()

    monkeypatch.setattr(cli, "urlopen", online)
    result = cli.enroll_agent(
        database, "http://api.test", "token", "test-agent", str(key_file)
    )

    assert result["edge_node_id"] == "11111111-1111-4111-8111-111111111111"
    assert key_file.read_bytes() == original_key
    assert seen_public_keys[0] == seen_public_keys[1]
    assert cli._config_get(database, "key_file") == str(key_file.resolve())



def test_heartbeat_sends_api_compatible_signature(tmp_path, monkeypatch) -> None:
    database = str(tmp_path / "edge.db")
    private_key = _configure_enrolled_agent(database, str(tmp_path / "agent.key"))
    captured = {}

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({
                "edge_node_id": "11111111-1111-4111-8111-111111111111",
                "status": "ok",
                "last_heartbeat_at": "2026-10-19T00:00:00+00:00",
            }).encode("utf-8")

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["payload"] = json.loads(request.data.decode("utf-8"))
        return Response()

    monkeypatch.setattr(cli, "urlopen", fake_urlopen)
    result = cli.heartbeat_agent(database, "http://api.test")

    assert result["status"] == "ok"
    assert captured["url"] == (
        "http://api.test/v1/edge/11111111-1111-4111-8111-111111111111/heartbeat"
    )
    timestamp = captured["payload"]["timestamp"]
    assert timestamp.endswith("+00:00")
    message = (
        f"staryan-heartbeat-v1\n"
        f"11111111-1111-4111-8111-111111111111\n{timestamp}"
    ).encode()
    private_key.public_key().verify(
        base64.b64decode(captured["payload"]["signature"]), message
    )


def test_heartbeat_rejection_is_reported(tmp_path, monkeypatch) -> None:
    database = str(tmp_path / "edge.db")
    _configure_enrolled_agent(database, str(tmp_path / "agent.key"))

    def rejected(request, timeout):
        raise cli.HTTPError(request.full_url, 401, "Unauthorized", {}, None)

    monkeypatch.setattr(cli, "urlopen", rejected)
    with pytest.raises(RuntimeError, match="Heartbeat rejected"):
        cli.heartbeat_agent(database, "http://api.test")


def test_cli_continues_collection_when_heartbeat_fails(
    tmp_path, monkeypatch, capsys
) -> None:
    database = str(tmp_path / "edge.db")
    _configure_enrolled_agent(database, str(tmp_path / "agent.key"))

    def failed_heartbeat(*args, **kwargs):
        raise URLError("server unavailable")

    monkeypatch.setattr(cli, "heartbeat_agent", failed_heartbeat)
    monkeypatch.setattr(cli, "upload_pending", lambda *args, **kwargs: 0)

    cli.main(["--database", database, "--collect-only"])

    assert cli.pending_count(database) == 1
    assert "Collected system.health" in capsys.readouterr().out


def test_unenrolled_agent_keeps_events_queued(tmp_path, monkeypatch) -> None:
    database = str(tmp_path / "edge.db")
    cli.collect_system_health(database)

    def unexpected_upload(request, timeout):
        raise AssertionError("Unenrolled agent must not attempt an upload.")

    monkeypatch.setattr(cli, "urlopen", unexpected_upload)

    assert cli.upload_pending(database, "http://api.test") == 0
    assert cli.pending_count(database) == 1


def test_offline_upload_retains_event(tmp_path, monkeypatch) -> None:
    database = str(tmp_path / "edge.db")
    cli.collect_system_health(database)
    _configure_enrolled_agent(database, str(tmp_path / "agent.key"))

    def fake_urlopen(request, timeout):
        raise URLError("server unavailable")

    monkeypatch.setattr(cli, "urlopen", fake_urlopen)

    assert cli.upload_pending(database, "http://api.test") == 0
    assert cli.pending_count(database) == 1


def test_cli_collect_only(tmp_path, capsys) -> None:
    database = str(tmp_path / "edge.db")

    cli.main(["--database", database, "--collect-only"])

    output = capsys.readouterr().out
    assert "Collected system.health" in output
    assert cli.pending_count(database) == 1


def test_cli_upload_only_does_not_collect(tmp_path, monkeypatch, capsys) -> None:
    database = str(tmp_path / "edge.db")

    monkeypatch.setattr(cli, "upload_pending", lambda *args, **kwargs: 0)
    cli.main(["--database", database, "--upload-only"])

    output = capsys.readouterr().out
    assert "Collected" not in output
    assert "Upload accepted: 0" in output
    assert cli.pending_count(database) == 0


def test_sequence_continues_after_queue_is_emptied(tmp_path, monkeypatch) -> None:
    database = str(tmp_path / "edge.db")
    first = cli.collect_system_health(database)
    _configure_enrolled_agent(database, str(tmp_path / "agent.key"))

    class Response:
        status = 201

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(cli, "urlopen", lambda request, timeout: Response())
    assert cli.upload_pending(database, "http://api.test") == 1
    assert cli.pending_count(database) == 0

    second = cli.collect_system_health(database)
    third = cli.collect_system_health(database)

    assert second["sequence"] == first["sequence"] + 1
    assert third["sequence"] == second["sequence"] + 1


def test_sequence_persists_across_database_connections(tmp_path) -> None:
    database = str(tmp_path / "edge.db")

    first = cli.collect_system_health(database)
    second = cli.collect_system_health(database)

    assert second["sequence"] == first["sequence"] + 1


def test_collection_duration_is_elapsed_time(tmp_path, monkeypatch) -> None:
    database = str(tmp_path / "edge.db")
    ticks = iter([100.0, 100.25])
    monkeypatch.setattr(cli.time, "monotonic", lambda: next(ticks))

    event = cli.collect_system_health(database)

    assert event["attributes"]["collector_duration_seconds"] == 0.25

def test_continuous_mode_stops_cleanly_on_keyboard_interrupt(
    tmp_path, monkeypatch, capsys
) -> None:
    database = str(tmp_path / "edge.db")
    collected = []

    def fake_collect(db):
        event = {
            "event_type": "system.health",
            "sequence": len(collected) + 1,
            "event_id": f"test-event-{len(collected) + 1}",
        }
        collected.append(event)
        return event

    def stop_on_sleep(interval):
        assert interval == 0.01
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "collect_system_health", fake_collect)
    monkeypatch.setattr(cli, "upload_pending", lambda *args, **kwargs: 1)
    monkeypatch.setattr(cli.time, "sleep", stop_on_sleep)

    cli.main(
        [
            "--database",
            database,
            "--continuous",
            "--interval-seconds",
            "0.01",
        ]
    )

    output = capsys.readouterr().out
    assert len(collected) == 1
    assert "Collected system.health" in output
    assert "Continuous Edge Agent stopped." in output


def test_continuous_mode_retries_pending_uploads_each_cycle(
    tmp_path, monkeypatch, capsys
) -> None:
    database = str(tmp_path / "edge.db")
    collected = []
    upload_attempts = []

    def fake_collect(db):
        event = {
            "event_type": "system.health",
            "sequence": len(collected) + 1,
            "event_id": f"test-event-{len(collected) + 1}",
        }
        collected.append(event)
        return event

    def fake_upload(db, api_url):
        upload_attempts.append(len(collected))
        return 0

    def stop_after_second_cycle(interval):
        if len(collected) >= 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(cli, "collect_system_health", fake_collect)
    monkeypatch.setattr(cli, "upload_pending", fake_upload)
    monkeypatch.setattr(cli.time, "sleep", stop_after_second_cycle)

    cli.main(
        [
            "--database",
            database,
            "--continuous",
            "--interval-seconds",
            "0.01",
        ]
    )

    assert len(collected) == 2
    assert upload_attempts == [1, 2]
    assert "Continuous Edge Agent stopped." in capsys.readouterr().out


@pytest.mark.parametrize("interval", ["0", "-1", "-0.5"])
def test_continuous_mode_rejects_nonpositive_interval(interval, capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--continuous", "--interval-seconds", interval])

    assert exc.value.code == 2
    assert "greater than zero" in capsys.readouterr().err


@pytest.mark.parametrize("flag", ["--upload-only", "--collect-only"])
def test_continuous_mode_rejects_one_shot_flags(flag, capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--continuous", flag])

    assert exc.value.code == 2
    assert "cannot be combined" in capsys.readouterr().err

def test_upload_recovers_after_lost_response_and_duplicate_ack(
    tmp_path, monkeypatch
) -> None:
    database = str(tmp_path / "edge.db")
    event = cli.collect_system_health(database)
    _configure_enrolled_agent(database, str(tmp_path / "agent.key"))
    requests = []

    class ErrorBody:
        def read(self):
            return (
                b'{"detail": '
                b'"A security event with this event_id already exists."}'
            )

        def close(self):
            pass

    def server_simulation(request, timeout):
        submitted = json.loads(request.data.decode("utf-8"))
        requests.append(submitted["event_id"])

        if len(requests) == 1:
            # The server accepted and stored the event, but the response was lost.
            raise URLError("response lost after server acceptance")

        # On retry, the server reports the already-stored event as a duplicate.
        raise cli.HTTPError(
            request.full_url, 409, "Conflict", {}, ErrorBody()
        )

    monkeypatch.setattr(cli, "urlopen", server_simulation)

    assert cli.upload_pending(database, "http://api.test") == 0
    assert cli.pending_count(database) == 1

    assert cli.upload_pending(database, "http://api.test") == 1
    assert cli.pending_count(database) == 0
    assert requests == [event["event_id"], event["event_id"]]
