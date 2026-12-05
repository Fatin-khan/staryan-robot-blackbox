import argparse
import base64
import ipaddress
import json
import os
import platform
import sqlite3
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    ProxyHandler,
    Request,
    build_opener,
)
from urllib.request import (
    urlopen as _stdlib_urlopen,
)
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DEFAULT_API_URL = "http://127.0.0.1:18010"

def urlopen(request, timeout=5.0):
    """Bypass configured proxies for loopback API URLs only."""
    hostname = urlsplit(request.full_url).hostname
    is_loopback = hostname == "localhost"

    if hostname:
        try:
            is_loopback = is_loopback or ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            pass

    if is_loopback:
        opener = build_opener(ProxyHandler({}))
        return opener.open(request, timeout=timeout)

    return _stdlib_urlopen(request, timeout=timeout)
DEFAULT_DATABASE = "data/edge-agent.db"
SCHEMA_VERSION = "1.0"


def _connect(database: str) -> sqlite3.Connection:
    if database != ":memory:":
        Path(database).parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(database, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=FULL")
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS queued_events (
            sequence INTEGER PRIMARY KEY,
            event_id TEXT NOT NULL UNIQUE,
            event_document TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS agent_state (
            state_key TEXT PRIMARY KEY,
            state_value INTEGER NOT NULL
        )
        """
    )
    connection.execute(
        """
        INSERT OR IGNORE INTO agent_state (state_key, state_value)
        VALUES (
            'last_sequence',
            COALESCE((SELECT MAX(sequence) FROM queued_events), 0)
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS agent_config (
            config_key TEXT PRIMARY KEY,
            config_value TEXT NOT NULL
        )
        """
    )
    connection.commit()
    return connection


def _config_get(database: str, key: str) -> str | None:
    with _connect(database) as connection:
        row = connection.execute(
            "SELECT config_value FROM agent_config WHERE config_key = ?", (key,)
        ).fetchone()
        return None if row is None else str(row["config_value"])


def _config_set(database: str, key: str, value: str) -> None:
    with _connect(database) as connection:
        connection.execute(
            """
            INSERT INTO agent_config (config_key, config_value)
            VALUES (?, ?)
            ON CONFLICT(config_key) DO UPDATE SET config_value = excluded.config_value
            """,
            (key, value),
        )


def _load_private_key(key_file: str) -> Ed25519PrivateKey:
    raw = Path(key_file).read_bytes()
    if len(raw) != 32:
        raise ValueError("The private-key file must contain exactly 32 bytes.")
    return Ed25519PrivateKey.from_private_bytes(raw)


def enroll_agent(
    database: str,
    api_url: str,
    enrollment_token: str,
    agent_name: str,
    key_file: str,
    timeout: float = 10.0,
) -> dict:
    """Enroll this local agent using a one-time token and a persistent Ed25519 key."""
    if _config_get(database, "edge_node_id") or _config_get(database, "robot_id"):
        raise RuntimeError("This database is already enrolled; refusing to replace its identity.")

    key_path = Path(key_file)
    key_path.parent.mkdir(parents=True, exist_ok=True)

    # Reuse a valid key after a transport failure, but only before this
    # database has acquired an enrolled identity.
    if key_path.exists():
        private_key = _load_private_key(str(key_path))
    else:
        private_key = Ed25519PrivateKey.generate()
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        with key_path.open("xb") as handle:
            handle.write(private_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass

    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    payload = {
        "token": enrollment_token,
        "name": agent_name,
        "public_key": base64.b64encode(public_bytes).decode("ascii"),
    }
    request = Request(
        api_url.rstrip("/") + "/v1/edge/enroll",
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
            if response.status != 201:
                raise RuntimeError(f"Enrollment was not accepted (HTTP {response.status}).")
    except HTTPError as exc:
        raise RuntimeError(f"Enrollment rejected (HTTP {exc.code}).") from exc

    edge_node_id = result.get("edge_node_id")
    robot_id = result.get("robot_id")
    if not isinstance(edge_node_id, str) or not isinstance(robot_id, str):
        raise RuntimeError("Enrollment response did not contain valid identity IDs.")

    _config_set(database, "edge_node_id", edge_node_id)
    _config_set(database, "robot_id", robot_id)
    _config_set(database, "key_file", str(key_path.resolve()))
    return result



def heartbeat_agent(
    database: str = DEFAULT_DATABASE,
    api_url: str = DEFAULT_API_URL,
    timeout: float = 5.0,
) -> dict:
    """Send a signed heartbeat for this enrolled Edge Agent."""
    edge_node_id = _config_get(database, "edge_node_id")
    robot_id = _config_get(database, "robot_id")
    key_file = _config_get(database, "key_file")
    if not edge_node_id or not robot_id or not key_file:
        raise RuntimeError("This agent is not enrolled; heartbeat was not sent.")

    private_key = _load_private_key(key_file)
    timestamp = datetime.now(UTC).isoformat()
    signed_message = (
        f"staryan-heartbeat-v1\n{edge_node_id}\n{timestamp}"
    ).encode()
    signature = base64.b64encode(private_key.sign(signed_message)).decode("ascii")
    payload = {"timestamp": timestamp, "signature": signature}
    request = Request(
        api_url.rstrip("/") + f"/v1/edge/{edge_node_id}/heartbeat",
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(request, timeout=timeout) as response:
            if response.status != 200:
                raise RuntimeError(
                    f"Heartbeat was not accepted (HTTP {response.status})."
                )
            result = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise RuntimeError(f"Heartbeat rejected (HTTP {exc.code}).") from exc

    if not isinstance(result, dict):
        raise RuntimeError("Heartbeat response was not a JSON object.")
    if result.get("edge_node_id") != edge_node_id or result.get("status") != "ok":
        raise RuntimeError("Heartbeat response did not confirm this Edge Agent identity.")
    return result


def collect_system_health(database: str = DEFAULT_DATABASE) -> dict:
    """Collect one host-health event and durably enqueue it before returning."""
    import psutil

    collection_started = time.monotonic()
    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    cpu_percent = psutil.cpu_percent(interval=0.1)
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(str(Path.cwd()))

    event_id = str(uuid4())
    attributes = {
        "agent_status": "running",
        "platform": platform.platform(),
        "cpu_percent": cpu_percent,
        "memory_percent": memory.percent,
        "memory_available_bytes": memory.available,
        "disk_percent": disk.percent,
        "disk_free_bytes": disk.free,
        "boot_time_epoch": psutil.boot_time(),
        "collector_duration_seconds": round(time.monotonic() - collection_started, 3),
    }

    with _connect(database) as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            "UPDATE agent_state SET state_value = state_value + 1 "
            "WHERE state_key = 'last_sequence'"
        )
        row = connection.execute(
            "SELECT state_value FROM agent_state WHERE state_key = 'last_sequence'"
        ).fetchone()
        if row is None:
            raise RuntimeError("Persistent Edge Agent sequence state is missing.")
        sequence = int(row["state_value"])

        event = {
            "event_id": event_id,
            "event_type": "system.health",
            "observed_at": now,
            "source_type": "system",
            "source_name": "system-health-collector",
            "source_environment": "REAL",
            "evidence_status": "REAL",
            "severity": "INFO",
            "sequence": sequence,
            "schema_version": SCHEMA_VERSION,
            "attributes": attributes,
        }

        connection.execute(
            """
            INSERT INTO queued_events
                (sequence, event_id, event_document, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                sequence,
                event_id,
                json.dumps(event, sort_keys=True, separators=(",", ":")),
                now,
            ),
        )

    return event


def pending_count(database: str = DEFAULT_DATABASE) -> int:
    with _connect(database) as connection:
        row = connection.execute(
            "SELECT COUNT(*) AS count FROM queued_events"
        ).fetchone()
        return int(row["count"])


def upload_pending(
    database: str = DEFAULT_DATABASE,
    api_url: str = DEFAULT_API_URL,
    timeout: float = 5.0,
) -> int:
    """Upload in sequence order; acknowledge only confirmed acceptance or duplicate."""
    endpoint = api_url.rstrip("/") + "/v1/security-events"
    edge_node_id = _config_get(database, "edge_node_id")
    robot_id = _config_get(database, "robot_id")
    key_file = _config_get(database, "key_file")
    if not edge_node_id or not robot_id or not key_file:
        print(
            "Upload paused; this agent is not enrolled. Events remain queued.",
            file=sys.stderr,
        )
        return 0
    try:
        private_key = _load_private_key(key_file)
    except (OSError, ValueError) as exc:
        print(
            f"Upload paused; the enrolled private key cannot be loaded: {exc}",
            file=sys.stderr,
        )
        return 0

    uploaded = 0

    while True:
        with _connect(database) as connection:
            row = connection.execute(
                "SELECT sequence, event_id, event_document "
                "FROM queued_events ORDER BY sequence LIMIT 1"
            ).fetchone()

        if row is None:
            break

        event = json.loads(row["event_document"])
        event["edge_node_id"] = edge_node_id
        event["robot_id"] = robot_id
        canonical_event = json.dumps(
            event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        signature = base64.b64encode(private_key.sign(canonical_event)).decode("ascii")
        request = Request(
            endpoint,
            data=canonical_event,
            headers={
                "Content-Type": "application/json",
                "X-Edge-Node-Id": edge_node_id,
                "X-Edge-Signature": signature,
            },
            method="POST",
        )

        accepted = False
        try:
            with urlopen(request, timeout=timeout) as response:
                accepted = response.status == 201
        except HTTPError as exc:
            try:
                error_body = json.loads(exc.read().decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                error_body = {}

            # A previous request may have reached the server even if its response
            # was lost. The API's explicit duplicate response makes retry safe.
            accepted = (
                exc.code == 409
                and error_body.get("detail")
                == "A security event with this event_id already exists."
            )
        except (URLError, TimeoutError, OSError) as exc:
            print(f"Upload paused; event remains queued: {exc}", file=sys.stderr)
            break

        if not accepted:
            print(
                f"Upload not confirmed for event {row['event_id']}; "
                "event remains queued.",
                file=sys.stderr,
            )
            break

        with _connect(database) as connection:
            connection.execute(
                "DELETE FROM queued_events WHERE sequence = ? AND event_id = ?",
                (row["sequence"], row["event_id"]),
            )
        uploaded += 1

    return uploaded


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Collect host health and reliably queue Staryan security events."
    )
    parser.add_argument("--database", default=DEFAULT_DATABASE)
    parser.add_argument("--api-url", default=DEFAULT_API_URL)
    parser.add_argument("--enroll-token", help="One-time administrator-issued enrollment token.")
    parser.add_argument("--agent-name", default=platform.node())
    parser.add_argument("--key-file", default="data/edge-agent.key")
    parser.add_argument(
        "--upload-only",
        action="store_true",
        help="Upload queued events without collecting a new health event.",
    )
    parser.add_argument(
        "--collect-only",
        action="store_true",
        help="Collect and queue a health event without uploading.",
    )
    parser.add_argument(
        "--continuous",
        action="store_true",
        help="Continuously collect health events and retry queued uploads.",
    )
    parser.add_argument(
        "--interval-seconds",
        type=float,
        default=30.0,
        help="Seconds between continuous collection cycles (default: 30).",
    )
    args = parser.parse_args(argv)

    if args.enroll_token:
        try:
            result = enroll_agent(
                args.database,
                args.api_url,
                args.enroll_token,
                args.agent_name,
                args.key_file,
            )
        except (OSError, ValueError, RuntimeError, URLError, TimeoutError) as exc:
            parser.error(f"Enrollment failed: {exc}")
        print(
            f"Enrolled Edge Agent {result['edge_node_id']} "
            f"for robot {result['robot_id']}."
        )
        return

    if args.continuous:
        if args.upload_only or args.collect_only:
            parser.error(
                "--continuous cannot be combined with --upload-only or --collect-only"
            )
        if args.interval_seconds <= 0:
            parser.error("--interval-seconds must be greater than zero")

        try:
            while True:
                if (
                    _config_get(args.database, "edge_node_id")
                    and _config_get(args.database, "robot_id")
                    and _config_get(args.database, "key_file")
                ):
                    try:
                        heartbeat = heartbeat_agent(args.database, args.api_url)
                        print(
                            f"Heartbeat accepted for Edge Agent "
                            f"{heartbeat['edge_node_id']}."
                        )
                    except (OSError, ValueError, RuntimeError, URLError, TimeoutError) as exc:
                        print(
                            "Heartbeat failed; continuing with queued-event handling: "
                            f"{exc}",
                            file=sys.stderr,
                        )

                event = collect_system_health(args.database)
                print(
                    f"Collected {event['event_type']} "
                    f"(sequence={event['sequence']}, id={event['event_id']})."
                )
                uploaded = upload_pending(args.database, args.api_url)
                print(
                    f"Upload accepted: {uploaded}; "
                    f"still queued: {pending_count(args.database)}."
                )
                time.sleep(args.interval_seconds)
        except KeyboardInterrupt:
            print("Continuous Edge Agent stopped.")
        return

    if (
        _config_get(args.database, "edge_node_id")
        and _config_get(args.database, "robot_id")
        and _config_get(args.database, "key_file")
    ):
        try:
            heartbeat = heartbeat_agent(args.database, args.api_url)
            print(f"Heartbeat accepted for Edge Agent {heartbeat['edge_node_id']}.")
        except (OSError, ValueError, RuntimeError, URLError, TimeoutError) as exc:
            print(
                f"Heartbeat failed; continuing with queued-event handling: {exc}",
                file=sys.stderr,
            )

    if not args.upload_only:
        event = collect_system_health(args.database)
        print(
            f"Collected {event['event_type']} "
            f"(sequence={event['sequence']}, id={event['event_id']})."
        )

    if not args.collect_only:
        uploaded = upload_pending(args.database, args.api_url)
        print(f"Upload accepted: {uploaded}; still queued: {pending_count(args.database)}.")


if __name__ == "__main__":
    main()
