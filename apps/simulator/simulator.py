import argparse
import json
import os
import time
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener, urlopen
from uuid import uuid4

SCENARIOS = {
    "normal-operation": (
        "motion.observed",
        "INFO",
        {"velocity": 0.2, "mode": "idle"},
    ),
    "unknown-network-destination": (
        "network.unknown_destination",
        "HIGH",
        {"destination": "198.51.100.42", "protocol": "TCP", "port": 443},
    ),
    "critical-process-stopped": (
        "process.critical_stopped",
        "CRITICAL",
        {"process_name": "robot_motion_controller", "running": False},
    ),
    "abnormal-command-frequency": (
        "motion.command_frequency_anomaly",
        "HIGH",
        {"commands_per_second": 250, "expected_max": 50},
    ),
    "safety-violation": (
        "safety.violation",
        "CRITICAL",
        {"reason": "simulated safety-rule trigger"},
    ),
}


def post_json(url: str, document: dict, simulator_token: str) -> int:
    request = Request(
        url,
        data=json.dumps(document).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-Simulator-Token": simulator_token,
        },
        method="POST",
    )
    try:
        host = urlsplit(url).hostname
        if host in {"127.0.0.1", "localhost", "::1"}:
            opener = build_opener(ProxyHandler({}))
            response_context = opener.open(request, timeout=5)
        else:
            response_context = urlopen(request, timeout=5)

        with response_context as response:
            return response.status
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{url} returned HTTP {exc.code}: {body}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Cannot reach {url}: {exc}") from exc


def emit_scenario(api_url: str, scenario: str, simulator_token: str) -> None:
    event_type, severity, attributes = SCENARIOS[scenario]
    now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    event_id = str(uuid4())

    # Every simulator event is explicitly marked as simulated.
    security_event = {
        "event_id": event_id,
        "organization_id": None,
        "site_id": None,
        "robot_id": None,
        "edge_node_id": None,
        "source_type": "simulator",
        "source_name": "staryan-simulator",
        "source_environment": "SIMULATOR",
        "event_type": event_type,
        "observed_at": now,
        "received_at": None,
        "sequence": int(time.time_ns() // 1000),
        "severity": severity,
        "evidence_status": "SIMULATED",
        "attributes": {"scenario": scenario, **attributes},
        "schema_version": "1.0.0",
        "previous_hash": None,
        "event_hash": None,
    }

    status = post_json(
        api_url.rstrip("/") + "/v1/security-events",
        security_event,
        simulator_token,
    )
    print(
        f"Stored simulated security event: scenario={scenario} "
        f"id={event_id} HTTP={status}",
        flush=True,
    )

    # The existing legacy detector currently evaluates telemetry events.
    # Feed its existing safety-violation rule for the matching demo scenario.
    if scenario == "safety-violation":
        telemetry_event = {
            "robot_id": "simulator-demo-robot",
            "event_type": "safety.violation",
            "observed_at": now,
            "source": "SIMULATOR",
            "payload": {
                "scenario": scenario,
                "evidence_status": "SIMULATED",
                **attributes,
            },
        }
        telemetry_status = post_json(
            api_url.rstrip("/") + "/v1/telemetry/events",
            telemetry_event,
            simulator_token,
        )
        print(
            f"Triggered existing safety detector: HTTP={telemetry_status}",
            flush=True,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Staryan simulated event producer")
    parser.add_argument(
        "--api-url",
        default=os.environ.get("STARYAN_API_URL", "http://127.0.0.1:18010"),
    )
    parser.add_argument(
        "--scenario",
        choices=sorted(SCENARIOS),
        default="normal-operation",
    )
    parser.add_argument("--interval", type=float, default=30.0)
    parser.add_argument(
        "--once",
        action="store_true",
        help="Emit one event and exit instead of running continuously.",
    )
    args = parser.parse_args()

    simulator_token = os.environ.get("SIMULATOR_INGEST_TOKEN", "")
    if len(simulator_token) < 32:
        parser.error(
            "SIMULATOR_INGEST_TOKEN must be set to a value of at least 32 characters"
        )

    if args.interval <= 0:
        parser.error("--interval must be greater than zero")

    while True:
        try:
            emit_scenario(args.api_url, args.scenario, simulator_token)
        except RuntimeError as exc:
            print(f"SIMULATOR ERROR: {exc}", flush=True)
            if args.once:
                raise SystemExit(1) from exc

        if args.once:
            return
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
