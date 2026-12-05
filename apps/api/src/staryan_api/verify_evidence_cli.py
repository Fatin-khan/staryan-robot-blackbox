"""Standalone command-line verifier for Staryan evidence ZIP packages."""

import argparse
import json
import sys
from pathlib import Path

from staryan_api.evidence_package import verify_evidence_package

MAX_PACKAGE_BYTES = 10 * 1024 * 1024


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify Staryan evidence package integrity. "
            "A successful check does not prove authenticity."
        )
    )
    parser.add_argument("package", type=Path, help="Path to an evidence ZIP package")
    args = parser.parse_args(argv)

    try:
        size = args.package.stat().st_size
        if size > MAX_PACKAGE_BYTES:
            raise ValueError("Evidence package exceeds the 10 MiB limit.")
        package = args.package.read_bytes()
        result = verify_evidence_package(package)
    except (OSError, ValueError) as exc:
        print(
            json.dumps(
                {"valid": False, "integrity": "FAIL", "error": str(exc)},
                indent=2,
            )
        )
        return 1

    print(json.dumps(result, indent=2))
    return 0 if result.get("valid") is True else 1


if __name__ == "__main__":
    sys.exit(main())