import json
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

_CONTAINER_CONTRACT_PATH = Path("/app/packages/contracts/security-event.schema.json")
_SOURCE_CONTRACT_PATH = next(
    (
        parent / "packages" / "contracts" / "security-event.schema.json"
        for parent in Path(__file__).resolve().parents
        if (parent / "packages" / "contracts" / "security-event.schema.json").is_file()
    ),
    None,
)
CONTRACT_PATH = (
    _SOURCE_CONTRACT_PATH
    if _SOURCE_CONTRACT_PATH is not None
    else _CONTAINER_CONTRACT_PATH
)


def _is_date_time(value: object) -> bool:
    if not isinstance(value, str):
        return True

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.tzinfo is not None and parsed.utcoffset() is not None
    except ValueError:
        return False


_FORMAT_CHECKER = FormatChecker()
_FORMAT_CHECKER.checks("date-time")(_is_date_time)


@lru_cache(maxsize=1)
def get_security_event_validator() -> Draft202012Validator:
    """Load and cache the repository's shared SecurityEvent schema validator."""
    schema = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=_FORMAT_CHECKER)


def validate_security_event(event: object) -> None:
    """Raise jsonschema.ValidationError if an event violates the shared contract."""
    get_security_event_validator().validate(event)


__all__ = [
    "CONTRACT_PATH",
    "ValidationError",
    "get_security_event_validator",
    "validate_security_event",
]