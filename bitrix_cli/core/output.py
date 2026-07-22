"""Result formatting: json / env / plain / table, and secret masking."""

from __future__ import annotations

import json
from enum import StrEnum
from typing import Any

from .errors import UsageError
from .models import SECRET_FIELDS


class Format(StrEnum):
    JSON = "json"
    ENV = "env"
    PLAIN = "plain"
    TABLE = "table"


def mask(value: Any) -> str:
    text = str(value)
    if len(text) <= 12:
        return "…"
    return f"{text[:4]}…{text[-4:]}"


def render(data: dict[str, Any], fmt: Format, *, reveal: bool = False) -> str:
    match fmt:
        case Format.JSON:
            return json.dumps(data, indent=2, ensure_ascii=False)
        case Format.ENV:
            return _render_env(data)
        case Format.PLAIN:
            return _render_plain(data)
        case Format.TABLE:
            return _render_table(data, reveal=reveal)
    raise UsageError(f"unknown output format: {fmt}")


def render_field(data: dict[str, Any], name: str) -> str:
    if name not in data:
        available = ", ".join(sorted(data))
        raise UsageError(f"field '{name}' is not in the response", hint=f"available: {available}")
    return str(data[name])


def _render_env(data: dict[str, Any]) -> str:
    lines = []
    for key, value in data.items():
        # Single quotes: the value must not be interpreted by the shell.
        escaped = str(value).replace("'", "'\"'\"'")
        lines.append(f"BITRIX_{key.upper()}='{escaped}'")
    return "\n".join(lines)


def _render_plain(data: dict[str, Any]) -> str:
    token = data.get("access_token")
    if not token:
        raise UsageError("the result has no access_token for the plain format")
    return str(token)


def _render_table(data: dict[str, Any], *, reveal: bool) -> str:
    rows = [
        (key, str(value) if reveal or key not in SECRET_FIELDS else mask(value))
        for key, value in data.items()
    ]
    if not rows:
        return ""
    width = max(len(key) for key, _ in rows)
    return "\n".join(f"{key.ljust(width)}  {value}" for key, value in rows)
