from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import pytest

from bitrix_cli.cli import app
from bitrix_cli.core.storage import Storage

ENV_VARS = (
    "BITRIX_CLIENT_ID",
    "BITRIX_CLIENT_SECRET",
    "BITRIX_REFRESH_TOKEN",
    "BITRIX_DOMAIN",
    "BITRIX_PROFILE",
    "BITRIX_SCOPE",
    "BITRIX_FORMAT",
    "BITRIX_OAUTH_URL",
    "BITRIX_REDIRECT_URI",
    "BITRIX_COOKIE",
)


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolate storage and environment: tests must never see the real ~/.bitrix-cli."""
    home = tmp_path / "cli-home"
    monkeypatch.setenv("BITRIX_CLI_HOME", str(home))
    for var in ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    return home


@dataclass(slots=True)
class Result:
    code: int
    out: str
    err: str


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]):
    """Drive the real entry point: we check both the output and the exit code."""

    def _run(*args: str) -> Result:
        monkeypatch.setattr("sys.argv", ["bitrix-cli", *args])
        try:
            code = app()
        except SystemExit as exc:  # successful completion and argument-parsing errors
            code = exc.code if isinstance(exc.code, int) else 0
        captured = capsys.readouterr()
        return Result(code=code, out=captured.out, err=captured.err)

    return _run


@pytest.fixture
def storage() -> Storage:
    return Storage()


def token_response(**overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "access_token": "acc-token-0000000001",
        "refresh_token": "ref-token-0000000001",
        "expires_in": 3600,
        "expires": 4102444800,  # 2100-01-01, guaranteed to be live
        "scope": "crm,user",
        "domain": "example.bitrix24.ru",
        "server_endpoint": "https://oauth.bitrix.info/rest/",
        "client_endpoint": "https://example.bitrix24.ru/rest/",
        "member_id": "member-1",
        "user_id": 1,
        "status": "L",
    }
    payload.update(overrides)
    return payload


def read_profile(storage: Storage, name: str = "default") -> dict:
    return json.loads(storage.path.read_text(encoding="utf-8"))["profiles"][name]
