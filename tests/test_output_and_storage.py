"""Output formatting, masking, and the profile storage."""

from __future__ import annotations

import json
import time

import pytest

from bitrix_cli.core import oauth
from bitrix_cli.core.errors import StorageError, UsageError
from bitrix_cli.core.models import TokenSet
from bitrix_cli.core.output import Format, mask, render, render_field
from bitrix_cli.core.storage import Storage
from conftest import token_response


@pytest.fixture
def fake_refresh(monkeypatch: pytest.MonkeyPatch, storage: Storage) -> None:
    storage.update("default", {"client_id": "c", "client_secret": "s", "refresh_token": "r"})
    monkeypatch.setattr(
        oauth, "refresh", lambda **kw: TokenSet.from_response(token_response(), source="refresh_token")
    )


# --- Formats -------------------------------------------------------------------------


def test_field_prints_only_value(run, fake_refresh) -> None:
    result = run("auth", "refresh", "--field", "access_token")

    assert result.out.strip() == "acc-token-0000000001"
    assert result.out.count("\n") == 1


def test_unknown_field_is_usage_error(run, fake_refresh) -> None:
    result = run("auth", "refresh", "--field", "nope")

    assert result.code == 2
    assert "nope" in result.err


def test_plain_format_has_no_trailing_newline(run, fake_refresh) -> None:
    assert run("auth", "refresh", "-f", "plain").out == "acc-token-0000000001"


def test_env_format_is_shell_ready(run, fake_refresh) -> None:
    lines = run("auth", "refresh", "-f", "env").out.splitlines()

    assert "BITRIX_ACCESS_TOKEN='acc-token-0000000001'" in lines
    assert "BITRIX_DOMAIN='example.bitrix24.ru'" in lines


def test_env_format_escapes_quotes() -> None:
    rendered = render({"scope": "a'b"}, Format.ENV)

    assert rendered == """BITRIX_SCOPE='a'"'"'b'"""


def test_table_masks_secrets_by_default() -> None:
    rendered = render({"access_token": "abcdefghijklmnop", "domain": "x"}, Format.TABLE)

    assert "abcd…mnop" in rendered
    assert "abcdefghijklmnop" not in rendered


def test_mask_hides_short_values_entirely() -> None:
    assert mask("short") == "…"


def test_render_field_missing_lists_available() -> None:
    with pytest.raises(UsageError) as info:
        render_field({"access_token": "x"}, "domain")

    assert "access_token" in (info.value.hint or "")


def test_result_goes_to_stdout_only(run, fake_refresh) -> None:
    result = run("auth", "refresh", "--verbose")

    assert json.loads(result.out)  # stdout stays machine-readable
    assert "[bitrix-cli]" in result.err  # progress goes to stderr


# --- Model ---------------------------------------------------------------------------


def test_expires_restored_from_expires_in() -> None:
    tokens = TokenSet.from_response(
        {"access_token": "a", "expires_in": 3600}, source="refresh_token"
    )

    assert tokens.expires is not None
    assert abs(tokens.expires - (time.time() + 3600)) < 5


def test_unknown_fields_survive_in_output() -> None:
    tokens = TokenSet.from_response(
        token_response(new_bitrix_field="value"), source="refresh_token"
    )

    assert tokens.to_dict()["new_bitrix_field"] == "value"


def test_is_alive_requires_leeway() -> None:
    assert not TokenSet(access_token="a", expires=int(time.time()) + 30).is_alive()
    assert TokenSet(access_token="a", expires=int(time.time()) + 600).is_alive()


# --- Storage -------------------------------------------------------------------------


def test_update_merges_and_keeps_existing(storage: Storage) -> None:
    storage.update("default", {"client_id": "c", "refresh_token": "r1"})
    storage.update("default", {"refresh_token": "r2"})

    profile = storage.get("default")
    assert profile == {
        "client_id": "c",
        "refresh_token": "r2",
        "updated_at": profile["updated_at"],
    }


def test_update_ignores_none_values(storage: Storage) -> None:
    storage.update("default", {"client_id": "c"})
    storage.update("default", {"client_id": None})

    assert storage.get("default")["client_id"] == "c"


def test_corrupted_storage_reports_exit_5(storage: Storage) -> None:
    storage.path.parent.mkdir(parents=True, exist_ok=True)
    storage.path.write_text("{ not json", encoding="utf-8")

    with pytest.raises(StorageError) as info:
        storage.get("default")

    assert info.value.exit_code == 5


def test_delete_unknown_profile(storage: Storage) -> None:
    storage.update("default", {"client_id": "c"})

    with pytest.raises(StorageError):
        storage.delete("other")


def test_write_leaves_no_temp_files(storage: Storage) -> None:
    storage.update("default", {"client_id": "c"})

    leftovers = [p.name for p in storage.path.parent.iterdir() if p.name != "credentials.json"]
    assert leftovers == []
