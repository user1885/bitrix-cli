"""Scenario dispatch, source priority, profile persistence."""

from __future__ import annotations

import json
import time

import pytest

from bitrix_cli.core import callback, oauth
from bitrix_cli.core.errors import OAuthError
from bitrix_cli.core.models import TokenSet
from bitrix_cli.core.storage import Storage
from conftest import read_profile, token_response


@pytest.fixture
def seeded(storage: Storage) -> Storage:
    storage.update(
        "default",
        {
            "domain": "example.bitrix24.ru",
            "client_id": "local.profile",
            "client_secret": "secret.profile",
            "refresh_token": "refresh.profile",
        },
    )
    return storage


@pytest.fixture
def fake_refresh(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """Replace the network call, recording the arguments for assertions."""
    calls: list[dict] = []

    def _refresh(**kwargs):
        calls.append(kwargs)
        return TokenSet.from_response(token_response(refresh_token="ref-rotated"), source="refresh_token")

    monkeypatch.setattr(oauth, "refresh", _refresh)
    return calls


@pytest.fixture
def fake_login(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    calls: list[dict] = []

    monkeypatch.setattr(callback, "wait_for_code", lambda **kw: "the-code")
    monkeypatch.setattr("webbrowser.open", lambda url: True)

    def _exchange(**kwargs):
        calls.append(kwargs)
        return TokenSet.from_response(token_response(), source="authorization_code")

    monkeypatch.setattr(oauth, "exchange_code", _exchange)
    return calls


# --- Scenario B: refresh_token -------------------------------------------------------


def test_refresh_uses_profile_credentials(run, seeded, fake_refresh) -> None:
    result = run("auth", "refresh")

    assert result.code == 0
    assert fake_refresh[0]["refresh_token"] == "refresh.profile"
    assert fake_refresh[0]["client_id"] == "local.profile"
    assert json.loads(result.out)["source"] == "refresh_token"


def test_refresh_token_is_rotated_in_profile(run, seeded, fake_refresh) -> None:
    run("auth", "refresh")

    # Bitrix invalidates the old refresh_token — without rewriting it the next call would fail.
    assert read_profile(seeded)["refresh_token"] == "ref-rotated"


def test_flag_beats_env_beats_profile(run, seeded, fake_refresh, monkeypatch) -> None:
    monkeypatch.setenv("BITRIX_REFRESH_TOKEN", "refresh.env")
    monkeypatch.setenv("BITRIX_CLIENT_ID", "local.env")

    run("auth", "refresh", "--refresh-token", "refresh.flag")

    assert fake_refresh[0]["refresh_token"] == "refresh.flag"  # flag
    assert fake_refresh[0]["client_id"] == "local.env"  # env
    assert fake_refresh[0]["client_secret"] == "secret.profile"  # profile


def test_refresh_without_token_is_usage_error(run, storage) -> None:
    result = run("auth", "refresh")

    assert result.code == 2
    assert "refresh_token" in result.err


def test_no_save_leaves_profile_untouched(run, seeded, fake_refresh) -> None:
    run("auth", "refresh", "--no-save")

    assert read_profile(seeded)["refresh_token"] == "refresh.profile"


def test_oauth_error_exit_code(run, seeded, monkeypatch) -> None:
    def _refresh(**kwargs):
        raise OAuthError("invalid_grant", "expired")

    monkeypatch.setattr(oauth, "refresh", _refresh)
    result = run("auth", "refresh")

    assert result.code == 3
    assert "invalid_grant" in result.err


# --- Scenario A: authorization_code --------------------------------------------------


def test_login_exchanges_code(run, fake_login) -> None:
    result = run(
        "auth",
        "login",
        "--client-id",
        "local.1",
        "--client-secret",
        "secret",
        "--domain",
        "example.bitrix24.ru",
    )

    assert result.code == 0
    assert fake_login[0]["code"] == "the-code"
    assert fake_login[0]["redirect_uri"] == "http://localhost:8724/callback"
    assert json.loads(result.out)["source"] == "authorization_code"


def test_login_persists_credentials(run, fake_login, storage) -> None:
    run("auth", "login", "-i", "local.1", "-s", "secret", "-d", "example.bitrix24.ru")

    profile = read_profile(storage)
    assert profile["client_id"] == "local.1"
    assert profile["client_secret"] == "secret"
    assert profile["access_token"] == "acc-token-0000000001"


def test_login_without_domain_is_usage_error(run, fake_login) -> None:
    result = run("auth", "login", "-i", "local.1", "-s", "secret")

    assert result.code == 2
    assert "domain" in result.err


def test_no_browser_prints_url(run, fake_login, monkeypatch) -> None:
    monkeypatch.setattr("webbrowser.open", lambda url: pytest.fail("the browser must not open"))
    result = run("auth", "login", "-i", "local.1", "-s", "secret", "-d", "example.bitrix24.ru", "--no-browser")

    assert result.code == 0
    assert "https://example.bitrix24.ru/oauth/authorize/" in result.err


def test_redirect_uri_must_be_local(run, fake_login) -> None:
    result = run(
        "auth",
        "login",
        "-i",
        "local.1",
        "-s",
        "secret",
        "-d",
        "example.bitrix24.ru",
        "--redirect-uri",
        "https://example.com/cb",
    )

    assert result.code == 2


# --- Scenario A without a browser: the portal cookie ---------------------------------


@pytest.fixture
def fake_cookie_login(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """Cookie mode: authorize returns the code itself, no browser and no local server."""
    calls: list[dict] = []

    monkeypatch.setattr("webbrowser.open", lambda url: pytest.fail("the browser must not open"))
    monkeypatch.setattr(callback, "wait_for_code", lambda **kw: pytest.fail("no server needed"))

    def _authorize(**kwargs):
        calls.append(kwargs)
        return {"code": "cookie-code", "state": kwargs["state"]}

    monkeypatch.setattr(oauth, "authorize_with_cookie", _authorize)
    monkeypatch.setattr(
        oauth,
        "exchange_code",
        lambda **kw: TokenSet.from_response(token_response(), source="authorization_code"),
    )
    return calls


def test_login_with_cookie_skips_browser(run, fake_cookie_login) -> None:
    result = run(
        "auth", "login", "-i", "local.1", "-s", "secret", "-d", "example.bitrix24.ru",
        "--cookie", "PHPSESSID=abc",
    )

    assert result.code == 0
    assert fake_cookie_login[0]["cookie"] == "PHPSESSID=abc"
    assert fake_cookie_login[0]["domain"] == "example.bitrix24.ru"
    assert json.loads(result.out)["source"] == "authorization_code"


def test_cookie_comes_from_env(run, fake_cookie_login, monkeypatch) -> None:
    monkeypatch.setenv("BITRIX_COOKIE", "PHPSESSID=from-env")

    assert run("auth", "login", "-i", "c", "-s", "s", "-d", "example.bitrix24.ru").code == 0
    assert fake_cookie_login[0]["cookie"] == "PHPSESSID=from-env"


def test_ask_cookie_prompts(run, fake_cookie_login, monkeypatch) -> None:
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("typer.prompt", lambda *a, **kw: "  PHPSESSID=typed  ")

    result = run("auth", "login", "-i", "c", "-s", "s", "-d", "example.bitrix24.ru", "--ask-cookie")

    assert result.code == 0
    assert fake_cookie_login[0]["cookie"] == "PHPSESSID=typed"


def test_ask_cookie_without_tty_is_usage_error(run, fake_cookie_login, monkeypatch) -> None:
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)

    result = run("auth", "login", "-i", "c", "-s", "s", "-d", "example.bitrix24.ru", "--ask-cookie")

    assert result.code == 2
    assert not fake_cookie_login


def test_empty_cookie_is_usage_error(run, fake_cookie_login) -> None:
    result = run("auth", "login", "-i", "c", "-s", "s", "-d", "example.bitrix24.ru", "--cookie", "  ")

    assert result.code == 2
    assert not fake_cookie_login


def test_cookie_mode_allows_remote_redirect_uri(run, fake_cookie_login) -> None:
    # Nobody visits redirect_uri, so the localhost-only requirement does not apply here.
    result = run(
        "auth", "login", "-i", "c", "-s", "s", "-d", "example.bitrix24.ru",
        "--cookie", "PHPSESSID=abc", "--redirect-uri", "https://example.com/cb",
    )

    assert result.code == 0
    assert fake_cookie_login[0]["redirect_uri"] == "https://example.com/cb"


def test_cookie_flow_checks_state(run, monkeypatch) -> None:
    monkeypatch.setattr(oauth, "authorize_with_cookie", lambda **kw: {"code": "c", "state": "someone-else"})
    monkeypatch.setattr(oauth, "exchange_code", lambda **kw: pytest.fail("the code must not be exchanged"))

    result = run("auth", "login", "-i", "c", "-s", "s", "-d", "example.bitrix24.ru", "--cookie", "x")

    assert result.code == 6
    assert "state" in result.err


def test_cookie_is_not_persisted(run, fake_cookie_login, storage) -> None:
    run("auth", "login", "-i", "c", "-s", "s", "-d", "example.bitrix24.ru", "--cookie", "PHPSESSID=abc")

    # A cookie lives for hours: in the profile it would be stale junk and one more secret.
    assert "PHPSESSID=abc" not in storage.path.read_text(encoding="utf-8")


# --- Scenario auto -------------------------------------------------------------------


def test_get_returns_live_token_from_cache(run, seeded, monkeypatch) -> None:
    monkeypatch.setattr(oauth, "refresh", lambda **kw: pytest.fail("no network needed"))
    seeded.update("default", {"access_token": "cached", "expires": int(time.time()) + 3600})

    result = run("auth", "get")

    assert result.code == 0
    payload = json.loads(result.out)
    assert payload["access_token"] == "cached"
    assert payload["source"] == "cache"


def test_get_ignores_expired_cache(run, seeded, fake_refresh) -> None:
    seeded.update("default", {"access_token": "stale", "expires": int(time.time()) - 10})

    payload = json.loads(run("auth", "get").out)

    assert payload["source"] == "refresh_token"


def test_get_force_skips_cache(run, seeded, fake_refresh) -> None:
    seeded.update("default", {"access_token": "cached", "expires": int(time.time()) + 3600})

    payload = json.loads(run("auth", "get", "--force").out)

    assert payload["source"] == "refresh_token"
    assert len(fake_refresh) == 1


def test_get_falls_back_to_browser_when_refresh_rejected(run, seeded, fake_login, monkeypatch) -> None:
    def _refresh(**kwargs):
        raise OAuthError("invalid_grant", "expired")

    monkeypatch.setattr(oauth, "refresh", _refresh)

    payload = json.loads(run("auth", "get").out)

    assert payload["source"] == "authorization_code"


def test_get_no_input_does_not_fall_back(run, seeded, fake_login, monkeypatch) -> None:
    def _refresh(**kwargs):
        raise OAuthError("invalid_grant", "expired")

    monkeypatch.setattr(oauth, "refresh", _refresh)

    result = run("auth", "get", "--no-input")

    assert result.code == 3
    assert not fake_login


def test_get_falls_back_to_cookie_despite_no_input(run, seeded, fake_cookie_login, monkeypatch) -> None:
    def _refresh(**kwargs):
        raise OAuthError("invalid_grant", "expired")

    monkeypatch.setattr(oauth, "refresh", _refresh)

    # --no-input forbids the browser, but the cookie scenario asks nothing.
    payload = json.loads(run("auth", "get", "--no-input", "--cookie", "PHPSESSID=abc").out)

    assert payload["source"] == "authorization_code"
    assert fake_cookie_login[0]["cookie"] == "PHPSESSID=abc"


def test_get_without_any_data_is_usage_error(run, storage) -> None:
    result = run("auth", "get")

    assert result.code == 2
    assert "client_id" in result.err


def test_get_uses_named_profile(run, storage, fake_refresh) -> None:
    storage.update("staging", {"client_id": "c", "client_secret": "s", "refresh_token": "r-staging"})

    result = run("auth", "get", "--profile", "staging")

    assert result.code == 0
    assert fake_refresh[0]["refresh_token"] == "r-staging"


# --- Auxiliary commands --------------------------------------------------------------


def test_show_masks_secrets(run, seeded) -> None:
    result = run("auth", "show")

    assert result.code == 0
    assert "secret.profile" not in result.out
    assert "…" in result.out


def test_show_reveal(run, seeded) -> None:
    assert "secret.profile" in run("auth", "show", "--reveal").out


def test_show_unknown_profile(run, storage) -> None:
    assert run("auth", "show", "--profile", "nope").code == 5


def test_logout_removes_profile(run, seeded) -> None:
    assert run("auth", "logout").code == 0
    assert "default" not in seeded.list_profiles()


def test_profiles_lists_names(run, seeded, storage) -> None:
    storage.update("staging", {"client_id": "c"})

    assert run("auth", "profiles").out.split() == ["default", "staging"]
