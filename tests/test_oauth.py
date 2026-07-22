"""Transport layer: parsing the token endpoint responses."""

from __future__ import annotations

import httpx
import pytest

from bitrix_cli.core import oauth
from bitrix_cli.core.errors import CallbackError, NetworkError, OAuthError
from conftest import token_response

REDIRECT_URI = "http://localhost:8724/callback"


def client_returning(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def authorize_with_cookie(handler, **overrides) -> dict[str, str]:
    kwargs = {
        "domain": "example.bitrix24.ru",
        "client_id": "local.1",
        "redirect_uri": REDIRECT_URI,
        "state": "st4te",
        "scope": None,
        "cookie": "BITRIX_SM_LOGIN=admin; PHPSESSID=abc",
    }
    kwargs.update(overrides)
    with client_returning(handler) as http:
        return oauth.authorize_with_cookie(**kwargs, client=http)


def test_refresh_parses_tokens() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(dict(httpx.QueryParams(request.content.decode())))
        return httpx.Response(200, json=token_response())

    with client_returning(handler) as http:
        tokens = oauth.refresh(
            refresh_token="old-refresh",
            client_id="local.1",
            client_secret="secret",
            client=http,
        )

    assert seen["grant_type"] == "refresh_token"
    # Bitrix requires client_id/client_secret for the refresh grant too.
    assert seen["client_id"] == "local.1"
    assert seen["client_secret"] == "secret"
    assert seen["refresh_token"] == "old-refresh"
    assert tokens.access_token == "acc-token-0000000001"
    assert tokens.source == "refresh_token"


def test_exchange_code_sends_redirect_uri() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(dict(httpx.QueryParams(request.content.decode())))
        return httpx.Response(200, json=token_response())

    with client_returning(handler) as http:
        oauth.exchange_code(
            code="the-code",
            client_id="local.1",
            client_secret="secret",
            redirect_uri="http://localhost:8724/callback",
            client=http,
        )

    assert seen["grant_type"] == "authorization_code"
    assert seen["code"] == "the-code"
    assert seen["redirect_uri"] == "http://localhost:8724/callback"


def test_oauth_error_carries_code_and_hint() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400, json={"error": "invalid_grant", "error_description": "Refresh token is expired"}
        )

    with client_returning(handler) as http, pytest.raises(OAuthError) as info:
        oauth.refresh(refresh_token="x", client_id="a", client_secret="b", client=http)

    assert info.value.code == "invalid_grant"
    assert info.value.exit_code == 3
    assert info.value.hint


def test_html_error_page_is_network_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(502, text="<html>bad gateway</html>")

    with client_returning(handler) as http, pytest.raises(NetworkError) as info:
        oauth.refresh(refresh_token="x", client_id="a", client_secret="b", client=http)

    assert info.value.exit_code == 4


def test_timeout_is_network_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("too slow", request=request)

    with client_returning(handler) as http, pytest.raises(NetworkError):
        oauth.refresh(refresh_token="x", client_id="a", client_secret="b", client=http)


def test_response_without_access_token_rejected() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"scope": "crm"})

    with client_returning(handler) as http, pytest.raises(OAuthError) as info:
        oauth.refresh(refresh_token="x", client_id="a", client_secret="b", client=http)

    assert info.value.code == "malformed_response"


# --- Cookie mode: the code without a browser -----------------------------------------


def test_cookie_flow_reads_code_from_location() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(302, headers={"Location": f"{REDIRECT_URI}?code=the-code&state=st4te"})

    params = authorize_with_cookie(handler)

    assert params == {"code": "the-code", "state": "st4te"}
    assert seen[0].url.path == "/oauth/authorize/"
    assert seen[0].headers["cookie"] == "BITRIX_SM_LOGIN=admin; PHPSESSID=abc"
    # redirect_uri must not be requested — nobody listens there, the code comes from the header.
    assert len(seen) == 1


def test_cookie_flow_follows_intermediate_redirects() -> None:
    hops = ["https://example.bitrix24.ru/oauth/authorize/step2/", f"{REDIRECT_URI}?code=c&state=st4te"]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": hops.pop(0)})

    assert authorize_with_cookie(handler)["code"] == "c"


def test_cookie_flow_reports_portal_error_params() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": f"{REDIRECT_URI}?error=access_denied"})

    assert authorize_with_cookie(handler) == {"error": "access_denied"}


def test_stale_cookie_gives_callback_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>login form</html>")

    with pytest.raises(CallbackError) as info:
        authorize_with_cookie(handler)

    assert info.value.exit_code == 6
    assert "cookie" in (info.value.hint or "")


def test_redirect_loop_is_bounded() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://example.bitrix24.ru/auth/"})

    with pytest.raises(CallbackError) as info:
        authorize_with_cookie(handler)

    assert "redirects" in info.value.message


def test_authorize_url_contains_state_and_scope() -> None:
    url = oauth.authorize_url("example.bitrix24.ru", "local.1", "http://localhost:1/cb", "st4te", "crm,user")
    assert url.startswith("https://example.bitrix24.ru/oauth/authorize/?")
    assert "state=st4te" in url
    assert "scope=crm%2Cuser" in url
    assert "response_type=code" in url
