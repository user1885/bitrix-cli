"""Bitrix24 OAuth 2.0 client: code exchange and token refresh."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import httpx

from .errors import CallbackError, NetworkError, OAuthError
from .models import TokenSet

DEFAULT_OAUTH_URL = "https://oauth.bitrix.info/oauth/token/"

# How many Location hops we follow in cookie mode: the portal bounces through a couple
# of internal addresses before handing back the redirect with the code.
MAX_REDIRECTS = 5

# Hints for the usual Bitrix responses — otherwise the user only sees an error code.
_HINTS = {
    "invalid_grant": "the code or refresh_token was already used or has expired — authorize again",
    "invalid_client": "the application's client_id / client_secret do not match",
    "invalid_request": "check redirect_uri: it must match the application settings",
    "NO_AUTH_FOUND": "the application is not installed on the portal, or was revoked",
}


def authorize_url(domain: str, client_id: str, redirect_uri: str, state: str, scope: str | None) -> str:
    params = {
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "state": state,
    }
    if scope:
        params["scope"] = scope
    return f"https://{domain}/oauth/authorize/?{urlencode(params)}"


def authorize_with_cookie(
    *,
    domain: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    scope: str | None,
    cookie: str,
    timeout: float = 30.0,
    client: httpx.Client | None = None,
) -> dict[str, str]:
    """Walk /oauth/authorize/ with a portal session cookie instead of a browser.

    Returns the query parameters of the final redirect (code, state, …). redirect_uri itself is
    never requested: the code is read from the Location header, so no local server is needed.
    """
    url = authorize_url(domain, client_id, redirect_uri, state, scope)
    owned = client is None
    http = client or httpx.Client(timeout=timeout)
    try:
        for _ in range(MAX_REDIRECTS):
            # follow_redirects=False is mandatory: otherwise httpx would walk to redirect_uri,
            # where nobody listens, and the code would be lost inside a connection error.
            response = _send(http, "GET", url, headers={"Cookie": cookie}, follow_redirects=False)
            location = response.headers.get("location")
            if not (response.is_redirect and location):
                raise CallbackError(
                    f"the portal answered HTTP {response.status_code} with no redirect carrying a code",
                    hint=_cookie_hint(domain),
                )
            url = urljoin(url, location)
            params = {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
            if "code" in params or "error" in params:
                return params
    finally:
        if owned:
            http.close()

    raise CallbackError(
        f"the portal made more than {MAX_REDIRECTS} redirects and never returned a code",
        hint=_cookie_hint(domain),
    )


def _cookie_hint(domain: str) -> str:
    return (
        f"the cookie is stale or not from {domain}: log in to the portal and copy the "
        "Cookie header from DevTools → Network again"
    )


def exchange_code(
    *,
    code: str,
    client_id: str,
    client_secret: str,
    redirect_uri: str,
    oauth_url: str = DEFAULT_OAUTH_URL,
    timeout: float = 30.0,
    client: httpx.Client | None = None,
) -> TokenSet:
    payload = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "client_secret": client_secret,
        "code": code,
        "redirect_uri": redirect_uri,
    }
    data = _post(oauth_url, payload, timeout=timeout, client=client)
    return TokenSet.from_response(data, source="authorization_code")


def refresh(
    *,
    refresh_token: str,
    client_id: str,
    client_secret: str,
    oauth_url: str = DEFAULT_OAUTH_URL,
    timeout: float = 30.0,
    client: httpx.Client | None = None,
) -> TokenSet:
    payload = {
        "grant_type": "refresh_token",
        "client_id": client_id,
        "client_secret": client_secret,
        "refresh_token": refresh_token,
    }
    data = _post(oauth_url, payload, timeout=timeout, client=client)
    return TokenSet.from_response(data, source="refresh_token")


def _post(
    url: str,
    payload: dict[str, str],
    *,
    timeout: float,
    client: httpx.Client | None,
) -> dict[str, Any]:
    owned = client is None
    http = client or httpx.Client(timeout=timeout, follow_redirects=True)
    try:
        # Secrets go in the body, not the query — otherwise they settle in proxy logs.
        response = _send(http, "POST", url, data=payload)
    finally:
        if owned:
            http.close()

    try:
        data = response.json()
    except ValueError as exc:
        snippet = response.text[:200]
        raise NetworkError(
            f"the OAuth server returned non-JSON (HTTP {response.status_code}): {snippet}"
        ) from exc

    if not isinstance(data, dict):
        raise NetworkError(f"the OAuth server returned an unexpected response: {data!r}")

    if "error" in data:
        code = str(data.get("error"))
        raise OAuthError(
            code,
            str(data.get("error_description") or ""),
            hint=_HINTS.get(code),
        )

    if response.status_code >= 400:
        raise NetworkError(f"the OAuth server returned HTTP {response.status_code}: {response.text[:200]}")

    if not data.get("access_token"):
        raise OAuthError("malformed_response", "the response has no access_token")

    return data


def _send(http: httpx.Client, method: str, url: str, **kwargs: Any) -> httpx.Response:
    try:
        return http.request(method, url, **kwargs)
    except httpx.TimeoutException as exc:
        raise NetworkError(f"request to {url} timed out") from exc
    except httpx.HTTPError as exc:
        raise NetworkError(f"network error while requesting {url}: {exc}") from exc
