"""`bitrix-cli auth` commands: obtaining and refreshing Bitrix24 tokens."""

from __future__ import annotations

import secrets
import sys
import webbrowser
from dataclasses import dataclass
from typing import Annotated, Any, Literal
from urllib.parse import urlparse

import typer

from ..core import callback, oauth
from ..core.errors import OAuthError, UsageError
from ..core.models import TokenSet
from ..core.output import Format, render, render_field
from ..core.storage import DEFAULT_PROFILE, Storage

app = typer.Typer(no_args_is_help=True, help="Bitrix24 authorization (OAuth 2.0)")

Mode = Literal["auto", "login", "refresh"]

# Profile fields carried over into storage after tokens are obtained successfully.
PERSISTED = (
    "access_token",
    "refresh_token",
    "expires",
    "scope",
    "domain",
    "member_id",
    "user_id",
    "client_endpoint",
    "server_endpoint",
)

# --- Reusable option definitions -----------------------------------------------------

ClientId = Annotated[
    str | None,
    typer.Option("--client-id", "-i", envvar="BITRIX_CLIENT_ID", help="Application ID (local.xxx)"),
]
ClientSecret = Annotated[
    str | None,
    typer.Option("--client-secret", "-s", envvar="BITRIX_CLIENT_SECRET", help="Application secret"),
]
RefreshToken = Annotated[
    str | None,
    typer.Option("--refresh-token", "-r", envvar="BITRIX_REFRESH_TOKEN", help="Refresh token"),
]
Domain = Annotated[
    str | None,
    typer.Option("--domain", "-d", envvar="BITRIX_DOMAIN", help="Portal, e.g. example.bitrix24.ru"),
]
Profile = Annotated[
    str,
    typer.Option("--profile", "-p", envvar="BITRIX_PROFILE", help="Profile name in storage"),
]
Scope = Annotated[
    str | None,
    typer.Option("--scope", envvar="BITRIX_SCOPE", help="Comma-separated scopes: crm,user,task"),
]
RedirectUri = Annotated[
    str | None,
    typer.Option("--redirect-uri", envvar="BITRIX_REDIRECT_URI", help="Must match the application settings"),
]
Port = Annotated[int, typer.Option("--port", help="Port of the local callback server, 0 — random")]
NoBrowser = Annotated[bool, typer.Option("--no-browser", help="Do not open a browser, just print the URL")]
Cookie = Annotated[
    str | None,
    typer.Option("--cookie", envvar="BITRIX_COOKIE", help="Portal session cookie: get the code without a browser"),
]
AskCookie = Annotated[bool, typer.Option("--ask-cookie", help="Prompt for the portal cookie in the terminal")]
WaitTimeout = Annotated[float, typer.Option("--wait-timeout", help="Seconds to wait for the redirect")]
HttpTimeout = Annotated[float, typer.Option("--http-timeout", help="Timeout of the request to the OAuth server")]
OAuthUrl = Annotated[str, typer.Option("--oauth-url", envvar="BITRIX_OAUTH_URL", help="Token endpoint")]
FormatOpt = Annotated[Format, typer.Option("--format", "-f", envvar="BITRIX_FORMAT", help="Output format")]
Field = Annotated[str | None, typer.Option("--field", help="Print a single response field only")]
Save = Annotated[bool, typer.Option("--save/--no-save", help="Write the result to the profile")]
Force = Annotated[bool, typer.Option("--force", help="Ignore a live token from the cache")]
Reveal = Annotated[bool, typer.Option("--reveal", help="Do not mask secrets in the output")]
NoInput = Annotated[bool, typer.Option("--no-input", help="Do not fall back to browser authorization")]
Quiet = Annotated[bool, typer.Option("--quiet", "-q", help="Do not print progress to stderr")]
Verbose = Annotated[bool, typer.Option("--verbose", "-v", help="Diagnostics on stderr")]


@dataclass(slots=True)
class Params:
    client_id: str | None = None
    client_secret: str | None = None
    refresh_token: str | None = None
    domain: str | None = None
    profile: str = DEFAULT_PROFILE
    scope: str | None = None
    redirect_uri: str | None = None
    port: int = 8724
    no_browser: bool = False
    cookie: str | None = None
    ask_cookie: bool = False
    wait_timeout: float = 300.0
    http_timeout: float = 30.0
    oauth_url: str = oauth.DEFAULT_OAUTH_URL
    fmt: Format = Format.JSON
    field: str | None = None
    save: bool = True
    force: bool = False
    reveal: bool = False
    no_input: bool = False
    quiet: bool = False
    verbose: bool = False


# --- Commands ------------------------------------------------------------------------


@app.command("get")
def get_command(
    client_id: ClientId = None,
    client_secret: ClientSecret = None,
    refresh_token: RefreshToken = None,
    domain: Domain = None,
    profile: Profile = DEFAULT_PROFILE,
    scope: Scope = None,
    redirect_uri: RedirectUri = None,
    port: Port = 8724,
    no_browser: NoBrowser = False,
    cookie: Cookie = None,
    ask_cookie: AskCookie = False,
    wait_timeout: WaitTimeout = 300.0,
    http_timeout: HttpTimeout = 30.0,
    oauth_url: OAuthUrl = oauth.DEFAULT_OAUTH_URL,
    fmt: FormatOpt = Format.JSON,
    field: Field = None,
    save: Save = True,
    force: Force = False,
    reveal: Reveal = False,
    no_input: NoInput = False,
    quiet: Quiet = False,
    verbose: Verbose = False,
) -> None:
    """Return auth data, picking the scenario automatically.

    Order: live token from the profile → refresh via refresh_token → authorization
    via client_id/client_secret (through a browser or with a portal cookie).
    """
    _run("auto", Params(**_locals_to_kwargs(locals())))


@app.command("login")
def login_command(
    client_id: ClientId = None,
    client_secret: ClientSecret = None,
    domain: Domain = None,
    profile: Profile = DEFAULT_PROFILE,
    scope: Scope = None,
    redirect_uri: RedirectUri = None,
    port: Port = 8724,
    no_browser: NoBrowser = False,
    cookie: Cookie = None,
    ask_cookie: AskCookie = False,
    wait_timeout: WaitTimeout = 300.0,
    http_timeout: HttpTimeout = 30.0,
    oauth_url: OAuthUrl = oauth.DEFAULT_OAUTH_URL,
    fmt: FormatOpt = Format.JSON,
    field: Field = None,
    save: Save = True,
    reveal: Reveal = False,
    quiet: Quiet = False,
    verbose: Verbose = False,
) -> None:
    """Scenario A: authorization via client_id / client_secret.

    The browser fetches the code; with `--cookie` / `--ask-cookie` the CLI walks
    /oauth/authorize/ itself.
    """
    _run("login", Params(**_locals_to_kwargs(locals()), force=True))


@app.command("refresh")
def refresh_command(
    refresh_token: RefreshToken = None,
    client_id: ClientId = None,
    client_secret: ClientSecret = None,
    profile: Profile = DEFAULT_PROFILE,
    http_timeout: HttpTimeout = 30.0,
    oauth_url: OAuthUrl = oauth.DEFAULT_OAUTH_URL,
    fmt: FormatOpt = Format.JSON,
    field: Field = None,
    save: Save = True,
    reveal: Reveal = False,
    quiet: Quiet = False,
    verbose: Verbose = False,
) -> None:
    """Scenario B: refresh the token via refresh_token, no browser involved."""
    _run("refresh", Params(**_locals_to_kwargs(locals()), force=True, no_input=True))


@app.command("show")
def show_command(
    profile: Profile = DEFAULT_PROFILE,
    fmt: FormatOpt = Format.TABLE,
    field: Field = None,
    reveal: Reveal = False,
) -> None:
    """Show the saved profile without touching the network."""
    data = Storage().require(profile)
    _emit(data, Params(profile=profile, fmt=fmt, field=field, reveal=reveal))


@app.command("logout")
def logout_command(profile: Profile = DEFAULT_PROFILE) -> None:
    """Delete the profile from storage."""
    Storage().delete(profile)
    typer.secho(f"profile '{profile}' deleted", err=True, fg=typer.colors.GREEN)


@app.command("profiles")
def profiles_command() -> None:
    """List the saved profiles."""
    for name in Storage().list_profiles():
        typer.echo(name)


# --- Implementation ------------------------------------------------------------------


def _locals_to_kwargs(values: dict[str, Any]) -> dict[str, Any]:
    """Filter a command's locals() down to the fields of Params."""
    allowed = {f for f in Params.__slots__}
    return {k: v for k, v in values.items() if k in allowed}


def _run(mode: Mode, params: Params) -> None:
    storage = Storage()
    profile = storage.get(params.profile)

    client_id = params.client_id or profile.get("client_id")
    client_secret = params.client_secret or profile.get("client_secret")
    refresh_token = params.refresh_token or profile.get("refresh_token")
    domain = params.domain or profile.get("domain")
    scope = params.scope or profile.get("scope")

    _log(params, f"profile '{params.profile}', mode {mode}")

    if mode == "auto" and not params.force:
        cached = TokenSet(
            access_token=profile.get("access_token"),
            refresh_token=profile.get("refresh_token"),
            expires=profile.get("expires"),
            scope=profile.get("scope"),
            domain=profile.get("domain"),
            member_id=profile.get("member_id"),
            user_id=profile.get("user_id"),
            client_endpoint=profile.get("client_endpoint"),
            server_endpoint=profile.get("server_endpoint"),
            source="cache",
        )
        if cached.is_alive():
            _log(params, f"the token from the profile is still live (until {cached.expires_at})")
            _emit(cached.to_dict(), params)
            return

    if mode == "refresh" and not refresh_token:
        raise UsageError(
            "no refresh_token",
            hint="pass --refresh-token, set BITRIX_REFRESH_TOKEN, or run `bitrix-cli auth login`",
        )
    if mode == "login" and params.refresh_token:
        raise UsageError("--refresh-token is incompatible with `auth login`", hint="use `auth refresh`")

    use_refresh = mode == "refresh" or (mode == "auto" and bool(refresh_token))

    if use_refresh:
        _require(client_id=client_id, client_secret=client_secret)
        try:
            tokens = oauth.refresh(
                refresh_token=refresh_token,
                client_id=client_id,
                client_secret=client_secret,
                oauth_url=params.oauth_url,
                timeout=params.http_timeout,
            )
        except OAuthError as exc:
            # --cookie lifts the --no-input restriction: that scenario asks nothing.
            fallback_possible = (
                mode == "auto"
                and exc.code == "invalid_grant"
                and (bool(params.cookie) or not params.no_input)
                and bool(domain)
            )
            if not fallback_possible:
                raise
            _log(params, f"refresh_token rejected ({exc.code}), falling back to full authorization")
            tokens = _authorization_code_flow(params, client_id, client_secret, domain, scope)
    else:
        _require(client_id=client_id, client_secret=client_secret, domain=domain)
        tokens = _authorization_code_flow(params, client_id, client_secret, domain, scope)

    if params.save:
        values = {key: getattr(tokens, key) for key in PERSISTED}
        values.setdefault("domain", domain)
        values["client_id"] = client_id
        values["client_secret"] = client_secret
        storage.update(params.profile, values)
        _log(params, f"profile '{params.profile}' updated in {storage.path}")

    _emit(tokens.to_dict(), params)


def _authorization_code_flow(
    params: Params,
    client_id: str,
    client_secret: str,
    domain: str,
    scope: str | None,
) -> TokenSet:
    headless = bool(params.cookie or params.ask_cookie)
    # Only the browser actually visits redirect_uri; in cookie mode the code is read from
    # Location, so the address may point anywhere — as long as it matches the app settings.
    redirect_uri, path, port = _resolve_redirect(params, require_local=not headless)
    state = secrets.token_hex(16)

    if headless:
        cookie = _resolve_cookie(params)
        _log(params, f"cookie mode: fetching the code from {domain} without a browser")
        redirect_params = oauth.authorize_with_cookie(
            domain=domain,
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            scope=scope,
            cookie=cookie,
            timeout=params.http_timeout,
        )
        code = callback.extract_code(redirect_params, expected_state=state)
    else:
        url = oauth.authorize_url(domain, client_id, redirect_uri, state, scope)
        if params.no_browser:
            typer.secho("Open the link and grant access:", err=True)
            typer.secho(url, err=True, fg=typer.colors.CYAN)
        else:
            _log(params, f"opening the browser, waiting for the redirect to {redirect_uri}")
            if not webbrowser.open(url):
                typer.secho("Could not open a browser, open it by hand:", err=True)
                typer.secho(url, err=True, fg=typer.colors.CYAN)

        code = callback.wait_for_code(path=path, port=port, state=state, timeout=params.wait_timeout)

    _log(params, "code received, exchanging it for a token")

    return oauth.exchange_code(
        code=code,
        client_id=client_id,
        client_secret=client_secret,
        redirect_uri=redirect_uri,
        oauth_url=params.oauth_url,
        timeout=params.http_timeout,
    )


def _resolve_cookie(params: Params) -> str:
    """The portal session cookie. Never stored: it lives for hours and goes stale before the token."""
    if params.ask_cookie:
        if not sys.stdin.isatty():
            raise UsageError(
                "--ask-cookie requires an interactive terminal",
                hint="pass --cookie or set BITRIX_COOKIE",
            )
        # Input is hidden: a cookie is as much a secret as a token and must not stay in the history.
        value = typer.prompt("Portal cookie", hide_input=True, err=True).strip()
    else:
        value = (params.cookie or "").strip()

    if not value:
        raise UsageError(
            "empty cookie",
            hint="copy the Cookie header of an authorized session from DevTools → Network",
        )
    return value


def _resolve_redirect(params: Params, *, require_local: bool) -> tuple[str, str, int]:
    """Reconcile redirect_uri with the port of the local server."""
    if params.redirect_uri:
        parsed = urlparse(params.redirect_uri)
        if require_local and parsed.hostname not in {"localhost", "127.0.0.1"}:
            raise UsageError(
                f"redirect_uri must point at localhost, got: {parsed.hostname}",
                hint="the CLI can only receive the redirect on its own machine",
            )
        port = parsed.port or (params.port if params.port else callback.free_port())
        return params.redirect_uri, parsed.path or "/", port

    port = params.port if params.port else callback.free_port()
    return f"http://localhost:{port}/callback", "/callback", port


def _require(**values: str | None) -> None:
    missing = [name for name, value in values.items() if not value]
    if missing:
        flags = ", ".join(f"--{name.replace('_', '-')}" for name in missing)
        raise UsageError(
            f"missing data: {', '.join(missing)}",
            hint=f"pass {flags}, set the environment variables, or use a saved profile",
        )


def _emit(data: dict[str, Any], params: Params) -> None:
    if params.field:
        sys.stdout.write(render_field(data, params.field) + "\n")
        return
    text = render(data, params.fmt, reveal=params.reveal)
    end = "" if params.fmt is Format.PLAIN else "\n"
    sys.stdout.write(text + end)


def _log(params: Params, message: str) -> None:
    """Progress goes to stderr so that stdout stays machine-readable.

    The messages are assembled right here and never contain token values.
    """
    if params.verbose and not params.quiet:
        typer.secho(f"[bitrix-cli] {message}", err=True, dim=True)
