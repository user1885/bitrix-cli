"""One-shot local HTTP server that receives the redirect carrying the authorization code."""

from __future__ import annotations

import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from .errors import CallbackError

_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>bitrix-cli</title></head>
<body style="font-family:system-ui;padding:3rem;text-align:center">
<h1>{title}</h1><p>{text}</p></body></html>
"""


class _Handler(BaseHTTPRequestHandler):
    server_version = "bitrix-cli"

    def do_GET(self) -> None:  # noqa: N802 — name mandated by BaseHTTPRequestHandler
        parsed = urlparse(self.path)
        if parsed.path != self.server.expected_path:  # type: ignore[attr-defined]
            # Browsers poke /favicon.ico — brush them off quietly, keep waiting.
            self.send_error(404)
            return

        params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        self.server.result = params  # type: ignore[attr-defined]

        if "code" in params:
            body = _PAGE.format(title="Done", text="You can close this tab and return to the terminal.")
        else:
            reason = params.get("error_description") or params.get("error") or "the portal sent no code"
            body = _PAGE.format(title="Did not work out", text=reason)

        payload = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args: object) -> None:
        """Silence the default log: it writes to stderr and clutters the CLI output."""


def wait_for_code(*, path: str, port: int, state: str, timeout: float) -> str:
    """Start a server on 127.0.0.1:port and wait for the redirect. Return the authorization code."""
    try:
        server = HTTPServer(("127.0.0.1", port), _Handler)
    except OSError as exc:
        raise CallbackError(
            f"could not bind port {port}: {exc}",
            hint="pick another one with --port",
        ) from exc

    server.expected_path = path or "/"  # type: ignore[attr-defined]
    server.result = None  # type: ignore[attr-defined]
    server.timeout = 1.0

    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            server.handle_request()
            result = server.result  # type: ignore[attr-defined]
            if result is not None:
                return extract_code(result, expected_state=state)
    finally:
        server.server_close()

    raise CallbackError(
        f"no redirect arrived within {timeout:.0f} s",
        hint="raise --wait-timeout, check redirect_uri in the application settings, "
        "or grab the code without a browser via --ask-cookie",
    )


def extract_code(params: dict[str, str], *, expected_state: str) -> str:
    """Validate the redirect parameters and return the authorization code.

    Shared by both scenarios: the redirect is either caught by the local server or read from
    the Location header in cookie mode — the checks are the same either way.
    """
    if "error" in params:
        raise CallbackError(
            f"the portal rejected the authorization: {params.get('error_description') or params['error']}"
        )

    # state is checked before the code is exchanged — otherwise someone else's code
    # would be sent to the token endpoint.
    if params.get("state") != expected_state:
        raise CallbackError(
            "state did not match, the code will not be exchanged",
            hint="the redirect may have been tampered with; authorize again",
        )

    code = params.get("code")
    if not code:
        raise CallbackError("the redirect carries no code parameter")
    return code


def free_port() -> int:
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
