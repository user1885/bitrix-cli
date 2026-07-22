"""bitrix-cli entry point."""

from __future__ import annotations

import sys

import typer

from . import __version__
from .commands import auth
from .core.errors import BitrixCliError

_app = typer.Typer(
    no_args_is_help=True,
    add_completion=True,
    context_settings={"help_option_names": ["-h", "--help"]},
    help="CLI for the Bitrix24 REST API.",
)
_app.add_typer(auth.app, name="auth")


@_app.command("version")
def version_command() -> None:
    """Show the version."""
    typer.echo(__version__)


def app() -> int:
    """Console-script wrapper: domain errors become stderr output and their own exit code.

    Argument-parsing errors and `--help` are handled by typer itself, which exits through
    SystemExit — only our own exceptions reach this point.
    """
    try:
        _app()
    except BitrixCliError as exc:
        typer.secho(f"Error: {exc.message}", err=True, fg=typer.colors.RED)
        if exc.hint:
            typer.secho(f"Hint: {exc.hint}", err=True, fg=typer.colors.YELLOW)
        return exc.exit_code
    except KeyboardInterrupt:
        typer.secho("Interrupted by the user", err=True, fg=typer.colors.YELLOW)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(app())
