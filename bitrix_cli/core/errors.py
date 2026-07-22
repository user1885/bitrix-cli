"""CLI exceptions. Each one carries its own exit code — see docs/spec-auth.md §5."""

from __future__ import annotations


class BitrixCliError(Exception):
    """Base error that cli.py turns into a stderr message and an exit code."""

    exit_code = 1

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


class UsageError(BitrixCliError):
    """Missing parameters, conflicting flags, unknown field."""

    exit_code = 2


class OAuthError(BitrixCliError):
    """Bitrix returned an error from the token endpoint."""

    exit_code = 3

    def __init__(self, code: str, description: str, *, hint: str | None = None) -> None:
        super().__init__(f"{code}: {description}" if description else code, hint=hint)
        self.code = code
        self.description = description


class NetworkError(BitrixCliError):
    """Timeout, DNS, 5xx, unreadable response."""

    exit_code = 4


class StorageError(BitrixCliError):
    """Profile not found or storage corrupted."""

    exit_code = 5


class CallbackError(BitrixCliError):
    """No redirect arrived, the user declined, or the state did not match."""

    exit_code = 6
