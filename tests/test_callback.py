"""Parsing the redirect parameters: state, user denial, missing code."""

from __future__ import annotations

import pytest

from bitrix_cli.core.callback import extract_code
from bitrix_cli.core.errors import CallbackError


def test_valid_redirect_returns_code() -> None:
    assert extract_code({"code": "abc", "state": "st"}, expected_state="st") == "abc"


def test_state_mismatch_blocks_exchange() -> None:
    with pytest.raises(CallbackError) as info:
        extract_code({"code": "abc", "state": "other"}, expected_state="st")

    assert "state" in info.value.message
    assert info.value.exit_code == 6


def test_missing_state_blocks_exchange() -> None:
    with pytest.raises(CallbackError):
        extract_code({"code": "abc"}, expected_state="st")


def test_portal_error_is_reported() -> None:
    with pytest.raises(CallbackError) as info:
        extract_code(
            {"error": "access_denied", "error_description": "The user declined"},
            expected_state="st",
        )

    assert "declined" in info.value.message


def test_redirect_without_code() -> None:
    with pytest.raises(CallbackError):
        extract_code({"state": "st"}, expected_state="st")
