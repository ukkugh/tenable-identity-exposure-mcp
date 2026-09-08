"""Tests for the time-window and payload helpers."""

from __future__ import annotations

import time
from datetime import UTC, datetime

import pytest

from tenable_tie_mcp.util import (
    _VALUE_LIMIT,
    parse_iso,
    render_description,
    resolve_window,
    slim_list,
    slim_object,
)


@pytest.fixture
def seoul_timezone(monkeypatch: pytest.MonkeyPatch):
    """Run the test body as if the host were in KST (UTC+9)."""
    monkeypatch.setenv("TZ", "Asia/Seoul")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


class TestParseIso:
    def test_offset_less_timestamp_is_utc_not_host_local(self, seoul_timezone: None) -> None:
        """Tool docstrings document these parameters as UTC; a KST host must not
        shift the instant by 9 hours."""
        assert parse_iso("2026-07-28T00:00:00") == datetime(
            2026, 7, 28, 0, 0, tzinfo=UTC
        )

    def test_z_suffix_is_utc(self, seoul_timezone: None) -> None:
        assert parse_iso("2026-07-28T00:00:00.000Z") == datetime(
            2026, 7, 28, 0, 0, tzinfo=UTC
        )

    def test_explicit_offset_is_honoured(self, seoul_timezone: None) -> None:
        assert parse_iso("2026-07-28T09:00:00+09:00") == datetime(
            2026, 7, 28, 0, 0, tzinfo=UTC
        )


class TestRenderDescription:
    def test_null_attributes_does_not_raise(self) -> None:
        deviance = {
            "description": {"template": "The GPO <%= GpoPath %> is unlinked"},
            "attributes": None,
        }
        assert render_description(deviance) == "The GPO <%= GpoPath %> is unlinked"

    def test_placeholders_are_substituted(self) -> None:
        deviance = {
            "description": {"template": "The GPO <%= GpoPath %> is unlinked"},
            "attributes": [{"name": "GpoPath", "value": "\\\\corp\\SYSVOL\\x"}],
        }
        assert render_description(deviance) == "The GPO \\\\corp\\SYSVOL\\x is unlinked"


class TestNonsensicalWindowsAreRefused:
    """An inverted or negative window matched nothing and returned an empty
    result, which in a security tool reads as "nothing happened" rather than
    "you asked wrongly"."""

    def test_inverted_window_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="inverted"):
            resolve_window(
                date_start="2026-07-28T12:00:00Z", date_end="2026-07-28T06:00:00Z"
            )

    def test_negative_hours_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="negative"):
            resolve_window(hours=-12)

    def test_absurd_hours_is_rejected_not_crashed(self) -> None:
        with pytest.raises(ValueError):
            resolve_window(hours=1e18)

    def test_ordinary_window_still_resolves(self) -> None:
        start, end = resolve_window(hours=12)

        assert start < end

    def test_explicit_range_still_resolves(self) -> None:
        start, end = resolve_window(
            date_start="2026-07-28T06:00:00Z", date_end="2026-07-28T12:00:00Z"
        )

        assert (end - start).total_seconds() == 6 * 3600


class TestOversizedValuesDoNotSurviveInTheDescription:
    """slim_object used to render the description from the RAW attributes and
    only then truncate them, so a value the cap had just replaced with a marker
    came back at full length inside `description`. The giant values
    (AccountSidList, member dumps) are exactly the ones the templates reference,
    so the token budget failed on precisely the values it exists to bound."""

    def _deviance(self, value: str) -> dict[str, object]:
        return {
            "description": {"template": "Members: <%= AccountSidList %>"},
            "attributes": [{"name": "AccountSidList", "value": value}],
        }

    def test_oversized_value_does_not_reappear_in_the_description(self) -> None:
        huge = "S-1-5-21-" + "9" * 4000

        out = slim_object(self._deviance(huge))

        assert huge not in out["description"]
        assert "omitted" in out["description"]
        assert len(out["description"]) < _VALUE_LIMIT

    def test_normal_sized_value_still_renders(self) -> None:
        """The fix must not cost readability for ordinary values."""
        out = slim_object(self._deviance("S-1-5-21-1004336348-1177238915-682003330-512"))

        assert out["description"] == "Members: S-1-5-21-1004336348-1177238915-682003330-512"

    def test_verbose_still_returns_everything(self) -> None:
        huge = "S-1-5-21-" + "9" * 4000

        out = slim_object(self._deviance(huge), verbose=True)

        assert out["attributes"][0]["value"] == huge


class TestEmptyWindowsAreRefused:
    """hours=0 and date_start == date_end match nothing, which reads as
    "nothing happened" rather than "you asked for an empty window"."""

    def test_zero_hours_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="empty"):
            resolve_window(hours=0)

    def test_equal_bounds_are_rejected(self) -> None:
        with pytest.raises(ValueError, match="empty"):
            resolve_window(date_start="2026-07-28T06:00:00Z", date_end="2026-07-28T06:00:00Z")


class TestNullAttributeValuesDoNotRenderAsNone:
    """A null attribute value was substituted as the Python literal "None"."""

    def test_null_value_leaves_the_placeholder(self) -> None:
        deviance = {
            "description": {"template": "Path <%= GpoPath %> end"},
            "attributes": [{"name": "GpoPath", "value": None}],
        }

        assert render_description(deviance) == "Path <%= GpoPath %> end"


class TestSlimListDoesNotMutateItsInput:
    def test_envelope_input_is_left_intact(self) -> None:
        huge = "x" * (_VALUE_LIMIT + 1)
        data = {"_embedded": {"deviance": [{"attributes": [{"name": "a", "value": huge}]}]}}

        slim_list(data)

        assert data["_embedded"]["deviance"][0]["attributes"][0]["value"] == huge
