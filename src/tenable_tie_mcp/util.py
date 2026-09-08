"""Helpers: UTC time windows, deviance description rendering, response slimming."""

from __future__ import annotations

import math
import re
from datetime import UTC, datetime, timedelta
from typing import Any

# TIE templates embed attribute placeholders like "<%= GpoPath %>".
_PLACEHOLDER = re.compile(r"<%=\s*(\w+)\s*%>")

# Attribute values longer than this are dropped unless verbose=True. The giant
# ones (AccountSidList, AccountList, member dumps) are what blow the token budget.
_VALUE_LIMIT = 200


def iso_utc(dt: datetime) -> str:
    """Format an aware datetime as TIE-style UTC ISO 8601 with milliseconds + Z."""
    dt = dt.astimezone(UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def parse_iso(value: str) -> datetime:
    """Parse an ISO 8601 string (accepting a trailing Z) to an aware UTC datetime.

    Values without an offset are treated as UTC, matching what the tool
    docstrings promise. Without this, `.astimezone()` would read them as host
    local time and skew the window by the machine's UTC offset.
    """
    # fromisoformat has understood a trailing "Z" since Python 3.11, which the
    # project requires.
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def resolve_window(
    hours: float | None = None,
    date_start: str | None = None,
    date_end: str | None = None,
    default_hours: float = 24.0,
) -> tuple[datetime, datetime]:
    """Resolve a UTC time window.

    Explicit date_start/date_end win; otherwise the window is the last `hours`
    (or `default_hours`) ending now. All times are UTC-aware.

    Raises ValueError for a window that cannot mean what the caller intended --
    an inverted or negative one silently returned zero results, which in a
    security tool reads as "nothing happened" rather than "you asked wrongly".
    """
    now = datetime.now(UTC)
    end = parse_iso(date_end) if date_end else now
    if date_start:
        start = parse_iso(date_start)
    else:
        span = hours if hours is not None else default_hours
        if not math.isfinite(span):
            raise ValueError(f"hours must be a finite number, got {span!r}")
        if span < 0:
            raise ValueError(
                f"hours must not be negative, got {span}. A look-back window extends "
                "backwards from now; pass a positive number."
            )
        try:
            start = end - timedelta(hours=span)
        except OverflowError as exc:
            raise ValueError(f"hours={span} is too large to form a date range") from exc
    if start > end:
        raise ValueError(
            f"date_start ({iso_utc(start)}) is after date_end ({iso_utc(end)}); "
            "an inverted window matches nothing"
        )
    if start == end:
        raise ValueError(
            f"the window is empty (start and end are both {iso_utc(start)}); "
            "hours=0 or date_start == date_end matches nothing"
        )
    return start, end


def render_description(obj: dict[str, Any]) -> str | None:
    """Render a deviance's description template by substituting its attributes.

    Turns {"template": "The GPO <%= GpoPath %> is unlinked", ...} plus
    attributes [{"name": "GpoPath", "value": "..."}] into a single string.
    """
    desc = obj.get("description")
    if not isinstance(desc, dict):
        return None
    template = desc.get("template")
    if not isinstance(template, str):
        return None
    # A null value is treated like an absent attribute: the placeholder is
    # left in place rather than rendered as the Python literal "None".
    attrs = {
        a.get("name"): a.get("value")
        for a in (obj.get("attributes") or [])
        if isinstance(a, dict) and a.get("value") is not None
    }
    return _PLACEHOLDER.sub(lambda m: str(attrs.get(m.group(1), m.group(0))), template)


def _slim_attributes(items: list[Any]) -> list[Any]:
    out = []
    for a in items:
        if not isinstance(a, dict):
            out.append(a)
            continue
        value = a.get("value")
        if isinstance(value, str) and len(value) > _VALUE_LIMIT:
            value = f"<{len(value)} chars omitted; pass verbose=true for full value>"
        out.append({"name": a.get("name"), "value": value})
    return out


def slim_object(obj: Any, verbose: bool = False) -> Any:
    """Slim a deviance / AD-object: render its description and truncate huge
    attribute values. Returns the object unchanged when verbose=True.
    """
    if verbose or not isinstance(obj, dict):
        return obj
    out = dict(obj)
    # Truncate BEFORE rendering. The other order rendered the description from
    # the raw attributes, so a value the cap had just replaced with a marker was
    # spliced back into the description at its full length -- the giant ones
    # (AccountSidList, member dumps) are exactly what the templates reference,
    # so the token-budget guarantee failed on precisely the values it exists for.
    for key in ("attributes", "objectAttributes"):
        if isinstance(out.get(key), list):
            out[key] = _slim_attributes(out[key])
    rendered = render_description(out)
    if rendered is not None:
        out["description"] = rendered
    return out


def slim_list(data: Any, verbose: bool = False) -> Any:
    """Apply slim_object across a list (or a {_embedded: {...: [...]}} envelope).

    Returns a new structure; the input is not modified. The in-place version
    left a canned response slimmed after its first use, which is harmless in
    production (every response is a fresh object) and misleading in tests.
    """
    if verbose:
        return data
    if isinstance(data, list):
        return [slim_object(o, verbose) for o in data]
    if isinstance(data, dict) and isinstance(data.get("_embedded"), dict):
        emb = {
            k: [slim_object(o, verbose) for o in v] if isinstance(v, list) else v
            for k, v in data["_embedded"].items()
        }
        return {**data, "_embedded": emb}
    return data
