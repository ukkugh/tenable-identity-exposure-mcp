"""HTTP client wrapper for the Tenable Identity Exposure REST API."""

from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import unquote, urlsplit

import httpx
import structlog

log = structlog.get_logger(__name__)

# "%25" is an encoded percent sign, i.e. the start of a second encoding layer.
_DOUBLE_ENCODED = re.compile(r"%25", re.IGNORECASE)

# The characters a TIE path can legitimately contain. Everything else -- a
# semicolon path parameter, whitespace, a backslash, a dot outside a
# dot-segment, a query or fragment, non-ASCII look-alikes -- is a character on
# which the decoded view the guards inspect and the raw string httpx sends can
# disagree, and no TIE route needs any of them. Query parameters go through
# `params`, where they are typed.
#
# Percent-encoding is refused as well. It used to be allowed one layer deep so
# that a DN could travel in a path, which only re-opened every class above in
# encoded form: "%3B", "%20", "%2E", "%5C" passed this rule and were invisible
# to the guards. No TIE route takes such a value -- every path parameter in
# the published spec is `^[0-9]+$`.
_PATH_ALLOWED = re.compile(r"\A[A-Za-z0-9/_-]*\Z")

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

# httpx.InvalidURL and httpx.CookieConflict derive from Exception, NOT from
# httpx.HTTPError, so the handler below would miss them and they would reach the
# MCP layer as raw exceptions. InvalidURL is reachable from caller input: a
# control character in a path (which _SAFE_ID's old trailing-newline hole let
# through) makes httpx reject the URL rather than send it.
_TRANSPORT_ERRORS: tuple[type[Exception], ...] = (
    httpx.HTTPError,
    httpx.InvalidURL,
    httpx.CookieConflict,
    httpx.StreamError,
)


class TIEConfigError(ValueError):
    pass


class TIEApiError(RuntimeError):
    def __init__(self, status: int, method: str, path: str, body: str) -> None:
        self.status = status
        super().__init__(f"TIE API {method} {path} -> HTTP {status}: {body}")


_FALSEY = {"false", "0", "no", "off"}


class TIEConfig:
    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        verify_ssl: bool | None = None,
        timeout: float = 30.0,
        env_prefix: str = "TIE_",
    ) -> None:
        pfx = env_prefix
        # Stripped, because a trailing newline in TIE_URL crashed startup with a
        # raw httpx.InvalidURL traceback, a leading space made the server start
        # "successfully" and then fail every request, and any whitespace in the
        # key made every request fail before it was sent. A control character
        # that survives stripping is a configuration error, not something to
        # hand to the HTTP layer.
        self.base_url = (base_url or os.environ.get(f"{pfx}URL", "")).strip().rstrip("/")
        self.api_key = (api_key or os.environ.get(f"{pfx}API_KEY", "")).strip()
        self.verify_ssl = verify_ssl if verify_ssl is not None else (
            os.environ.get(f"{pfx}VERIFY_SSL", "true").strip().lower() not in _FALSEY
        )
        self.timeout = timeout

        if not self.base_url:
            raise TIEConfigError(f"TIE base URL not set. Provide base_url or set {pfx}URL.")
        if not self.api_key:
            raise TIEConfigError(f"TIE API key not set. Provide api_key or set {pfx}API_KEY.")
        if _CONTROL_CHARS.search(self.base_url):
            raise TIEConfigError(f"{pfx}URL contains a control character (newline, tab, ...).")
        if _CONTROL_CHARS.search(self.api_key):
            raise TIEConfigError(f"{pfx}API_KEY contains a control character (newline, tab, ...).")

        # An http:// URL sends the API key in cleartext on every request. That is
        # strictly worse than the disabled-TLS-verification case the startup log
        # already reports, and it used to be invisible: verify_ssl stays True
        # because there is no TLS to verify, so the log read "verify_ssl=True"
        # while the key went out in the clear.
        self.is_cleartext = self.base_url.lower().startswith("http://")
        if self.is_cleartext:
            log.warning(
                "tie_url_is_cleartext",
                base_url=self.base_url,
                detail="the API key is sent unencrypted on every request; use https:// "
                "unless this is a loopback test server",
            )


class TIEClient:
    def __init__(self, config: TIEConfig) -> None:
        self.config = config
        self._http = httpx.AsyncClient(
            base_url=config.base_url,
            headers={
                "X-API-Key": config.api_key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            verify=config.verify_ssl,
            timeout=config.timeout,
        )

    @staticmethod
    def _normalise_path(path: str) -> str:
        """Return `path` as a server-relative path.

        httpx uses an absolute URL verbatim and ignores `base_url`, while still
        attaching the client-level `X-API-Key` header — so an unchecked `path`
        would send the TIE credential to any host the caller names.
        """
        parts = urlsplit(path)
        if parts.scheme or parts.netloc:
            raise ValueError(
                "absolute URLs are not allowed; pass a server-relative path such as /api/about"
            )
        # A path that is still percent-encoded after one decode is the one shape
        # where the caller-side checks and the wire disagree: every guard here
        # and in server.py decides on a decoded view, but httpx sends the RAW
        # string, so "%252e%252e" is inspected as "%2e%2e" and delivered as
        # something an upstream that decodes twice would read as "..". No TIE
        # route needs a literal percent sign in its path, so refuse the whole
        # class rather than trying to predict the upstream's decoding.
        if _DOUBLE_ENCODED.search(path):
            raise ValueError(
                "doubly percent-encoded paths are not allowed; decode the path before "
                "passing it (a '%25' sequence would be decoded again upstream)"
            )
        # httpx strips dot segments before writing the request line, so a path
        # containing them would reach an endpoint different from the one any
        # caller-side check inspected. Refuse instead of silently rewriting.
        if any(seg in (".", "..") for seg in unquote(parts.path).split("/")):
            raise ValueError("path traversal segments ('.' and '..') are not allowed")
        if not _PATH_ALLOWED.match(path):
            raise ValueError(
                "path contains characters no TIE route uses (allowed: letters, digits, "
                "'/', '-' and '_'; no percent-encoding, since every TIE path parameter is "
                "numeric; pass query parameters via `params`, not in the path)"
            )
        return "/" + path.lstrip("/")

    async def request(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
    ) -> Any:
        method = method.upper()
        try:
            path = self._normalise_path(path)
        except ValueError as exc:
            raise TIEApiError(0, method, path, str(exc)) from exc
        log.debug("tie_request", method=method, path=path, params=params)

        try:
            resp = await self._http.request(method, path, params=params, json=json)
        except _TRANSPORT_ERRORS as exc:
            # Every tool catches TIEApiError and nothing else, so transport
            # failures would otherwise escape as a bare MCP error. Some of them
            # (ConnectTimeout) stringify to nothing at all, which is why the
            # exception class name is kept.
            detail = str(exc).strip()
            hint = ""
            if "CERTIFICATE_VERIFY_FAILED" in detail or "SSLError" in type(exc).__name__:
                hint = (
                    " -- if this is an on-premises appliance with an internal CA, set "
                    "TIE_VERIFY_SSL=false or pass --no-verify-ssl"
                )
            raise TIEApiError(
                0, method, path, f"{type(exc).__name__}: {detail or '(no detail)'}{hint}"
            ) from exc

        if not resp.is_success:
            raise TIEApiError(resp.status_code, method, path, resp.text[:500])

        if resp.status_code == 204 or not resp.content:
            return {"status": "ok"}

        # Some endpoints (e.g. /api/metrics) return non-JSON payloads. Parsing is
        # attempted unconditionally: branching on the content-type first left the
        # json-labelled case OUTSIDE this try, so a body that claimed to be JSON
        # and was not -- a truncated response, a proxy's HTML error page served
        # with the wrong header -- raised JSONDecodeError past every tool's
        # `except TIEApiError` and reached the MCP client as a raw exception.
        ctype = resp.headers.get("content-type", "")
        try:
            return resp.json()
        except ValueError:
            return {"content_type": ctype, "text": resp.text}

    async def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return await self.request("GET", path, params=params)

    async def post(self, path: str, json: dict[str, Any] | None = None) -> Any:
        return await self.request("POST", path, json=json)

    async def patch(self, path: str, json: dict[str, Any] | None = None) -> Any:
        return await self.request("PATCH", path, json=json)

    async def put(self, path: str, json: dict[str, Any] | None = None) -> Any:
        return await self.request("PUT", path, json=json)

    async def delete(self, path: str) -> Any:
        return await self.request("DELETE", path)

    async def close(self) -> None:
        await self._http.aclose()
