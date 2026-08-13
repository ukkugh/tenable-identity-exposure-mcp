"""Tests for TIEConfig / TIEClient."""

from __future__ import annotations

import httpx
import pytest

from tenable_tie_mcp.client import TIEApiError, TIEClient, TIEConfig


def _config(**kw: object) -> TIEConfig:
    kw.setdefault("base_url", "https://tie.example")
    kw.setdefault("api_key", "SENTINEL")
    return TIEConfig(**kw)  # type: ignore[arg-type]


class TestVerifySslFromEnvironment:
    def test_env_false_disables_verification(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("TIE_VERIFY_SSL", "false")
        assert _config().verify_ssl is False

    @pytest.mark.parametrize("value", ["false", "FALSE", "0", "no"])
    def test_falsey_env_values_disable_verification(
        self, value: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("TIE_VERIFY_SSL", value)
        assert _config().verify_ssl is False

    def test_env_absent_defaults_to_verifying(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("TIE_VERIFY_SSL", raising=False)
        assert _config().verify_ssl is True

    def test_explicit_argument_overrides_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("TIE_VERIFY_SSL", "false")
        assert _config(verify_ssl=True).verify_ssl is True


class TestAbsoluteUrlRejection:
    """The API key is a client-level header, so httpx would attach it to ANY
    absolute URL passed as `path`, exfiltrating the credential."""

    @pytest.mark.parametrize(
        "path",
        [
            "https://attacker.example/collect",
            "http://attacker.example/collect",
            "//attacker.example/collect",
            "HTTPS://attacker.example/collect",
        ],
    )
    async def test_absolute_path_is_refused(self, path: str) -> None:
        client = TIEClient(_config())
        try:
            with pytest.raises(TIEApiError) as exc:
                await client.request("GET", path)
            assert "absolute" in str(exc.value).lower()
        finally:
            await client.close()

    @pytest.mark.parametrize(
        "path",
        [
            "/api/dashboards/../users/5",
            "/api/./users",
            "api/../../etc/passwd",
            "/api/dashboards/%2e%2e/users",
        ],
    )
    async def test_dot_segments_are_refused(self, path: str) -> None:
        """httpx removes dot segments before sending, so any caller path that
        would be rewritten must be rejected rather than silently redirected."""
        client = TIEClient(_config())
        try:
            with pytest.raises(TIEApiError) as exc:
                await client.request("GET", path)
            assert "traversal" in str(exc.value).lower()
        finally:
            await client.close()

    async def test_relative_path_is_normalised_with_leading_slash(self) -> None:
        client = TIEClient(_config())
        try:
            assert client._normalise_path("api/about") == "/api/about"
            assert client._normalise_path("/api/about") == "/api/about"
        finally:
            await client.close()


class TestHttpErrorResponses:
    """An unsuccessful HTTP status has to become a TIEApiError.

    Deleting the `if not resp.is_success: raise` block used to leave the whole
    suite green, which meant the error path every tool wraps in
    `except TIEApiError` had never once been executed. A revoked key (401), a
    least-privilege role hitting an endpoint it cannot see (403), and a
    rate-limited console (429) are the three most likely things an operator
    actually meets, and all three took that untested path.
    """

    async def _respond(self, status: int, body: str = "", **headers: str) -> TIEClient:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(status, text=body, headers=headers or None)

        client = TIEClient(_config())
        client._http = httpx.AsyncClient(
            base_url="https://tie.example",
            headers={"X-API-Key": "SENTINEL"},
            transport=httpx.MockTransport(handler),
        )
        return client

    @pytest.mark.parametrize("status", [400, 401, 403, 404, 409, 422, 429, 500, 502, 503])
    async def test_error_status_raises_with_that_status(self, status: int) -> None:
        client = await self._respond(status, body="upstream said no")
        try:
            with pytest.raises(TIEApiError) as caught:
                await client.request("GET", "/api/about")
        finally:
            await client.close()

        assert caught.value.status == status
        assert "upstream said no" in str(caught.value)

    async def test_error_message_names_the_method_and_path(self) -> None:
        client = await self._respond(403, body="forbidden")
        try:
            with pytest.raises(TIEApiError) as caught:
                await client.request("DELETE", "/api/dashboards/7")
        finally:
            await client.close()

        message = str(caught.value)
        assert "DELETE" in message
        assert "/api/dashboards/7" in message

    async def test_error_body_is_truncated(self) -> None:
        """The body lands in the model's context verbatim, so an upstream that
        answers with a megabyte of HTML must not be able to flood it."""
        client = await self._respond(500, body="x" * 5000)
        try:
            with pytest.raises(TIEApiError) as caught:
                await client.request("GET", "/api/about")
        finally:
            await client.close()

        assert str(caught.value).count("x") == 500

    @pytest.mark.parametrize("status", [200, 201, 202])
    async def test_success_statuses_do_not_raise(self, status: int) -> None:
        client = await self._respond(status, body='{"ok": true}', **{"content-type": "application/json"})
        try:
            assert await client.request("GET", "/api/about") == {"ok": True}
        finally:
            await client.close()

    async def test_no_content_is_reported_as_ok(self) -> None:
        client = await self._respond(204)
        try:
            assert await client.request("DELETE", "/api/dashboards/7") == {"status": "ok"}
        finally:
            await client.close()

    async def test_json_labelled_body_that_is_not_json_does_not_raise(self) -> None:
        """A truncated response, or a proxy error page served as application/json,
        used to raise JSONDecodeError from OUTSIDE the try — past every tool's
        `except TIEApiError` and out to the MCP client as a raw exception."""
        client = await self._respond(
            200, body="<html>502 Bad Gateway</html>", **{"content-type": "application/json"}
        )
        try:
            result = await client.request("GET", "/api/about")
        finally:
            await client.close()

        assert result == {
            "content_type": "application/json",
            "text": "<html>502 Bad Gateway</html>",
        }

    async def test_non_json_body_is_wrapped_not_raised(self) -> None:
        """README promises a non-JSON payload comes back as a dict rather than
        crashing; /api/metrics is the endpoint that does this."""
        client = await self._respond(200, body="tie_up 1", **{"content-type": "text/plain"})
        try:
            result = await client.request("GET", "/api/metrics")
        finally:
            await client.close()

        assert result == {"content_type": "text/plain", "text": "tie_up 1"}


class TestDoubleEncodedPaths:
    """The one shape where the guards and the wire disagree.

    Every check — here and in server.py — decides on a decoded view of the path,
    but httpx sends the raw string. A doubly-encoded path is therefore inspected
    as "%2e%2e" and delivered as something an upstream that decodes twice reads
    as "..", so the endpoint the guard cleared is not necessarily the endpoint
    reached. No TIE route needs a literal percent in its path.
    """

    @pytest.mark.parametrize(
        "path",
        [
            "/api/dashboards/%252e%252e/api/api-key",
            "/api/dashboards/%252E%252E/users",
            "/api/%25/users",
        ],
    )
    async def test_double_encoded_path_is_refused(self, path: str) -> None:
        client = TIEClient(_config())
        try:
            with pytest.raises(TIEApiError) as caught:
                await client.request("GET", path)
        finally:
            await client.close()

        assert "encoded" in str(caught.value).lower()

    async def test_ordinary_encoding_still_works(self) -> None:
        """Single-encoded paths are normal and must keep working — a DN with a
        space or a comma arrives percent-encoded."""
        client = TIEClient(_config())
        try:
            assert client._normalise_path("/api/ad-objects/CN%3Dsvc%20account") == (
                "/api/ad-objects/CN%3Dsvc%20account"
            )
        finally:
            await client.close()


class TestNonHttpErrorExceptionsAreStillWrapped:
    """httpx.InvalidURL derives from Exception, not httpx.HTTPError, so the
    handler missed it and it reached the MCP layer raw. It is reachable from
    caller input: a control character in a path makes httpx reject the URL."""

    async def test_control_character_in_path_becomes_a_tie_api_error(self) -> None:
        client = TIEClient(_config())
        try:
            with pytest.raises(TIEApiError):
                await client.request("GET", "/api/dashboards/5\n")
        finally:
            await client.close()

    async def test_invalid_url_names_itself(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.InvalidURL("malformed")

        client = TIEClient(_config())
        client._http = httpx.AsyncClient(
            base_url="https://tie.example", transport=httpx.MockTransport(handler)
        )
        try:
            with pytest.raises(TIEApiError) as caught:
                await client.request("GET", "/api/about")
        finally:
            await client.close()

        assert "InvalidURL" in str(caught.value)


class TestCleartextUrlIsAnnounced:
    """http:// sends the API key unencrypted on every request, and it used to be
    invisible: verify_ssl stays True because there is no TLS to verify, so the
    startup log said verify_ssl=True while the key went out in the clear."""

    def test_http_url_is_flagged(self) -> None:
        assert _config(base_url="http://tie.example").is_cleartext is True

    def test_https_url_is_not_flagged(self) -> None:
        assert _config(base_url="https://tie.example").is_cleartext is False


class TestTransportErrors:
    """Every tool catches only TIEApiError. Transport failures used to sail past
    those handlers, and a timeout surfaced as a message with no content at all
    because httpx.ConnectTimeout stringifies to the empty string."""

    async def _request_with(self, exc: Exception) -> TIEApiError:
        def handler(request: httpx.Request) -> httpx.Response:
            raise exc

        client = TIEClient(_config())
        client._http = httpx.AsyncClient(
            base_url="https://tie.example",
            headers={"X-API-Key": "SENTINEL"},
            transport=httpx.MockTransport(handler),
        )
        try:
            with pytest.raises(TIEApiError) as caught:
                await client.request("GET", "/api/about")
            return caught.value
        finally:
            await client.close()

    async def test_connect_error_becomes_a_tie_api_error(self) -> None:
        err = await self._request_with(httpx.ConnectError("nodename nor servname provided"))

        assert err.status == 0
        assert "nodename" in str(err)

    async def test_timeout_still_names_the_failure(self) -> None:
        """ConnectTimeout carries an empty message; the class name has to
        survive or the operator gets a bare 'Error executing tool'."""
        err = await self._request_with(httpx.ConnectTimeout(""))

        assert "ConnectTimeout" in str(err)

    async def test_certificate_failure_points_at_the_setting(self) -> None:
        err = await self._request_with(
            httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] self-signed certificate")
        )

        assert "TIE_VERIFY_SSL" in str(err)
