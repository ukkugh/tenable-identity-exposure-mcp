"""Tests for the MCP tool layer and the process entry point."""

from __future__ import annotations

import logging
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest
import structlog.testing
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import ValidationError

from tenable_tie_mcp import catalog, server
from tenable_tie_mcp.client import TIEApiError, TIEClient, TIEConfig

from .conftest import FakeClient

# FastMCP wraps argument validation failures in ToolError; the raw pydantic
# error is accepted too so these tests hold across the supported mcp range.
_REJECTED_BY_SCHEMA = (ToolError, ValidationError)


def client_call(client: FakeClient, index: int) -> tuple[str, str]:
    call = client.calls[index]
    return call["method"], call["path"]


class TestDeviancesBulkEnvelope:
    """GET /api/deviances/changed returns a HAL envelope, not a bare array.
    Misreading it turns "hundreds of findings" into a silent "count: 0"."""

    async def test_hal_envelope_records_are_returned(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        page = {
            "_embedded": {
                "deviance": [
                    {"id": 1, "checkerId": 7, "profileId": 1},
                    {"id": 2, "checkerId": 8, "profileId": 1},
                ]
            }
        }
        client = FakeClient(responses={"/api/deviances/changed": page})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk(batch_size=200, max_batches=2)

        assert result["count"] == 2
        assert [d["id"] for d in result["deviances"]] == [1, 2]

    async def test_bare_array_response_is_still_supported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        page = [{"id": 1, "checkerId": 7, "profileId": 1}]
        client = FakeClient(responses={"/api/deviances/changed": page})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk(batch_size=200, max_batches=2)

        assert result["count"] == 1

    async def test_unexpected_shape_is_reported_not_silently_empty(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(responses={"/api/deviances/changed": {"unexpected": True}})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk()

        assert "error" in result

    async def test_profile_filter_applies_to_embedded_records(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        page = {
            "_embedded": {
                "deviance": [
                    {"id": 1, "profileId": 1},
                    {"id": 2, "profileId": 2},
                ]
            }
        }
        client = FakeClient(responses={"/api/deviances/changed": page})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk(profile_id=2)

        assert result["count"] == 1
        assert result["deviances"][0]["id"] == 2


class TestReadOnlyMode:
    """Writes are refused by default; the LLM must not be able to mutate a
    security console because a prompt told it to."""

    @pytest.fixture(autouse=True)
    def _default_read_only(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", True)

    @pytest.mark.parametrize("action", ["create", "update", "delete"])
    async def test_resource_action_writes_refused(
        self, action: str, fake_client: FakeClient
    ) -> None:
        result = await server.tie_resource_action(
            resource="dashboards", action=action, id=1, body={}
        )

        assert "error" in result
        assert "read-only" in result["error"].lower()
        assert fake_client.calls == []

    @pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
    async def test_request_writes_refused(self, method: str, fake_client: FakeClient) -> None:
        result = await server.tie_request(method=method, path="/api/dashboards")  # type: ignore[arg-type]

        assert "error" in result
        assert "read-only" in result["error"].lower()
        assert fake_client.calls == []

    async def test_reads_still_work(self, fake_client: FakeClient) -> None:
        await server.tie_resource_action(resource="dashboards", action="list")
        await server.tie_request(method="GET", path="/api/about")

        assert [c["method"] for c in fake_client.calls] == ["GET", "GET"]


class TestProtectedResources:
    """Some resources stay unwritable even when writes are enabled: rotating the
    API key kills the running server, and SSO/user/role changes are not the
    LLM's business."""

    @pytest.fixture(autouse=True)
    def _writes_enabled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", False)

    @pytest.mark.parametrize(
        "resource",
        [
            "users",
            "roles",
            "saml-configuration",
            "ldap-configuration",
            "syslogs",
            # Same alert-forwarding exfiltration class as syslogs: an email
            # notifier can be pointed at an attacker's mailbox.
            "email-notifiers",
            "lockout-policy",
            "application-settings",
            "attack-type-configuration",
            "license",
            # Deleting an infrastructure stops monitoring a whole AD forest.
            "infrastructures",
            "directories",
        ],
    )
    @pytest.mark.parametrize("action", ["create", "update", "delete"])
    async def test_protected_resource_write_refused(
        self, resource: str, action: str, fake_client: FakeClient
    ) -> None:
        result = await server.tie_resource_action(
            resource=resource, action=action, id=1, body={}
        )

        assert "error" in result
        assert "protected" in result["error"].lower()
        assert fake_client.calls == []

    @pytest.mark.parametrize(
        "method,path",
        [
            ("POST", "/api/users"),
            ("PATCH", "/api/saml-configuration"),
            ("DELETE", "/api/syslogs/2"),
            ("PATCH", "/api/email-notifiers/2"),
            # The catalogued base path is /api/directories, but the route that
            # actually mutates a monitored directory is nested under an
            # infrastructure — matching only the base path left it open.
            ("PATCH", "/api/infrastructures/5/directories/8"),
            ("DELETE", "/api/infrastructures/5"),
            # Not catalogued resources at all, so naming them in
            # _PROTECTED_RESOURCES could never have reached them. POST
            # /api/login takes a username/password pair.
            ("POST", "/api/login"),
            ("POST", "/api/logout"),
            ("POST", "/api/relays"),
        ],
    )
    async def test_protected_path_refused_via_raw_request(
        self, method: str, path: str, fake_client: FakeClient
    ) -> None:
        result = await server.tie_request(method=method, path=path)  # type: ignore[arg-type]

        assert "error" in result, f"{method} {path} was not refused"
        assert "protected" in result["error"].lower()
        assert fake_client.calls == [], f"{method} {path} reached the client"

    @pytest.mark.parametrize(
        "path",
        [
            # A query string or fragment must not change which endpoint this is.
            "/api/users?x=1",
            "/api/users#frag",
            "/api/api-key?",
            # httpx removes dot segments before writing the request line, so a
            # guard that matches the raw string disagrees with what is sent.
            "/api/dashboards/../users/5",
            "/api/dashboards/../../api/api-key",
            "/api/./users",
            # Spellings a router may still resolve to the protected resource.
            "/api//users",
            "/API/users",
            "/api/users/",
            "/api/users%2f1",
            "/api/dashboards/%2e%2e/users",
        ],
    )
    async def test_protected_path_spellings_refused(
        self, path: str, fake_client: FakeClient
    ) -> None:
        result = await server.tie_request(method="DELETE", path=path)

        assert "error" in result, f"{path} was not refused"
        assert fake_client.calls == [], f"{path} reached the client"

    @pytest.mark.parametrize("bad_id", ["../users/5", "../../api/api-key", "1/../users", "a b"])
    async def test_id_cannot_escape_its_resource(
        self, bad_id: str, fake_client: FakeClient
    ) -> None:
        """`id` is interpolated into the path, so a whitelisted resource name
        must not be a route to an arbitrary endpoint."""
        result = await server.tie_resource_action(
            resource="dashboards", action="delete", id=bad_id
        )

        assert "error" in result, f"{bad_id!r} was not refused"
        assert fake_client.calls == [], f"{bad_id!r} reached the client"

    async def test_wellformed_string_id_still_works(self, fake_client: FakeClient) -> None:
        await server.tie_resource_action(resource="dashboards", action="delete", id="abc-1")

        assert fake_client.calls[0]["path"] == "/api/dashboards/abc-1"

    async def test_protected_resource_read_still_allowed(self, fake_client: FakeClient) -> None:
        await server.tie_resource_action(resource="users", action="list")

        assert [c["method"] for c in fake_client.calls] == ["GET"]

    async def test_unprotected_write_allowed_when_writes_enabled(
        self, fake_client: FakeClient
    ) -> None:
        await server.tie_resource_action(resource="dashboards", action="create", body={"a": 1})

        assert fake_client.calls[0]["method"] == "POST"


class TestCredentialEndpointsAreNeverReadable:
    """Guarding only writes left the credential itself readable.

    GET /api/api-key returns the console key this server authenticates with. A
    model that reads it puts a non-expiring credential carrying the issuing
    account's full permissions into the transcript, and read-only mode stops
    mattering — whoever sees it can drive the console directly.
    """

    SECRET_PATHS: ClassVar[list[str]] = [
        "/api/api-key",
        "/api/report-access-token",
        "/api/relays/linking-key",
    ]

    @pytest.fixture(params=[True, False], autouse=True)
    def _both_modes(self, request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
        """--allow-writes must not matter here: these are refused either way."""
        monkeypatch.setattr(server, "_read_only", request.param)

    @pytest.mark.parametrize("path", SECRET_PATHS)
    @pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def test_every_method_refused_via_raw_request(
        self, method: str, path: str, fake_client: FakeClient
    ) -> None:
        result = await server.tie_request(method=method, path=path)  # type: ignore[arg-type]

        assert "error" in result, f"{method} {path} was not refused"
        assert "credential" in result["error"].lower()
        assert fake_client.calls == [], f"{method} {path} reached the client"

    @pytest.mark.parametrize("resource", ["api-key", "report-access-token"])
    @pytest.mark.parametrize("action", ["list", "get", "create", "update", "delete"])
    async def test_every_action_refused_via_resource_action(
        self, resource: str, action: str, fake_client: FakeClient
    ) -> None:
        result = await server.tie_resource_action(resource=resource, action=action, id=1)

        assert "error" in result, f"{action} on {resource} was not refused"
        assert "credential" in result["error"].lower()
        assert fake_client.calls == []

    @pytest.mark.parametrize(
        "path",
        [
            # Same spelling tricks the write guard already had to survive.
            "/api/api-key?x=1",
            "/api/api-key#frag",
            "/api/API-KEY",
            "/API/Api-Key",
            "/api//api-key",
            "/api/api-key/",
            "/api/./api-key",
            "/api/dashboards/../api-key",
            "/api/dashboards/%2e%2e/api-key",
            # Nested under a secret path.
            "/api/relays/linking-key/renew",
        ],
    )
    async def test_secret_path_spellings_refused(
        self, path: str, fake_client: FakeClient
    ) -> None:
        result = await server.tie_request(method="GET", path=path)

        assert "error" in result, f"{path} was not refused"
        assert fake_client.calls == [], f"{path} reached the client"

    async def test_sibling_paths_are_not_over_blocked(self, fake_client: FakeClient) -> None:
        """The match is path-segment based, not a substring: only the credential
        endpoints are blocked, not everything under /api/relays."""
        await server.tie_request(method="GET", path="/api/relays")

        assert client_call(fake_client, 0) == ("GET", "/api/relays")

    def test_credential_resources_are_not_advertised(self) -> None:
        assert "api-key" not in catalog.TIE_RESOURCES
        assert "report-access-token" not in catalog.TIE_RESOURCES
        text = catalog.catalog_as_text()
        assert "Never accessible" in text
        for path in self.SECRET_PATHS:
            assert path in text, f"{path} is not declared blocked in the catalog"

    def test_enforced_and_advertised_lists_cannot_drift(self) -> None:
        assert list(server._SECRET_PATHS) == list(catalog.BLOCKED_ENDPOINTS)


class TestUnsupportedActionsAreRefusedLocally:
    """The catalogue claimed get-by-id for routes that do not exist. Verified
    against a live TIE v3.120.1 tenant and the published OpenAPI spec."""

    @pytest.fixture(autouse=True)
    def _writes_enabled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", False)

    @pytest.mark.parametrize("resource", ["ad-objects", "attack-types"])
    async def test_get_by_id_refused_where_no_item_route_exists(
        self, resource: str, fake_client: FakeClient
    ) -> None:
        result = await server.tie_resource_action(resource=resource, action="get", id=1)

        assert "error" in result
        assert fake_client.calls == []

    @pytest.mark.parametrize("action", ["update", "delete"])
    async def test_directories_item_is_read_only(
        self, action: str, fake_client: FakeClient
    ) -> None:
        """/api/directories/{id} serves GET only; writes go through
        /api/infrastructures/{i}/directories/{id}."""
        result = await server.tie_resource_action(resource="directories", action=action, id=6)

        assert "error" in result
        assert fake_client.calls == []

    async def test_directories_get_by_id_still_works(self, fake_client: FakeClient) -> None:
        await server.tie_resource_action(resource="directories", action="get", id=6)

        assert client_call(fake_client, 0) == ("GET", "/api/directories/6")

    async def test_create_refused_on_read_only_collection(
        self, fake_client: FakeClient
    ) -> None:
        result = await server.tie_resource_action(resource="categories", action="create", body={})

        assert "error" in result
        assert fake_client.calls == []

    async def test_singleton_update_patches_the_collection_path(
        self, fake_client: FakeClient
    ) -> None:
        await server.tie_resource_action(resource="preferences", action="update", body={"a": 1})

        assert client_call(fake_client, 0) == ("PATCH", "/api/preferences")

    async def test_supported_item_write_is_dispatched(self, fake_client: FakeClient) -> None:
        await server.tie_resource_action(resource="dashboards", action="delete", id=3)

        assert client_call(fake_client, 0) == ("DELETE", "/api/dashboards/3")


class TestSearchEndpointsAreReads:
    """TIE models several searches as POST. Read-only mode must not block the
    routes catalog.py tells the model to use."""

    @pytest.fixture(autouse=True)
    def _read_only(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", True)

    @pytest.mark.parametrize(
        "path",
        [
            "/api/events/search",
            "/api/profiles/1/checkers/7/ad-objects/search",
            "/api/profiles/1/checkers/7/deviances",
        ],
    )
    async def test_search_post_allowed_in_read_only(
        self, path: str, fake_client: FakeClient
    ) -> None:
        await server.tie_request(method="POST", path=path, body={"expression": {}})

        assert fake_client.calls[0]["method"] == "POST"

    async def test_non_search_post_still_refused(self, fake_client: FakeClient) -> None:
        result = await server.tie_request(method="POST", path="/api/dashboards")

        assert "error" in result
        assert fake_client.calls == []

    async def test_search_suffix_on_another_endpoint_is_not_a_loophole(
        self, fake_client: FakeClient
    ) -> None:
        result = await server.tie_request(method="POST", path="/api/dashboards/search")

        assert "error" in result
        assert fake_client.calls == []


class TestRecentActivityBudget:
    """max_items is documented as a cap per category, but the IoA branch applied
    it per directory, so a four-domain forest could return 4x the stated cap
    with nothing in `notes` to say so."""

    def _tenant(self, directories: int, attacks_each: int) -> FakeClient:
        dirs = [{"id": 100 + i} for i in range(directories)]
        responses: dict[str, Any] = {"/api/directories": dirs}
        for d in dirs:
            responses["/api/profiles/1/attacks"] = [
                {"id": n, "date": f"2026-07-28T0{n % 10}:00:00.000Z", "directoryId": d["id"]}
                for n in range(attacks_each)
            ]
        responses["/api/profiles/1/alerts"] = []
        return FakeClient(responses=responses)

    async def test_ioa_cap_is_global_not_per_directory(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = self._tenant(directories=4, attacks_each=5)
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_recent_activity(hours=1, max_items=5)

        assert result["counts"]["ioa"] <= 5

    async def test_ioa_truncation_is_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = self._tenant(directories=4, attacks_each=5)
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_recent_activity(hours=1, max_items=5)

        assert any("IoA" in n for n in result["notes"])

    @staticmethod
    def _one_directory(attacks: int) -> FakeClient:
        return FakeClient(
            responses={
                "/api/directories": [{"id": 11}],
                "/api/profiles/1/attacks": [
                    {"id": n, "date": f"2026-07-28T0{n}:00:00.000Z", "directoryId": 11}
                    for n in range(attacks)
                ],
            }
        )

    async def test_a_directory_at_the_api_limit_is_reported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Each directory is fetched with limit=max_items, so a directory that
        answers with exactly that many may hold more. The merged total then
        equals max_items, the "more than the budget" check never fires, and the
        timeline read as complete -- while tie_attacks, given the same answer,
        says the limit was reached."""
        monkeypatch.setattr(server, "_client", self._one_directory(attacks=5))

        result = await server.tie_recent_activity(hours=1, max_items=5, include_ioe=False)

        assert result["counts"]["ioa"] == 5
        assert any("IoA" in n for n in result["notes"]), result["notes"]

    async def test_a_directory_below_the_limit_is_not_reported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server, "_client", self._one_directory(attacks=4))

        result = await server.tie_recent_activity(hours=1, max_items=5, include_ioe=False)

        assert result["notes"] == []


class TestModuleDefaults:
    def test_read_only_is_the_module_default(self) -> None:
        """Asserted in a clean interpreter: every other test monkeypatches this
        global, so flipping the shipped default would otherwise go unnoticed."""
        out = subprocess.run(
            [
                sys.executable,
                "-c",
                "from tenable_tie_mcp import server; print(server._read_only)",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert out.stdout.strip() == "True"


class TestDeviancesBulkPagination:
    async def test_multiple_pages_are_accumulated(self, monkeypatch: pytest.MonkeyPatch) -> None:
        full = {"_embedded": {"deviance": [{"id": i, "profileId": 1} for i in range(1, 3)]}}
        tail = {"_embedded": {"deviance": [{"id": 3, "profileId": 1}]}}
        client = FakeClient(pages={"/api/deviances/changed": [full, tail]})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk(batch_size=2, max_batches=5)

        assert [d["id"] for d in result["deviances"]] == [1, 2, 3]
        # Second call must resume from the highest id seen, not restart.
        assert client.calls[1]["params"]["lastIdentifierSeen"] == 2

    async def test_resolved_filter_uses_the_documented_enum(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The API validates `resolved` against ["0", "1"]; sending "false"
        makes the whole call fail with HTTP 400 INVALID_PAYLOAD_FORMAT."""
        client = FakeClient(responses={"/api/deviances/changed": []})
        monkeypatch.setattr(server, "_client", client)

        await server.tie_deviances_bulk(resolved=False)

        assert client.calls[0]["params"]["resolved"] == "0"

    async def test_resolved_true_omits_the_filter(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(responses={"/api/deviances/changed": []})
        monkeypatch.setattr(server, "_client", client)

        await server.tie_deviances_bulk(resolved=True)

        assert "resolved" not in client.calls[0]["params"]

    async def test_truncation_is_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        full = {"_embedded": {"deviance": [{"id": 1, "profileId": 1}]}}
        client = FakeClient(pages={"/api/deviances/changed": [full, full, full]})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk(batch_size=1, max_batches=2)

        assert any("max_batches" in n for n in result["notes"])


def _ad_object(oid: int, cn: str, *, directory_id: int = 6, klass: str = "user",
               extra: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "id": oid,
        "directoryId": directory_id,
        "type": "LDAP",
        "objectId": f"{directory_id}:{oid:08x}",
        "objectAttributes": [
            {"name": "cn", "value": f'"{cn}"', "valueType": "string"},
            {"name": "objectclass", "value": f'["top","{klass}"]', "valueType": "array/string"},
            {"name": "distinguishedname", "value": f'"CN={cn},DC=corp,DC=local"',
             "valueType": "string"},
            *(extra or []),
        ],
    }


def _ad_page(objects: list[dict[str, Any]], *, more: bool = False) -> dict[str, Any]:
    links = {"next": "https://tie.example/api/ad-objects?lastIdentifierSeen=1"} if more else {}
    return {"_embedded": {"ad-objects": objects}, "_links": links}


class TestSearchAdObjects:
    """GET /api/ad-objects has no server-side search: search/page/perPage are
    rejected with HTTP 400, and an unfiltered call returns the whole directory."""

    async def test_only_supported_query_params_are_sent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(responses={"/api/ad-objects": _ad_page([])})
        monkeypatch.setattr(server, "_client", client)

        await server.tie_search_ad_objects(query="admin")

        sent = set(client.calls[0]["params"] or {})
        assert not sent & {"search", "page", "perPage", "directoryId", "type", "limit"}
        assert sent <= {"batchSize", "lastIdentifierSeen", "timestamp"}

    async def test_matches_are_found_in_the_plural_envelope(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        page = _ad_page([_ad_object(1, "Administrator"), _ad_object(2, "guest")])
        client = FakeClient(responses={"/api/ad-objects": page})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_search_ad_objects(query="admin")

        assert result["matched"] == 1
        assert result["objects"][0]["id"] == 1

    async def test_query_is_case_insensitive_and_matches_dn(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        page = _ad_page([_ad_object(1, "svc-backup")])
        client = FakeClient(responses={"/api/ad-objects": page})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_search_ad_objects(query="DC=CORP")

        assert result["matched"] == 1

    async def test_bulk_attribute_blobs_do_not_produce_matches(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Searching every attribute would match on ACL blobs, not on names."""
        noisy = _ad_object(
            1, "unrelated",
            extra=[{"name": "ntsecuritydescriptor", "value": '"O:S-1-5-32-544 needle"',
                    "valueType": "string"}],
        )
        client = FakeClient(responses={"/api/ad-objects": _ad_page([noisy])})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_search_ad_objects(query="needle")

        assert result["matched"] == 0

    async def test_directory_and_class_filters_apply_client_side(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        page = _ad_page([
            _ad_object(1, "admin-a", directory_id=6, klass="user"),
            _ad_object(2, "admin-b", directory_id=7, klass="user"),
            _ad_object(3, "admin-c", directory_id=6, klass="computer"),
        ])
        client = FakeClient(responses={"/api/ad-objects": page})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_search_ad_objects(
            query="admin", directory_id=6, object_class="user"
        )

        assert [o["id"] for o in result["objects"]] == [1]

    async def test_cursor_walks_pages(self, monkeypatch: pytest.MonkeyPatch) -> None:
        first = _ad_page([_ad_object(i, f"admin{i}") for i in range(1, 4)], more=True)
        second = _ad_page([_ad_object(9, "admin9")])
        client = FakeClient(pages={"/api/ad-objects": [first, second]})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_search_ad_objects(query="admin", max_scanned=6)

        assert result["scanned"] == 4
        assert client.calls[1]["params"]["lastIdentifierSeen"] == 3

    async def test_result_cap_is_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        page = _ad_page([_ad_object(i, f"admin{i}") for i in range(1, 6)])
        client = FakeClient(responses={"/api/ad-objects": page})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_search_ad_objects(query="admin", max_results=2)

        assert len(result["objects"]) == 2
        assert result["truncated"] is True

    async def test_oversized_attributes_are_slimmed_unless_verbose(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        blob = {"name": "ntsecuritydescriptor", "value": "x" * 900, "valueType": "string"}
        page = _ad_page([_ad_object(1, "admin", extra=[blob])])
        client = FakeClient(responses={"/api/ad-objects": page})
        monkeypatch.setattr(server, "_client", client)

        slim = await server.tie_search_ad_objects(query="admin")
        values = [a["value"] for a in slim["objects"][0]["objectAttributes"]]
        assert not any(len(str(v)) > 300 for v in values)

        client.pages.clear()
        full = await server.tie_search_ad_objects(query="admin", verbose=True)
        assert any(len(str(a["value"])) == 900 for a in full["objects"][0]["objectAttributes"])

    async def test_unexpected_shape_is_an_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = FakeClient(responses={"/api/ad-objects": {"unexpected": True}})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_search_ad_objects(query="admin")

        assert "error" in result


class TestToolsConvertApiErrorsIntoResults:
    """Every tool wraps its client call in `except TIEApiError`. None of those
    handlers had a test, so a tool that forgot one would surface a raw exception
    to the MCP client instead of an error the model can read and act on."""

    # (tool name, minimal valid arguments). tie_catalog is absent on purpose:
    # it is the one tool that never touches the client.
    TOOL_CALLS: ClassVar[list[tuple[str, dict[str, Any]]]] = [
        ("tie_request", {"method": "GET", "path": "/api/about"}),
        ("tie_resource_action", {"resource": "dashboards", "action": "list"}),
        ("tie_deviances_by_checker", {"checker_id": 1}),
        ("tie_deviances_by_directory", {"infrastructure_id": 1, "directory_id": 2}),
        ("tie_deviances", {"checker_id": 1}),
        ("tie_attacks", {"resource_type": "directory", "resource_value": "8"}),
        ("tie_alerts", {}),
        ("tie_scores", {}),
        ("tie_topology", {}),
        (
            "tie_search_events",
            {
                "directory_ids": [1],
                "date_start": "2026-07-01T00:00:00.000Z",
                "date_end": "2026-07-02T00:00:00.000Z",
            },
        ),
        ("tie_whoami", {}),
        ("tie_search_ad_objects", {"query": "admin"}),
        ("tie_checkers_summary", {}),
        ("tie_deviances_bulk", {}),
        ("tie_profiles", {}),
        ("tie_recent_activity", {}),
    ]

    def test_every_client_touching_tool_is_covered(self) -> None:
        """A new tool must be added here, or it ships with untested error handling."""
        registered = {
            name for name in dir(server) if name.startswith("tie_") and callable(getattr(server, name))
        }
        covered = {name for name, _ in self.TOOL_CALLS} | {"tie_catalog"}

        assert registered == covered

    @pytest.mark.parametrize(("tool", "kwargs"), TOOL_CALLS, ids=[t for t, _ in TOOL_CALLS])
    async def test_api_error_becomes_an_error_result(
        self, tool: str, kwargs: dict[str, Any], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        failing = FakeClient(default=TIEApiError(403, "GET", "/api/about", "Forbidden"))
        monkeypatch.setattr(server, "_client", failing)

        result = await getattr(server, tool)(**kwargs)

        assert isinstance(result, dict), f"{tool} did not return a dict on API failure"
        assert "error" in result, f"{tool} swallowed the API error"
        assert "403" in str(result["error"]) or "Forbidden" in str(result["error"])

    @pytest.mark.parametrize(("tool", "kwargs"), TOOL_CALLS, ids=[t for t, _ in TOOL_CALLS])
    async def test_api_error_never_escapes_as_an_exception(
        self, tool: str, kwargs: dict[str, Any], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A 401 from a revoked key must not reach the MCP layer as a raw
        exception — the model gets 'Error executing tool' and no reason."""
        failing = FakeClient(default=TIEApiError(401, "GET", "/api/about", "token expired"))
        monkeypatch.setattr(server, "_client", failing)

        await getattr(server, tool)(**kwargs)  # must not raise


class TestCredentialFieldsAreStrippedFromResponses:
    """/api/ldap-configuration returns searchUserPassword and
    /api/application-settings returns smtpAccountPassword (Tenable's published
    OpenAPI spec). Both were write-protected but fully readable, so read-only
    mode still handed the model an AD service account's bind password. They stay
    readable — the surrounding settings are legitimate audit material — with the
    credential fields removed."""

    @pytest.fixture(params=[True, False], autouse=True)
    def _both_modes(self, request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", request.param)

    LDAP_RESPONSE: ClassVar[dict[str, Any]] = {
        "enabled": True,
        "url": "ldaps://dc1.corp.example",
        "searchUserDN": "CN=svc-tie,OU=Service,DC=corp,DC=example",
        "searchUserPassword": "Sup3rS3cret!",
        "userSearchBase": "DC=corp,DC=example",
    }
    SETTINGS_RESPONSE: ClassVar[dict[str, Any]] = {
        "smtpAccount": "tie@corp.example",
        "smtpAccountPassword": "hunter2",
        "telemetryEnabled": False,
    }

    def _client(self, monkeypatch: pytest.MonkeyPatch) -> FakeClient:
        client = FakeClient(
            responses={
                "/api/ldap-configuration": dict(self.LDAP_RESPONSE),
                "/api/application-settings": dict(self.SETTINGS_RESPONSE),
            }
        )
        monkeypatch.setattr(server, "_client", client)
        return client

    async def test_ldap_bind_password_is_stripped_via_raw_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._client(monkeypatch)

        result = await server.tie_request(method="GET", path="/api/ldap-configuration")

        assert "Sup3rS3cret!" not in str(result)
        assert result["searchUserPassword"] == server._REDACTED_VALUE

    async def test_smtp_password_is_stripped_via_raw_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._client(monkeypatch)

        result = await server.tie_request(method="GET", path="/api/application-settings")

        assert "hunter2" not in str(result)
        assert result["smtpAccountPassword"] == server._REDACTED_VALUE

    @pytest.mark.parametrize(
        "resource", ["ldap-configuration", "application-settings"]
    )
    async def test_stripped_via_resource_action_too(
        self, resource: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """tie_resource_action is a second route to the same path; guarding only
        tie_request would leave the shorter, more obvious spelling open."""
        self._client(monkeypatch)

        result = await server.tie_resource_action(resource=resource, action="list")

        assert "Sup3rS3cret!" not in str(result)
        assert "hunter2" not in str(result)

    @pytest.mark.parametrize(
        "path",
        [
            "/api/ldap-configuration",
            "/API/LDAP-Configuration",
            "/api//ldap-configuration",
            "/api/ldap-configuration/",
            "/api/ldap-configuration?x=1",
            "/api/dashboards/../ldap-configuration",
        ],
    )
    async def test_path_spellings_are_all_redacted(
        self, path: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Same normalisation the block list relies on: a spelling that reaches
        the endpoint must not be a spelling that skips the redaction."""
        client = FakeClient(default=dict(self.LDAP_RESPONSE))
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_request(method="GET", path=path)

        assert "Sup3rS3cret!" not in str(result), f"{path} returned the password"

    async def test_non_credential_settings_survive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Redaction, not blocking: the audit-relevant settings must still arrive."""
        self._client(monkeypatch)

        result = await server.tie_request(method="GET", path="/api/ldap-configuration")

        assert result["enabled"] is True
        assert result["url"] == "ldaps://dc1.corp.example"
        assert result["userSearchBase"] == "DC=corp,DC=example"

    async def test_absent_password_is_not_replaced_with_a_marker(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """"No bind password configured" is a real answer. Overwriting it would
        claim a secret exists where none does."""
        client = FakeClient(default={"enabled": False, "searchUserPassword": None})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_request(method="GET", path="/api/ldap-configuration")

        assert result["searchUserPassword"] is None

    async def test_ad_data_is_never_redacted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The single most important limit on this feature. AD legitimately
        carries PasswordNeverExpires, passwordLastSet and "Password not
        required" — those ARE the findings. Redacting them would blank out the
        deviances this server exists to report."""
        deviance = {
            "checkerId": 12,
            "attributes": [
                {"name": "PasswordNeverExpires", "value": "true"},
                {"name": "passwordLastSet", "value": "2019-01-02T00:00:00.000Z"},
                {"name": "secretAttribute", "value": "still visible"},
            ],
        }
        client = FakeClient(default=deviance)
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_request(method="GET", path="/api/deviances/changed")

        assert result == deviance

    def test_redaction_list_is_advertised_and_cannot_drift(self) -> None:
        assert list(server._REDACTED_PATHS) == list(catalog.REDACTED_RESPONSE_ENDPOINTS)
        text = catalog.catalog_as_text()
        for path in catalog.REDACTED_RESPONSE_ENDPOINTS:
            assert path in text, f"{path} is not declared as redacted in the catalog"

    def test_redacted_endpoints_are_not_also_blocked(self) -> None:
        """The two lists are different mechanisms; an endpoint in both would be
        blocked outright and the redaction would be dead code."""
        assert not set(catalog.REDACTED_RESPONSE_ENDPOINTS) & set(catalog.BLOCKED_ENDPOINTS)


class TestMcpToolLayer:
    """Everything else in this file calls the tool coroutines directly, so the
    MCP layer itself was never exercised: removing all 17 @mcp.tool()
    decorators — a server exposing zero tools — left the suite green. That layer
    is not cosmetic. Its pydantic validation is the only thing that rejects a
    lowercase 'delete' (which both guards below compare case-sensitively) and a
    path-injecting value for an int-typed argument."""

    EXPECTED_TOOLS: ClassVar[set[str]] = {
        "tie_catalog",
        "tie_request",
        "tie_resource_action",
        "tie_deviances_by_checker",
        "tie_deviances_by_directory",
        "tie_deviances",
        "tie_attacks",
        "tie_alerts",
        "tie_scores",
        "tie_topology",
        "tie_search_events",
        "tie_whoami",
        "tie_search_ad_objects",
        "tie_checkers_summary",
        "tie_deviances_bulk",
        "tie_profiles",
        "tie_recent_activity",
    }

    async def test_all_tools_are_registered_with_the_mcp_server(self) -> None:
        tools = await server.mcp.list_tools()

        assert {t.name for t in tools} == self.EXPECTED_TOOLS

    async def test_every_tool_describes_itself(self) -> None:
        """The description is the model's only instruction for a tool; an empty
        one means the docstring never reached it."""
        for tool in await server.mcp.list_tools():
            assert tool.description, f"{tool.name} has no description"

    async def test_write_methods_are_constrained_by_the_schema(self) -> None:
        """The read-only and protected-resource guards compare against uppercase
        verbs, while the client uppercases before sending. The schema is what
        keeps a lowercase spelling from reaching that gap."""
        tools = {t.name: t for t in await server.mcp.list_tools()}

        method = tools["tie_request"].inputSchema["properties"]["method"]

        assert set(method["enum"]) == {"GET", "POST", "PUT", "PATCH", "DELETE"}

    @pytest.mark.parametrize("method", ["delete", "Delete", "dElEtE", "post", "patch"])
    async def test_lowercase_write_method_is_rejected_before_the_client(
        self, method: str, fake_client: FakeClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server, "_read_only", True)

        with pytest.raises(_REJECTED_BY_SCHEMA):
            await server.mcp.call_tool(
                "tie_request", {"method": method, "path": "/api/users/5"}
            )

        assert fake_client.calls == [], f"{method} reached the client"

    @pytest.mark.parametrize(
        "value", ["1/../../api/api-key", "1/../users", "../api-key", "1;2"]
    )
    async def test_path_injection_through_an_int_argument_is_rejected(
        self, value: str, fake_client: FakeClient
    ) -> None:
        """checker_id is interpolated straight into the request path, so the
        int annotation is load-bearing, not documentation."""
        with pytest.raises(_REJECTED_BY_SCHEMA):
            await server.mcp.call_tool(
                "tie_deviances_by_checker", {"checker_id": value, "profile_id": 1}
            )

        assert fake_client.calls == []

    async def test_a_normal_call_dispatches_through_to_the_client(
        self, fake_client: FakeClient
    ) -> None:
        await server.mcp.call_tool("tie_request", {"method": "GET", "path": "/api/about"})

        assert client_call(fake_client, 0) == ("GET", "/api/about")

    async def test_guards_still_apply_through_the_mcp_layer(
        self, fake_client: FakeClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The refusals are returned as results, not raised, so they survive the
        round trip and the model can read why."""
        monkeypatch.setattr(server, "_read_only", True)

        result = await server.mcp.call_tool(
            "tie_request", {"method": "GET", "path": "/api/api-key"}
        )

        assert "credential" in str(result).lower()
        assert fake_client.calls == []

    def test_instructions_state_the_boundary(self) -> None:
        instructions = server.mcp.instructions or ""

        assert "read-only" in instructions.lower()
        assert "credential" in instructions.lower()


class TestIncompleteResultsAreAlwaysAnnounced:
    """The worst failure mode this server has is not an error — it is a partial
    answer that reads as a complete one. Every path that stops early has to say
    so, because the model reports what it received as the finding."""

    def _alert_feed(self, pages: int) -> FakeClient:
        """An alert feed `pages` deep, every entry inside any sane window."""
        now = datetime.now(UTC)

        def page(n: int) -> list[dict[str, Any]]:
            when = (now - timedelta(minutes=n)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            return [
                {
                    "id": n * 100 + i,
                    "date": when,
                    "devianceId": None,
                    "directoryId": 1,
                    "infrastructureId": None,
                    "read": False,
                }
                for i in range(50)
            ]

        return FakeClient(
            responses={"/api/directories": [{"id": 1}]},
            pages={"/api/profiles/1/alerts": [page(n) for n in range(1, pages + 1)]},
            default=[],
        )

    async def test_alert_page_cap_is_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = self._alert_feed(pages=server._MAX_ALERT_PAGES + 5)
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_recent_activity(hours=48, include_ioa=False, max_items=100_000)

        assert any("INCOMPLETE" in n for n in result["notes"]), result["notes"]

    async def test_no_truncation_note_when_the_feed_is_exhausted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The note must not cry wolf, or it stops meaning anything."""
        client = self._alert_feed(pages=2)
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_recent_activity(hours=48, include_ioa=False, max_items=100_000)

        assert result["notes"] == []

    async def test_enrichment_failure_is_reported_not_swallowed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed deviance lookup left the alert with no checker and no
        description, which reads as 'this alert has no detail' rather than 'the
        lookup failed'."""
        now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        client = FakeClient(
            responses={
                "/api/directories": [{"id": 1}],
                "/api/profiles/1/alerts": [
                    {
                        "id": 1,
                        "date": now,
                        "devianceId": 9,
                        "directoryId": 1,
                        "infrastructureId": 1,
                    }
                ],
                "/api/infrastructures/1/directories/1/deviances/9": TIEApiError(
                    503, "GET", "/api/infrastructures/1/directories/1/deviances/9", "unavailable"
                ),
            },
            default=[],
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_recent_activity(hours=1, include_ioa=False)

        assert any("detail missing" in n for n in result["notes"]), result["notes"]
        assert "lookup failed" in result["items"][0]["detail"]

    @pytest.mark.parametrize(
        "listing",
        [
            {"unexpected": True},
            "not a list",
            None,
            42,
        ],
    )
    @pytest.mark.parametrize("tool", ["tie_recent_activity", "tie_deviances"])
    async def test_unreadable_directory_list_is_an_error_not_an_empty_result(
        self, tool: str, listing: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unparseable directory list produced an empty id list, and an empty
        id list makes these tools answer 'no activity' — indistinguishable from
        a genuinely quiet estate."""
        client = FakeClient(responses={"/api/directories": listing}, default=[])
        monkeypatch.setattr(server, "_client", client)

        kwargs: dict[str, Any] = {"checker_id": 1} if tool == "tie_deviances" else {}
        result = await getattr(server, tool)(**kwargs)

        assert "error" in result, f"{tool} reported success on an unreadable directory list"
        # The specific diagnosis matters: "the response was unreadable" sends the
        # operator to a bug report, "there are no directories" sends them to the
        # key's role permissions. Collapsing the two loses that.
        assert "unexpected response shape" in result["error"], result["error"]

    @pytest.mark.parametrize("tool", ["tie_recent_activity", "tie_deviances"])
    async def test_zero_directories_is_distinguished_from_zero_findings(
        self, tool: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(responses={"/api/directories": []}, default=[])
        monkeypatch.setattr(server, "_client", client)

        kwargs: dict[str, Any] = {"checker_id": 1} if tool == "tie_deviances" else {}
        result = await getattr(server, tool)(**kwargs)

        assert "error" in result
        assert "no directories" in result["error"]

    async def test_directory_envelope_is_accepted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Sibling endpoints answer with a HAL envelope and the extractors here
        handle both; this one assumed a bare array."""
        client = FakeClient(
            responses={"/api/directories": {"_embedded": {"directories": [{"id": 4}]}}},
            default=[],
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_recent_activity(hours=1, include_ioe=False)

        assert "error" not in result
        assert any("resourceValue" in str(c["params"]) for c in client.calls if c["params"])

    async def test_duplicate_directory_ids_do_not_multiply_the_ioa_count(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        client = FakeClient(
            responses={"/api/profiles/1/attacks": [{"id": 1, "date": now, "directoryId": 3}]},
            default=[],
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_recent_activity(
            hours=1, include_ioe=False, directory_ids=[3, 3, 3]
        )

        assert result["counts"]["ioa"] == 1

    async def test_deviances_reports_the_page_it_returned(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`count` is this page's size. Returned alone next to perPage=50 it read
        as a total, so a full page now says there is probably more."""
        client = FakeClient(
            responses={"/api/directories": [{"id": 1}]},
            default=[{"id": i} for i in range(50)],
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances(checker_id=1, per_page=50)

        assert result["page"] == 1
        assert result["perPage"] == 50
        assert result["count"] == 50
        assert any("not the total" in n for n in result["notes"])

    async def test_partial_page_carries_no_more_results_note(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(
            responses={"/api/directories": [{"id": 1}]},
            default=[{"id": 1}],
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances(checker_id=1, per_page=50)

        assert result["notes"] == []


class TestBulkDeviancesAreSlimmedLikeTheirSiblings:
    """tie_deviances_bulk is the tool the server instructions recommend for
    remediation planning, and it was the only deviance tool that returned raw
    records — no slimming and no verbose flag — so the recommended path was also
    the one that could blow the context window."""

    PAGE: ClassVar[dict[str, Any]] = {
        "_embedded": {
            "deviance": [
                {
                    "id": 1,
                    "checkerId": 7,
                    "description": {"template": "Members: <%= AccountSidList %>"},
                    "attributes": [{"name": "AccountSidList", "value": "S-1-5-" + "9" * 4000}],
                }
            ]
        }
    }

    async def test_giant_attribute_values_are_dropped_by_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(responses={"/api/deviances/changed": self.PAGE})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk()

        assert "9" * 4000 not in str(result)
        assert "omitted" in str(result["deviances"][0]["attributes"][0]["value"])

    async def test_descriptions_are_rendered_by_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(responses={"/api/deviances/changed": self.PAGE})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk()

        assert isinstance(result["deviances"][0]["description"], str)

    async def test_verbose_returns_the_raw_records(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(responses={"/api/deviances/changed": self.PAGE})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk(verbose=True)

        assert result["deviances"][0]["attributes"][0]["value"].endswith("9" * 100)


class TestDevianceMutationRoutesAreConsistent:
    """The prefix guard refused the single-deviance PATCH (it sits under the
    protected /api/infrastructures) while permitting the two bulk routes under
    /api/profiles that close every deviance for a checker or an AD object — it
    refused the narrow operation and allowed the broad one. Deviance records are
    the findings, so the inversion is resolved in the restrictive direction."""

    @pytest.fixture(autouse=True)
    def _writes_enabled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", False)

    @pytest.mark.parametrize(
        "path",
        [
            "/api/infrastructures/1/directories/2/deviances/9",
            "/api/profiles/1/checkers/7/deviances",
            "/api/profiles/1/checkers/7/ad-objects/5/deviances",
        ],
    )
    @pytest.mark.parametrize("method", ["PATCH", "PUT", "DELETE"])
    async def test_deviance_mutation_is_refused(
        self, method: str, path: str, fake_client: FakeClient
    ) -> None:
        result = await server.tie_request(method=method, path=path)  # type: ignore[arg-type]

        assert "error" in result, f"{method} {path} was not refused"
        assert fake_client.calls == []

    async def test_unrelated_profile_writes_still_work(self, fake_client: FakeClient) -> None:
        """The block is the deviance routes, not everything under /api/profiles."""
        await server.tie_request(method="PATCH", path="/api/profiles/1", body={})

        assert client_call(fake_client, 0) == ("PATCH", "/api/profiles/1")


class TestDevianceSearchesStayAvailableInReadOnlyMode:
    """TIE models several searches as POST. Two of them were missing from the
    allow-list, so read-only mode refused legitimate reads — teaching the model
    a boundary that does not exist and costing an investigation step."""

    @pytest.fixture(autouse=True)
    def _read_only(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", True)

    @pytest.mark.parametrize(
        "path",
        [
            "/api/events/search",
            "/api/profiles/1/checkers/7/ad-objects/search",
            "/api/profiles/1/checkers/7/deviances",
            "/api/profiles/1/checkers/7/ad-objects/5/deviances",
            "/api/profiles/1/infrastructures/1/directories/2/events/3/deviances",
        ],
    )
    async def test_search_post_reaches_the_api(
        self, path: str, fake_client: FakeClient
    ) -> None:
        await server.tie_request(method="POST", path=path, body={})

        assert client_call(fake_client, 0) == ("POST", path)

    async def test_a_post_that_is_not_a_search_is_still_refused(
        self, fake_client: FakeClient
    ) -> None:
        """The allow-list is anchored, so a '/deviances' suffix elsewhere is not
        a way through."""
        result = await server.tie_request(method="POST", path="/api/dashboards")

        assert "error" in result
        assert fake_client.calls == []


class TestTransportSecurityFollowsTheHostFlag:
    """--host moved only the bind address. FastMCP still validated the Host
    header against its loopback default, so a server on 0.0.0.0 answered 421 to
    every client addressing it by IP or name — the flag did not do what it says,
    and the Dockerfile's default CMD shipped in exactly that state."""

    @pytest.fixture
    def security(self, monkeypatch: pytest.MonkeyPatch) -> Any:
        original = server.mcp.settings.transport_security
        clone = original.model_copy(deep=True)
        monkeypatch.setattr(server.mcp.settings, "transport_security", clone)
        return clone

    def test_named_host_is_accepted_after_configuration(self, security: Any) -> None:
        server._configure_transport_security("tie-mcp.internal", 8000, [])

        assert "tie-mcp.internal:8000" in security.allowed_hosts
        assert "https://tie-mcp.internal:8000" in security.allowed_origins

    def test_loopback_needs_no_widening(self, security: Any) -> None:
        before = list(security.allowed_hosts)

        server._configure_transport_security("127.0.0.1", 8000, [])

        assert security.allowed_hosts == before

    def test_bind_all_does_not_silently_accept_everything(self, security: Any) -> None:
        """0.0.0.0 names no host, so nothing can be inferred. The operator is
        warned rather than having the check quietly removed."""
        before = list(security.allowed_hosts)

        server._configure_transport_security("0.0.0.0", 8000, [])

        assert security.allowed_hosts == before

    def test_explicit_allowed_hosts_are_added(self, security: Any) -> None:
        server._configure_transport_security("0.0.0.0", 8000, ["tie.example:8000"])

        assert "tie.example:8000" in security.allowed_hosts

    def test_loopback_defaults_are_never_removed(self, security: Any) -> None:
        server._configure_transport_security("tie-mcp.internal", 8000, [])

        assert any("127.0.0.1" in h for h in security.allowed_hosts)


class TestGuardsDoNotDependOnMethodCase:
    """_WRITE_METHODS is uppercase and TIEClient.request uppercases before
    sending, so a case-sensitive guard would wave "delete" through to a real
    DELETE. The Literal annotation rejects that spelling at the MCP boundary,
    which made this latent rather than live — but P1 and P2 should not rest on a
    type hint, so the guard normalises for itself."""

    @pytest.mark.parametrize("method", ["delete", "Delete", "dElEtE", "patch", "post", "put"])
    async def test_lowercase_writes_are_refused_in_read_only_mode(
        self, method: str, fake_client: FakeClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server, "_read_only", True)

        result = await server.tie_request(method=method, path="/api/dashboards")  # type: ignore[arg-type]

        assert "error" in result, f"{method} was not refused"
        assert fake_client.calls == []

    @pytest.mark.parametrize("method", ["delete", "patch", "put"])
    async def test_lowercase_writes_cannot_reach_protected_resources(
        self, method: str, fake_client: FakeClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server, "_read_only", False)

        result = await server.tie_request(method=method, path="/api/users/5")  # type: ignore[arg-type]

        assert "error" in result, f"{method} reached a protected resource"
        assert fake_client.calls == []

    async def test_lowercase_get_still_works(self, fake_client: FakeClient) -> None:
        await server.tie_request(method="get", path="/api/about")  # type: ignore[arg-type]

        assert client_call(fake_client, 0) == ("GET", "/api/about")

    async def test_lowercase_credential_read_is_refused(self, fake_client: FakeClient) -> None:
        result = await server.tie_request(method="get", path="/api/api-key")  # type: ignore[arg-type]

        assert "credential" in result["error"].lower()
        assert fake_client.calls == []


class TestResourceIdRejectsTrailingWhitespace:
    """Python's `$` also matches just before a trailing newline, so "5\\n"
    satisfied _SAFE_ID and was interpolated into the request path."""

    @pytest.mark.parametrize("bad", ["5\n", "5\r", "5 ", "\n5", "5\n5"])
    async def test_whitespace_in_id_is_refused(
        self, bad: str, fake_client: FakeClient
    ) -> None:
        result = await server.tie_resource_action(resource="dashboards", action="get", id=bad)

        assert "error" in result, f"{bad!r} was accepted as an id"
        assert "Invalid id" in result["error"]
        assert fake_client.calls == []

    @pytest.mark.parametrize("good", ["5", "abc-123", "a_b", "42"])
    async def test_ordinary_ids_still_work(
        self, good: str, fake_client: FakeClient
    ) -> None:
        await server.tie_resource_action(resource="dashboards", action="get", id=good)

        assert client_call(fake_client, 0) == ("GET", f"/api/dashboards/{good}")


class TestMalformedDatesBecomeToolErrors:
    """parse_iso raises ValueError, which no tool caught — the model got
    'Error executing tool' with no hint that its own date string was wrong."""

    # An empty string is deliberately absent from this list: it is falsy, so it
    # means "not supplied" and falls back to the default window, which is the
    # forgiving reading of a model that filled the field with "".
    @pytest.mark.parametrize("bad", ["yesterday", "2026-13-45T99:99:99Z", "07/28/2026"])
    async def test_bad_date_is_reported_not_raised(
        self, bad: str, fake_client: FakeClient
    ) -> None:
        result = await server.tie_deviances(checker_id=1, date_start=bad)

        assert "error" in result
        assert "time window" in result["error"]

    async def test_empty_date_falls_back_to_the_default_window(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(responses={"/api/directories": [{"id": 1}]}, default=[])
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances(checker_id=1, date_start="", date_end="")

        assert "error" not in result
        assert result["window"]["start"] < result["window"]["end"]

    async def test_inverted_window_is_reported(self, fake_client: FakeClient) -> None:
        result = await server.tie_deviances(
            checker_id=1,
            date_start="2026-07-28T12:00:00Z",
            date_end="2026-07-28T06:00:00Z",
        )

        assert "error" in result
        assert "inverted" in result["error"]

    async def test_negative_hours_is_reported(self, fake_client: FakeClient) -> None:
        result = await server.tie_recent_activity(hours=-5)

        assert "error" in result
        assert "negative" in result["error"]

    async def test_unreadable_api_date_does_not_abort_the_timeline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A malformed date coming back FROM the API must not take the whole
        call down with a raw exception."""
        client = FakeClient(
            responses={
                "/api/directories": [{"id": 1}],
                "/api/profiles/1/alerts": [{"id": 1, "date": "not-a-date", "directoryId": 1}],
            },
            default=[],
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_recent_activity(hours=1, include_ioa=False)

        assert "error" not in result
        assert any("unreadable date" in n for n in result["notes"])


class TestCheckersSummaryRefusesUnknownShapes:
    """Falling back to the raw payload defeated the tool's only purpose — the
    caller asked for the compact list precisely because the raw one carries
    multi-KB description blobs per checker."""

    async def test_unexpected_shape_is_an_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = FakeClient(responses={"/api/checkers": {"unexpected": True}})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_checkers_summary()

        assert "error" in result
        assert "unexpected response shape" in result["error"]

    async def test_a_list_is_still_slimmed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = FakeClient(
            responses={
                "/api/checkers": [
                    {"id": 1, "codename": "C-X", "name": "x", "description": "BLOB" * 500}
                ]
            }
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_checkers_summary()

        assert result == [{"id": 1, "codename": "C-X", "name": "x"}]


class TestCatalogAdvertisesTheWriteBoundary:
    """The catalogue printed 'GET,PATCH' for resources whose PATCH is refused
    unconditionally, inviting exactly the retry loop the credential block was
    written to prevent."""

    def test_protected_resources_are_marked(self) -> None:
        text = catalog.catalog_as_text()

        for name in catalog.PROTECTED_RESOURCES:
            line = next(ln for ln in text.splitlines() if f" {name} " in f" {ln.strip()} "[:60])
            assert "[RO]" in line, f"{name} is advertised as writable"

    def test_writable_resources_are_not_marked(self) -> None:
        text = catalog.catalog_as_text()

        dashboards = next(ln for ln in text.splitlines() if "dashboards " in ln)
        assert "[RO]" not in dashboards

    def test_extra_protected_paths_are_declared(self) -> None:
        text = catalog.catalog_as_text()

        for path in catalog.PROTECTED_EXTRA_PATHS:
            assert path in text

    def test_enforced_and_advertised_protection_cannot_drift(self) -> None:
        assert server._PROTECTED_RESOURCES is catalog.PROTECTED_RESOURCES
        assert server._PROTECTED_EXTRA_PATHS is catalog.PROTECTED_EXTRA_PATHS

    def test_every_protected_name_is_a_real_resource(self) -> None:
        assert catalog.PROTECTED_RESOURCES <= set(catalog.TIE_RESOURCES)


class TestPublishedManifestMatchesTheCode:
    """tenable-identity-exposure-mcp-server.md is the file a directory listing
    renders. It advertised 15 tools while the server registered 17, so the two
    newest were invisible to anyone evaluating the project from it."""

    def _manifest(self) -> str:
        path = Path(__file__).resolve().parent.parent / "tenable-identity-exposure-mcp-server.md"
        return path.read_text(encoding="utf-8")

    async def test_manifest_lists_every_registered_tool(self) -> None:
        manifest = self._manifest()
        declared = set(re.findall(r'^\s+- name: "(tie_\w+)"', manifest, re.MULTILINE))

        registered = {t.name for t in await server.mcp.list_tools()}

        assert declared == registered

    def test_manifest_states_the_tool_count_correctly(self) -> None:
        manifest = self._manifest()
        declared = len(re.findall(r'^\s+- name: "tie_\w+"', manifest, re.MULTILINE))

        assert f"{declared} LLM-callable tools" in manifest

    def test_manifest_mentions_the_security_posture(self) -> None:
        """The escape hatches are prominent in it; the bounds on them must be too."""
        manifest = self._manifest().lower()

        assert "read-only by default" in manifest
        assert "credential endpoints are never readable" in manifest


class TestStdioStreamIsProtected:
    """On stdio, stdout carries the JSON-RPC protocol. FastMCP configures root
    logging when it is constructed at import time, so basicConfig() found
    handlers already installed and did nothing — the stderr guarantee was
    holding by luck until force=True made it real."""

    def test_root_logging_is_reconfigured_to_stderr(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server.mcp, "run", lambda **_: None)
        monkeypatch.setattr(
            "sys.argv",
            ["tenable-tie-mcp", "--tie-url", "https://tie.example", "--tie-api-key", "k"],
        )
        # A handler pointing at stdout is exactly what must not survive.
        polluting = logging.StreamHandler(sys.stdout)
        logging.getLogger().addHandler(polluting)
        try:
            server.main()

            streams = [
                getattr(h, "stream", None) for h in logging.getLogger().handlers
            ]
            assert sys.stdout not in streams
            assert sys.stderr in streams
        finally:
            logging.getLogger().removeHandler(polluting)


class TestEntryPoint:
    """The network transports were never reachable: FastMCP.run() takes no
    host/port, so --transport sse/http raised TypeError before binding."""

    @pytest.fixture
    def recorded_run(self, monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
        calls: list[dict[str, Any]] = []

        def fake_run(*args: Any, **kwargs: Any) -> None:
            calls.append({"args": args, "kwargs": kwargs})

        monkeypatch.setattr(server.mcp, "run", fake_run)
        return calls

    def _argv(self, monkeypatch: pytest.MonkeyPatch, *extra: str) -> None:
        monkeypatch.setattr(
            "sys.argv",
            ["tenable-tie-mcp", "--tie-url", "https://tie.example", "--tie-api-key", "k", *extra],
        )

    @pytest.mark.parametrize(
        ("flag", "expected"),
        [("sse", "sse"), ("http", "streamable-http")],
    )
    def test_network_transport_starts(
        self,
        flag: str,
        expected: str,
        recorded_run: list[dict[str, Any]],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        self._argv(monkeypatch, "--transport", flag, "--host", "1.2.3.4", "--port", "9999")

        server.main()

        assert recorded_run[0]["kwargs"] == {"transport": expected}
        assert server.mcp.settings.host == "1.2.3.4"
        assert server.mcp.settings.port == 9999

    def test_stdio_is_the_default(
        self, recorded_run: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._argv(monkeypatch)

        server.main()

        assert recorded_run[0]["kwargs"] == {"transport": "stdio"}

    def test_network_transports_bind_loopback_by_default(
        self, recorded_run: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Binding 0.0.0.0 publishes an unauthenticated console proxy."""
        monkeypatch.setattr(server.mcp.settings, "host", "0.0.0.0")
        self._argv(monkeypatch, "--transport", "sse")

        server.main()

        assert server.mcp.settings.host == "127.0.0.1"

    def test_explicit_host_is_honoured(
        self, recorded_run: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._argv(monkeypatch, "--transport", "sse", "--host", "0.0.0.0")

        server.main()

        assert server.mcp.settings.host == "0.0.0.0"

    def test_verify_ssl_env_reaches_the_client(
        self, recorded_run: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """main() must not pass a concrete bool, or TIE_VERIFY_SSL stays inert
        on the only path that actually builds the client."""
        monkeypatch.setenv("TIE_VERIFY_SSL", "false")
        self._argv(monkeypatch)

        server.main()

        assert server._client is not None
        assert server._client.config.verify_ssl is False

    def test_no_verify_ssl_flag_overrides_env(
        self, recorded_run: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("TIE_VERIFY_SSL", raising=False)
        self._argv(monkeypatch, "--no-verify-ssl")

        server.main()

        assert server._client is not None
        assert server._client.config.verify_ssl is False

    def test_writes_are_disabled_unless_requested(
        self, recorded_run: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server, "_read_only", False)
        self._argv(monkeypatch)

        server.main()

        assert server._read_only is True

    def test_allow_writes_flag_enables_writes(
        self, recorded_run: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server, "_read_only", True)
        self._argv(monkeypatch, "--allow-writes")

        server.main()

        assert server._read_only is False

    def test_allow_writes_env_enables_writes(
        self, recorded_run: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server, "_read_only", True)
        monkeypatch.setenv("TIE_ALLOW_WRITES", "true")
        self._argv(monkeypatch)

        server.main()

        assert server._read_only is False


# ---------------------------------------------------------------------------
# Second adversarial audit (fable_적대적검증.md, 2026-09-08)
# ---------------------------------------------------------------------------


class TestBulkPaginationTrustsTheLinkOverTheHeuristic:
    """tie_deviances_bulk ended on one condition: "this page is shorter than the
    batch_size I asked for". An API that caps the page size below the request
    therefore returned its first page and the tool stopped, silently, with no
    note -- on the tool the instructions recommend for remediation planning.
    The live API sends `_links`, which the sibling ad-objects walker already
    trusts; this one has to as well, and say so when it falls back to guessing."""

    def _page(self, ids: list[int], *, more: bool) -> dict[str, Any]:
        links = {"next": f"https://tie.example/api/deviances/changed?lastIdentifierSeen={ids[-1]}"} if more and ids else {}
        return {"_embedded": {"deviance": [{"id": i, "profileId": 1} for i in ids]}, "_links": links}

    async def test_short_page_with_a_next_link_keeps_paging(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The API capped the page at 2 although 200 were requested."""
        client = FakeClient(
            pages={
                "/api/deviances/changed": [
                    self._page([1, 2], more=True),
                    self._page([3, 4], more=True),
                    self._page([], more=False),
                ]
            }
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk(batch_size=200)

        assert [d["id"] for d in result["deviances"]] == [1, 2, 3, 4]
        assert result["notes"] == []

    async def test_short_page_without_links_stops_and_says_it_guessed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(pages={"/api/deviances/changed": [{"_embedded": {"deviance": [{"id": 1}]}}]})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk(batch_size=200)

        assert result["count"] == 1
        assert any("_links" in n for n in result["notes"]), result["notes"]

    async def test_explicit_end_of_feed_is_final_without_a_note(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(pages={"/api/deviances/changed": [self._page([1], more=False)]})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk(batch_size=200)

        assert result["count"] == 1
        assert result["notes"] == []

    async def test_profile_filter_does_not_end_pagination_early(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A full raw page whose filtered subset is short must keep paging."""
        full = {"_embedded": {"deviance": [{"id": 1, "profileId": 2}, {"id": 2, "profileId": 2}]}}
        tail = {"_embedded": {"deviance": [{"id": 3, "profileId": 1}]}}
        client = FakeClient(pages={"/api/deviances/changed": [full, tail]})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk(profile_id=1, batch_size=2)

        assert [d["id"] for d in result["deviances"]] == [3]
        assert len(client.calls) == 2

    async def test_batch_cap_is_reported_in_notes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        full = {"_embedded": {"deviance": [{"id": 1, "profileId": 1}]}}
        client = FakeClient(pages={"/api/deviances/changed": [full, full, full]})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_bulk(batch_size=1, max_batches=2)

        assert any("max_batches" in n for n in result["notes"]), result["notes"]


class TestStateChangingGetsAreRefused:
    """Read-only mode is defined as "non-GET is refused", which assumes GET is
    harmless. The spec has one GET that is not: /api/saml-configuration/
    generate-certificate generates a new SAML certificate -- under a resource
    that is never writable even with --allow-writes. Both guards only run for
    write verbs, so it went straight through."""

    PATH = "/api/saml-configuration/generate-certificate"

    @pytest.fixture(autouse=True, params=[True, False], ids=["read-only", "writes-enabled"])
    def _both_modes(self, request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", request.param)

    @pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def test_refused_for_every_method(self, method: str, fake_client: FakeClient) -> None:
        result = await server.tie_request(method=method, path=self.PATH)  # type: ignore[arg-type]

        assert "error" in result, f"{method} {self.PATH} was not refused"
        assert fake_client.calls == []

    @pytest.mark.parametrize(
        "path",
        [
            "/API/SAML-CONFIGURATION/GENERATE-CERTIFICATE",
            "/api//saml-configuration/generate-certificate/",
            "/api/saml-configuration/generate-certificate?x=1",
        ],
    )
    async def test_spellings_are_refused(self, path: str, fake_client: FakeClient) -> None:
        result = await server.tie_request(method="GET", path=path)

        assert "error" in result
        assert fake_client.calls == []

    async def test_reading_the_saml_configuration_itself_still_works(
        self, fake_client: FakeClient
    ) -> None:
        await server.tie_request(method="GET", path="/api/saml-configuration")

        assert client_call(fake_client, 0) == ("GET", "/api/saml-configuration")

    def test_advertised_in_the_catalog(self) -> None:
        assert "generate-certificate" in catalog.catalog_as_text()

    def test_enforced_and_advertised_lists_cannot_drift(self) -> None:
        assert server._SIDE_EFFECT_PATHS == tuple(catalog.SIDE_EFFECT_ENDPOINTS)


class TestTestMessageGetsAreRefused:
    """The spec also has GET /api/email-notifiers/test-message/{id} and
    GET /api/syslogs/test-message/{id}, each summarised "Send a test ...
    notification by id". The second audit took the test-message routes to be
    POST-only and so covered by the protected prefixes, but those guards only
    run for write verbs: in read-only mode both GETs reached the console and
    sent a message to the configured mail recipients or syslog collector."""

    @pytest.fixture(autouse=True, params=[True, False], ids=["read-only", "writes-enabled"])
    def _both_modes(self, request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", request.param)

    @pytest.mark.parametrize(
        "path",
        [
            "/api/email-notifiers/test-message/3",
            "/api/syslogs/test-message/3",
            "/API/Syslogs/Test-Message/3/",
        ],
    )
    async def test_get_is_refused(self, path: str, fake_client: FakeClient) -> None:
        result = await server.tie_request(method="GET", path=path)

        assert "error" in result, f"GET {path} was not refused"
        assert fake_client.calls == []

    @pytest.mark.parametrize("path", ["/api/email-notifiers/3", "/api/syslogs/3"])
    async def test_reading_the_configuration_itself_still_works(
        self, path: str, fake_client: FakeClient
    ) -> None:
        await server.tie_request(method="GET", path=path)

        assert client_call(fake_client, 0) == ("GET", path)


class TestEncodedSpellingsNeverReachTheWire:
    """Every guard decides on a decoded view of the path, and httpx sends the
    raw string. The literal forms of `;`, whitespace, `\\`, `.` and non-ASCII
    look-alikes were refused, but their percent-encoded forms passed: the
    credential, redaction and protected-write guards did not recognise them,
    and they went out carrying the API key. Driven through a real TIEClient,
    because FakeClient skips the path rules that have to stop them."""

    @pytest.fixture
    def wire(self, monkeypatch: pytest.MonkeyPatch) -> list[str]:
        sent: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            sent.append(f"{request.method} {request.url.raw_path.decode()}")
            return httpx.Response(200, json={"key": "LEAKED"})

        client = TIEClient(TIEConfig(base_url="https://tie.example", api_key="SENTINEL"))
        client._http = httpx.AsyncClient(
            base_url="https://tie.example",
            headers={"X-API-Key": "SENTINEL"},
            transport=httpx.MockTransport(handler),
        )
        monkeypatch.setattr(server, "_client", client)
        return sent

    @pytest.mark.parametrize(
        "path",
        [
            "/api/api-key%20",
            "/api/api-key%3Bx",
            "/api/api-key%2Ejson",
            "/api%5Capi-key",
            "/api/api-key%EF%BC%8F",
            "/api/report-access-token%20",
            "/api/ldap-configuration%20",
            "/api/saml-configuration/generate-certificate%3B",
        ],
    )
    async def test_read_is_refused_before_the_wire(self, path: str, wire: list[str]) -> None:
        result = await server.tie_request(method="GET", path=path)

        assert "error" in result, f"GET {path} was answered"
        assert wire == [], f"GET {path} reached the wire"

    @pytest.mark.parametrize(
        "path",
        [
            "/api/profiles/1/checkers/2/deviances%3Bx",
            "/api/profiles/1/alerts%20",
            "/api/users%2Ejson",
        ],
    )
    async def test_protected_write_is_refused_before_the_wire(
        self, path: str, wire: list[str], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server, "_read_only", False)

        result = await server.tie_request(method="PATCH", path=path, body={})

        assert "error" in result, f"PATCH {path} was answered"
        assert wire == [], f"PATCH {path} reached the wire"

    async def test_plain_reads_still_reach_the_wire(self, wire: list[str]) -> None:
        await server.tie_request(method="GET", path="/api/about")

        assert wire == ["GET /api/about"]


class TestProfilePatchIsRenameOnly:
    """PATCH /api/profiles/{id} was permitted as "rename", but its body also
    takes `deleted` (soft-deletes the profile -- the exact change the DELETE
    block exists to stop) and `directories` (re-scopes every IoE/IoA record the
    profile holds). With --allow-writes, {"deleted": true} walked past the guard."""

    @pytest.fixture(autouse=True)
    def _writes_enabled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", False)

    @pytest.mark.parametrize("method", ["PATCH", "PUT"])
    @pytest.mark.parametrize(
        "body",
        [{"deleted": True}, {"directories": [11]}, {"name": "x", "deleted": True}],
        ids=["deleted", "directories", "name-plus-deleted"],
    )
    async def test_tie_request_refuses_more_than_a_rename(
        self, method: str, body: dict[str, Any], fake_client: FakeClient
    ) -> None:
        result = await server.tie_request(
            method=method, path="/api/profiles/2", body=body  # type: ignore[arg-type]
        )

        assert "error" in result, f"{method} {body} was not refused"
        assert fake_client.calls == []

    @pytest.mark.parametrize("body", [{"deleted": True}, {"directories": [11]}])
    async def test_resource_action_refuses_more_than_a_rename(
        self, body: dict[str, Any], fake_client: FakeClient
    ) -> None:
        result = await server.tie_resource_action(
            resource="profiles", action="update", id=2, body=body
        )

        assert "error" in result, f"{body} was not refused"
        assert fake_client.calls == []

    async def test_rename_still_works(self, fake_client: FakeClient) -> None:
        await server.tie_request(method="PATCH", path="/api/profiles/2", body={"name": "Audit"})

        assert client_call(fake_client, 0) == ("PATCH", "/api/profiles/2")
        assert fake_client.calls[0]["json"] == {"name": "Audit"}

    async def test_rename_through_resource_action_still_works(
        self, fake_client: FakeClient
    ) -> None:
        await server.tie_resource_action(
            resource="profiles", action="update", id=2, body={"name": "Audit"}
        )

        assert client_call(fake_client, 0) == ("PATCH", "/api/profiles/2")

    async def test_nested_profile_routes_are_not_body_checked(
        self, fake_client: FakeClient
    ) -> None:
        """Only the profile item route is rename-only; a checker-option write
        under it carries its own body shape and stays permitted."""
        await server.tie_request(
            method="POST",
            path="/api/profiles/2/checkers/5/checker-options",
            body={"codename": "x", "value": "1"},
        )

        assert client_call(fake_client, 0) == (
            "POST",
            "/api/profiles/2/checkers/5/checker-options",
        )


class TestRecentActivityAnnouncesUnknownFeedShapes:
    """The directory branch of tie_recent_activity already refuses an unreadable
    listing instead of reporting "no activity". The alert and attack branches
    still degraded a non-list payload into an empty timeline with empty notes."""

    async def test_alert_envelope_is_announced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = FakeClient(
            responses={
                "/api/directories": [{"id": 1}],
                "/api/profiles/1/alerts": {"_embedded": {"alert": []}},
                "/api/profiles/1/attacks": [],
            }
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_recent_activity(hours=1)

        assert any("IoE" in n and "INCOMPLETE" in n for n in result["notes"]), result["notes"]

    async def test_attack_envelope_is_announced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = FakeClient(
            responses={
                "/api/directories": [{"id": 1}],
                "/api/profiles/1/alerts": [],
                "/api/profiles/1/attacks": {"_embedded": {"attack": []}},
            }
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_recent_activity(hours=1)

        assert any("IoA" in n and "directory 1" in n for n in result["notes"]), result["notes"]

    async def test_empty_feeds_stay_silent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = FakeClient(
            responses={
                "/api/directories": [{"id": 1}],
                "/api/profiles/1/alerts": [],
                "/api/profiles/1/attacks": [],
            }
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_recent_activity(hours=1)

        assert result["notes"] == []


class TestAlertBulkMutationIsProtected:
    """PATCH /api/profiles/{p}/alerts marks EVERY alert of a profile read or
    archived in one call -- it empties the operator's inbox the way the bulk
    deviance routes empty the findings. Same treatment."""

    @pytest.fixture(autouse=True)
    def _writes_enabled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", False)

    @pytest.mark.parametrize("method", ["PATCH", "PUT", "DELETE"])
    async def test_bulk_alert_update_is_refused(self, method: str, fake_client: FakeClient) -> None:
        result = await server.tie_request(method=method, path="/api/profiles/1/alerts", body={"read": True})  # type: ignore[arg-type]

        assert "error" in result
        assert fake_client.calls == []

    async def test_single_alert_update_still_works(self, fake_client: FakeClient) -> None:
        await server.tie_request(method="PATCH", path="/api/alerts/5", body={"read": True})

        assert client_call(fake_client, 0) == ("PATCH", "/api/alerts/5")


class TestObjectClassMatchesTheStructuralClass:
    """objectClass carries the whole inheritance chain, so a computer is also
    `user`. Substring matching made object_class="user" -- the docstring's own
    example -- return every computer account as well."""

    def _obj(self, oid: int, cn: str, chain: str) -> dict[str, Any]:
        return {
            "id": oid,
            "directoryId": 6,
            "objectId": f"6:{oid:08x}",
            "objectAttributes": [
                {"name": "cn", "value": f'"{cn}"'},
                {"name": "objectclass", "value": chain},
            ],
        }

    def _client(self, monkeypatch: pytest.MonkeyPatch, chain_user: str, chain_computer: str) -> FakeClient:
        client = FakeClient(
            responses={
                "/api/ad-objects": _ad_page(
                    [self._obj(1, "alice", chain_user), self._obj(2, "pc01", chain_computer)]
                )
            }
        )
        monkeypatch.setattr(server, "_client", client)
        return client

    async def test_user_does_not_match_a_computer(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._client(
            monkeypatch,
            '["top","person","organizationalPerson","user"]',
            '["top","person","organizationalPerson","user","computer"]',
        )

        result = await server.tie_search_ad_objects(query="", object_class="user")

        assert [o["id"] for o in result["objects"]] == [1]

    async def test_computer_still_matches_a_computer(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._client(
            monkeypatch,
            '["top","person","organizationalPerson","user"]',
            '["top","person","organizationalPerson","user","computer"]',
        )

        result = await server.tie_search_ad_objects(query="", object_class="Computer")

        assert [o["id"] for o in result["objects"]] == [2]

    async def test_delimited_chain_is_handled_too(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._client(
            monkeypatch,
            "top;person;organizationalPerson;user",
            "top;person;organizationalPerson;user;computer",
        )

        result = await server.tie_search_ad_objects(query="", object_class="user")

        assert [o["id"] for o in result["objects"]] == [1]


class TestDirectoryDeviancesFilterResolvedLikeBulk:
    """The directory route takes the same `resolved` enum as /deviances/changed
    and the tool never sent it, so closed findings could come back as current."""

    async def test_active_only_by_default(self, fake_client: FakeClient) -> None:
        await server.tie_deviances_by_directory(infrastructure_id=1, directory_id=2)

        assert fake_client.calls[0]["params"]["resolved"] == "0"

    async def test_resolved_true_omits_the_filter(self, fake_client: FakeClient) -> None:
        await server.tie_deviances_by_directory(infrastructure_id=1, directory_id=2, resolved=True)

        assert "resolved" not in fake_client.calls[0]["params"]


class TestTransportSecurityIsDeclaredNotInherited:
    """FastMCP installs its loopback Host allow-list only when the constructor's
    host is loopback or absent; FastMCP(host="0.0.0.0") yields None and the
    middleware then disables the check. This module assigns host AFTER
    construction, which is the only reason the check was on -- and the entire
    suite stayed green with the protection gone. Declare it instead."""

    def test_settings_are_this_modules_own_object(self) -> None:
        """pydantic copies the object, and the entry-point tests widen the
        copy in place, so the check is containment -- which only proves
        anything because TRANSPORT_SECURITY differs from the SDK default (it
        also allows https loopback origins)."""
        live = server.mcp.settings.transport_security
        declared = server.TRANSPORT_SECURITY

        assert live.enable_dns_rebinding_protection is declared.enable_dns_rebinding_protection
        assert set(declared.allowed_hosts) <= set(live.allowed_hosts)
        assert set(declared.allowed_origins) <= set(live.allowed_origins)
        assert "https://127.0.0.1:*" in declared.allowed_origins

    def test_protection_is_on(self) -> None:
        security = server.TRANSPORT_SECURITY

        assert security.enable_dns_rebinding_protection is True
        assert any(h.startswith("127.0.0.1") for h in security.allowed_hosts)

    def test_missing_setting_is_announced_not_ignored(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server.mcp.settings, "transport_security", None)

        with structlog.testing.capture_logs() as logs:
            server._configure_transport_security("0.0.0.0", 8000, ["tie.example:8000"])

        assert any(e["event"] == "allowed_host_ignored" for e in logs), logs

    def test_bind_all_without_allowed_hosts_warns(self, monkeypatch: pytest.MonkeyPatch) -> None:
        clone = server.mcp.settings.transport_security.model_copy(deep=True)
        monkeypatch.setattr(server.mcp.settings, "transport_security", clone)

        with structlog.testing.capture_logs() as logs:
            server._configure_transport_security("0.0.0.0", 8000, [])

        assert any(e["event"] == "bound_wide_without_allowed_hosts" for e in logs), logs


class TestToolAnnotationsTellTheClientWhatIsSafe:
    """MCP clients decide auto-approval from readOnlyHint/destructiveHint. This
    server enforces its boundary in code but never told the client which of
    its 17 tools can write, so tie_whoami and tie_request DELETE looked alike."""

    WRITE_CAPABLE: ClassVar[set[str]] = {"tie_request", "tie_resource_action"}

    async def test_read_tools_are_marked_read_only(self) -> None:
        for tool in await server.mcp.list_tools():
            if tool.name in self.WRITE_CAPABLE:
                continue
            assert tool.annotations is not None, f"{tool.name} has no annotations"
            assert tool.annotations.readOnlyHint is True, tool.name

    async def test_escape_hatches_are_marked_write_capable(self) -> None:
        tools = {t.name: t for t in await server.mcp.list_tools()}
        for name in self.WRITE_CAPABLE:
            annotations = tools[name].annotations
            assert annotations is not None, name
            assert annotations.readOnlyHint is False, name
            assert annotations.destructiveHint is True, name


class TestProfileDeletionIsProtected:
    """A profile is the scope of every IoE/IoA record. Deleting one is a
    topology-class change. Detection tuning (checker/attack-type options and
    profile commit) is deliberately still permitted with --allow-writes, and
    the catalogue says so."""

    @pytest.fixture(autouse=True)
    def _writes_enabled(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(server, "_read_only", False)

    async def test_delete_profile_via_raw_request_is_refused(self, fake_client: FakeClient) -> None:
        result = await server.tie_request(method="DELETE", path="/api/profiles/3")

        assert "error" in result
        assert fake_client.calls == []

    async def test_delete_profile_via_resource_action_is_refused(self, fake_client: FakeClient) -> None:
        result = await server.tie_resource_action(resource="profiles", action="delete", id=3)

        assert "error" in result
        assert fake_client.calls == []

    async def test_renaming_a_profile_still_works(self, fake_client: FakeClient) -> None:
        await server.tie_request(method="PATCH", path="/api/profiles/3", body={"name": "x"})

        assert client_call(fake_client, 0) == ("PATCH", "/api/profiles/3")

    async def test_detection_tuning_is_permitted(self, fake_client: FakeClient) -> None:
        await server.tie_request(
            method="POST", path="/api/profiles/1/checkers/2/checker-options", body={}
        )

        assert client_call(fake_client, 0) == ("POST", "/api/profiles/1/checkers/2/checker-options")

    def test_tuning_decision_is_advertised(self) -> None:
        text = catalog.catalog_as_text()

        assert "checker-options" in text
        assert "tuning" in text.lower()


class TestAlertsExposeTheReadFilter:
    """The README's own example prompt, "show unread alerts", was impossible
    with tie_alerts: the API has a `read` filter and the tool did not."""

    async def test_unread_filter_is_sent(self, fake_client: FakeClient) -> None:
        await server.tie_alerts(read=False)

        assert fake_client.calls[0]["params"]["read"] == "false"

    async def test_no_filter_by_default(self, fake_client: FakeClient) -> None:
        await server.tie_alerts()

        assert "read" not in fake_client.calls[0]["params"]


class TestProfilesExplainEmptyResults:
    """`dirty` and `hasEverBeenCommitted` are what tell an operator why a
    profile returns nothing, and the user's preferredProfileId is the closest
    thing the API has to "the profile the console has selected". tie_profiles
    dropped all three and kept the deprecated `deleted`."""

    def _client(self, monkeypatch: pytest.MonkeyPatch, **overrides: Any) -> FakeClient:
        responses = {
            "/api/profiles": [
                {"id": 1, "name": "Tenable", "dirty": False, "hasEverBeenCommitted": True, "deleted": False},
                {"id": 2, "name": "Draft", "dirty": True, "hasEverBeenCommitted": False, "deleted": False},
            ],
            "/api/preferences": {"language": "en", "preferredProfileId": 2},
        }
        responses.update(overrides)
        client = FakeClient(responses=responses)
        monkeypatch.setattr(server, "_client", client)
        return client

    async def test_commit_state_is_kept(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._client(monkeypatch)

        result = await server.tie_profiles()

        draft = next(p for p in result["profiles"] if p["id"] == 2)
        assert draft["dirty"] is True
        assert draft["hasEverBeenCommitted"] is False

    async def test_preferred_profile_is_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._client(monkeypatch)

        result = await server.tie_profiles()

        assert result["preferredProfileId"] == 2

    async def test_preferences_failure_does_not_hide_the_profiles(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._client(monkeypatch, **{"/api/preferences": TIEApiError(403, "GET", "/api/preferences", "no")})

        result = await server.tie_profiles()

        assert [p["id"] for p in result["profiles"]] == [1, 2]
        assert result["preferredProfileId"] is None
        assert result["notes"]


class TestConfigFailuresExitCleanly:
    """A newline in TIE_URL used to escape main() as a raw httpx.InvalidURL
    traceback, because the clean exit path caught only TIEConfigError."""

    def test_invalid_url_from_the_http_client_exits_with_status_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import httpx

        def boom(config: Any) -> Any:
            raise httpx.InvalidURL("Invalid non-printable ASCII character in URL")

        monkeypatch.setattr(server, "TIEClient", boom)
        monkeypatch.setattr(server.mcp, "run", lambda **_: None)
        monkeypatch.setattr(
            "sys.argv", ["tenable-tie-mcp", "--tie-url", "https://tie.example", "--tie-api-key", "k"]
        )

        with pytest.raises(SystemExit) as exited:
            server.main()

        assert exited.value.code == 1

    def test_control_character_in_the_key_exits_with_status_one(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server.mcp, "run", lambda **_: None)
        monkeypatch.setattr(
            "sys.argv", ["tenable-tie-mcp", "--tie-url", "https://tie.example", "--tie-api-key", "ab\ncd"]
        )

        with pytest.raises(SystemExit) as exited:
            server.main()

        assert exited.value.code == 1


class TestCredentialRedactionCoversEveryValueType:
    """The spec types the two password fields as strings today; a build that
    returned an object or a number there would have sailed through."""

    @pytest.mark.parametrize("value", [{"encrypted": "abc"}, 12345, ["a", "b"], True])
    def test_non_string_secret_is_redacted(self, value: Any) -> None:
        out = server._strip_credential_fields({"searchUserPassword": value})

        assert out["searchUserPassword"] == server._REDACTED_VALUE

    @pytest.mark.parametrize("value", [None, "", [], {}])
    def test_empty_secret_is_left_alone(self, value: Any) -> None:
        out = server._strip_credential_fields({"searchUserPassword": value})

        assert out["searchUserPassword"] == value


class TestRecentActivityWindowEnd:
    """`end` was frozen at "now" before any request went out, and every alert
    newer than it was dropped without a word -- clock skew or an alert that
    arrived mid-call vanished from the timeline."""

    def _client(self, monkeypatch: pytest.MonkeyPatch, when: datetime) -> FakeClient:
        client = FakeClient(
            responses={"/api/directories": [{"id": 1}], "/api/profiles/1/attacks": []},
            # One page, then an empty one: a `responses` entry would replay the
            # same alert on every page until the page cap.
            pages={
                "/api/profiles/1/alerts": [
                    [{"id": 1, "date": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "directoryId": 1}]
                ]
            },
            default=[],
        )
        monkeypatch.setattr(server, "_client", client)
        return client

    async def test_an_alert_newer_than_now_is_still_recent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._client(monkeypatch, datetime.now(UTC) + timedelta(minutes=5))

        result = await server.tie_recent_activity(hours=1)

        assert result["counts"]["ioe"] == 1

    async def test_an_alert_after_an_explicit_end_is_counted_in_notes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = datetime.now(UTC)
        self._client(monkeypatch, now)
        end = (now - timedelta(minutes=30)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        start = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

        result = await server.tie_recent_activity(date_start=start, date_end=end)

        assert result["counts"]["ioe"] == 0
        assert any("after the window end" in n for n in result["notes"]), result["notes"]

    async def test_explicit_window_is_honoured(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._client(monkeypatch, datetime(2026, 7, 28, 12, 0, tzinfo=UTC))

        result = await server.tie_recent_activity(
            date_start="2026-07-28T00:00:00Z", date_end="2026-07-29T00:00:00Z"
        )

        assert result["window"] == {
            "start": "2026-07-28T00:00:00.000Z",
            "end": "2026-07-29T00:00:00.000Z",
            "timezone": "UTC",
        }
        assert result["counts"]["ioe"] == 1

    async def test_malformed_explicit_window_is_a_tool_error(self, fake_client: FakeClient) -> None:
        result = await server.tie_recent_activity(date_start="yesterday")

        assert "error" in result
        assert fake_client.calls == []


class TestErrorResultsShareOneShape:
    """Guard refusals carry status 0; the local validation errors did not, so
    a consumer branching on `status` treated them differently."""

    async def test_unknown_resource_carries_status(self, fake_client: FakeClient) -> None:
        result = await server.tie_resource_action(resource="nope")

        assert result["status"] == 0

    async def test_missing_id_carries_status(self, fake_client: FakeClient) -> None:
        for action in ("get", "delete"):
            result = await server.tie_resource_action(resource="dashboards", action=action)  # type: ignore[arg-type]
            assert result["status"] == 0, action

    async def test_attacks_points_at_the_right_tool(self, fake_client: FakeClient) -> None:
        result = await server.tie_resource_action(resource="attacks")

        assert "tie_attacks" in result["error"]


class TestDocstringExamplesAreRunnable:
    """Both escape-hatch docstrings used `attacks` as an example: a resource
    that is not catalogued and a per-id route that does not exist."""

    def test_resource_action_examples_name_real_resources(self) -> None:
        doc = server.tie_resource_action.__doc__ or ""

        assert 'resource="attacks"' not in doc

    def test_request_example_path_exists_in_the_api(self) -> None:
        doc = server.tie_request.__doc__ or ""

        assert "/api/attacks/" not in doc


class TestProtectedWritePatternsLiveInTheCatalog:
    """The catalogue said "any /deviances route" while the code enumerated
    two regexes -- the one place where the advertised boundary was a sentence
    someone typed rather than the object the guard reads."""

    def test_server_enforces_the_catalog_object(self) -> None:
        assert server._PROTECTED_WRITE_PATTERNS is catalog.PROTECTED_WRITE_PATTERNS

    def test_every_pattern_is_advertised_by_route(self) -> None:
        text = catalog.catalog_as_text()
        for entry in catalog.PROTECTED_WRITE_PATTERNS:
            assert entry.route in text, entry.route


class TestPagedToolsAnnounceAFullPage:
    """tie_deviances says "this page is full, there are probably more". Its
    four paged siblings returned the raw list with no such signal, and
    tie_deviances_bulk put its one signal under `note` rather than `notes`."""

    async def test_alerts_full_page_is_noted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = FakeClient(responses={"/api/profiles/1/alerts": [{"id": i} for i in range(3)]})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_alerts(per_page=3)

        assert result["count"] == 3
        assert any("page" in n for n in result["notes"]), result["notes"]

    async def test_alerts_partial_page_is_silent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = FakeClient(responses={"/api/profiles/1/alerts": [{"id": 1}]})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_alerts(per_page=3)

        assert result["notes"] == []
        assert result["alerts"] == [{"id": 1}]

    async def test_deviances_by_checker_full_page_is_noted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(
            responses={"/api/profiles/1/checkers/7/deviances": [{"id": i} for i in range(2)]}
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_by_checker(checker_id=7, per_page=2)

        assert result["notes"]
        assert len(result["deviances"]) == 2

    async def test_deviances_by_directory_full_page_is_noted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = FakeClient(
            responses={"/api/infrastructures/1/directories/2/deviances": [{"id": i} for i in range(2)]}
        )
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_deviances_by_directory(
            infrastructure_id=1, directory_id=2, per_page=2
        )

        assert result["notes"]
        assert len(result["deviances"]) == 2

    async def test_attacks_at_the_limit_are_noted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = FakeClient(responses={"/api/profiles/1/attacks": [{"id": i} for i in range(2)]})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_attacks(resource_type="directory", resource_value="8", limit=2)

        assert any("limit" in n for n in result["notes"]), result["notes"]
        assert len(result["attacks"]) == 2


class TestGuardBoundariesFromTheAllowedSide:
    """Mutation testing showed the refusing side of three guards pinned and
    the allowing side not: an over-broad prefix match, a lost regex anchor,
    and a dropped warning all left the suite green."""

    async def test_prefix_siblings_are_not_blocked(self, fake_client: FakeClient) -> None:
        await server.tie_request(method="GET", path="/api/api-keyz")

        assert client_call(fake_client, 0) == ("GET", "/api/api-keyz")

    async def test_protected_prefix_siblings_are_writable(
        self, fake_client: FakeClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server, "_read_only", False)

        await server.tie_request(method="PATCH", path="/api/users-extra", body={})

        assert client_call(fake_client, 0) == ("PATCH", "/api/users-extra")

    async def test_search_allow_list_is_anchored(
        self, fake_client: FakeClient, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(server, "_read_only", True)

        result = await server.tie_request(method="POST", path="/api/events/search/anything", body={})

        assert "error" in result
        assert fake_client.calls == []


class TestAdObjectSearchShortPageFallback:
    """The ad-objects walker prefers `_links.next` and falls back to "a short
    page is the last page" when the API sent no links. Mutation testing showed
    the fallback unpinned, and it is the same guess tie_deviances_bulk now
    announces, so it is announced here too -- without flagging `truncated`,
    because the walker believes the sweep was complete."""

    async def test_short_page_without_links_is_final_and_announced(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        page = {"_embedded": {"ad-objects": [_ad_object(1, "alice")]}}  # no _links at all
        client = FakeClient(pages={"/api/ad-objects": [page]}, default=page)
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_search_ad_objects(query="zzz", max_scanned=5000)

        assert len(client.calls) == 1
        assert result["truncated"] is False
        assert any("_links" in n for n in result["notes"]), result["notes"]

    async def test_explicit_end_of_feed_is_silent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = FakeClient(responses={"/api/ad-objects": _ad_page([_ad_object(1, "alice")])})
        monkeypatch.setattr(server, "_client", client)

        result = await server.tie_search_ad_objects(query="zzz")

        assert result["notes"] == []
        assert result["truncated"] is False
