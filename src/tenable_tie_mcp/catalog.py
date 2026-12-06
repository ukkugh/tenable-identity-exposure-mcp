"""Resource catalog for the Tenable Identity Exposure API.

Paths here were verified against a live TIE instance (v3.120.1 SaaS).
Flat resources support generic CRUD via `tie_resource_action`.
Nested resources (deviances, attacks, alerts lists, scores, widgets) live
under parent paths and are exposed through dedicated tools in server.py.
"""

from __future__ import annotations

import re
from typing import NamedTuple

_R = frozenset({"GET"})
_RW = frozenset({"GET", "PATCH", "DELETE"})
_RC = frozenset({"GET", "POST"})
_RP = frozenset({"GET", "PATCH"})
_NONE: frozenset[str] = frozenset()


class TIEResource(NamedTuple):
    """A flat resource and the methods it actually serves.

    `collection` applies to the base path, `item` to `<path>/{id}`. An empty
    `item` means there is no per-id route at all — asking for one used to
    produce a confident 404 instead of a local refusal.
    """

    path: str
    collection: frozenset[str]
    item: frozenset[str]
    description: str

    @property
    def supports_id(self) -> bool:
        return bool(self.item)


# Method sets come from Tenable's published OpenAPI spec and were spot-checked
# with GET against a live TIE v3.120.1 SaaS tenant. Notably: /api/ad-objects/{id}
# and /api/attack-types/{id} do not exist, and /api/directories/{id} serves GET
# only -- directory writes go through /api/infrastructures/{infraId}/directories/{id}.
TIE_RESOURCES: dict[str, TIEResource] = {
    "about":                TIEResource("/api/about",                 _R,    _NONE, "Product version and build info"),
    "ad-objects":           TIEResource("/api/ad-objects",            _R,    _NONE, "AD objects; whole-collection dump, no per-id route -- use tie_search_ad_objects"),
    "application-settings": TIEResource("/api/application-settings",  _RP,   _NONE, "Global application settings"),
    "attack-type-configuration": TIEResource("/api/attack-type-configuration", _RP, _NONE, "Attack type configuration"),
    "attack-types":         TIEResource("/api/attack-types",          _R,    _NONE, "Attack (IoA) type definitions; no per-id route"),
    "categories":           TIEResource("/api/categories",            _R,    _R,    "Indicator of Exposure (IoE) categories"),
    "checkers":             TIEResource("/api/checkers",              _R,    _R,    "IoE checker definitions"),
    "cloud-statistics":     TIEResource("/api/cloud-statistics",      _R,    _NONE, "Cloud deployment statistics"),
    "dashboards":           TIEResource("/api/dashboards",            _RC,   _RW,   "Dashboard definitions"),
    "directories":          TIEResource("/api/directories",           _RC,   _R,    "Monitored AD directories; per-id is read-only"),
    "email-notifiers":      TIEResource("/api/email-notifiers",       _RC,   _RW,   "Email notification configurations"),
    "infrastructures":      TIEResource("/api/infrastructures",       _RC,   _RW,   "Monitored AD forests / infrastructures"),
    "ldap-configuration":   TIEResource("/api/ldap-configuration",    _RP,   _NONE, "LDAP bind configuration"),
    "license":              TIEResource("/api/license",               _RC,   _NONE, "License information"),
    "lockout-policy":       TIEResource("/api/lockout-policy",        _RP,   _NONE, "Account lockout policy"),
    "preferences":          TIEResource("/api/preferences",           _RP,   _NONE, "Current user preferences"),
    "profiles":             TIEResource("/api/profiles",              _RC,   _RW,   "Security profiles (scope for IoE/IoA data)"),
    "reasons":              TIEResource("/api/reasons",               _R,    _R,    "Deviance closure reasons"),
    "roles":                TIEResource("/api/roles",                 _RC,   _RW,   "Console user roles and permissions"),
    "saml-configuration":   TIEResource("/api/saml-configuration",    _RP,   _NONE, "SAML SSO configuration"),
    "syslogs":              TIEResource("/api/syslogs",               _RC,   _RW,   "Syslog forwarding configurations"),
    "users":                TIEResource("/api/users",                 _RC,   _RW,   "Console user accounts"),
}

# Nested resources exposed via dedicated tools. Documented here for discovery.
NESTED_ENDPOINTS: dict[str, str] = {
    "attacks":             "GET  /api/profiles/{profileId}/attacks   (requires resourceType + resourceValue)  -> use tie_attacks",
    "deviances (checker)": "POST /api/profiles/{profileId}/checkers/{checkerId}/deviances                     -> use tie_deviances_by_checker",
    "deviances (dir)":     "GET  /api/infrastructures/{infraId}/directories/{dirId}/deviances                 -> use tie_deviances_by_directory",
    "deviances (changed)": "GET  /api/deviances/changed   (bulk cursor-paginated stream)                      -> use tie_deviances_bulk",
    "alerts (list)":       "GET  /api/profiles/{profileId}/alerts                                             -> use tie_alerts",
    "alerts (single)":     "GET/PATCH /api/alerts/{id}                                                        -> use tie_request",
    "scores":              "GET  /api/profiles/{profileId}/scores                                             -> use tie_scores",
    "topology":            "GET  /api/profiles/{profileId}/topology  (AD trusts / relationships)             -> use tie_topology",
    "events (search)":     "POST /api/events/search  (needs profileId, directoryIds, dateStart/End)          -> use tie_search_events",
    "whoami":              "GET  /api/users/whoami   (current user + permissions)                            -> use tie_whoami",
    "widgets":             "GET/POST/PATCH/DELETE /api/dashboards/{dashboardId}/widgets[/{id}]               -> use tie_request",
    "checker-options":     "GET/POST /api/profiles/{profileId}/checkers/{checkerId}/checker-options          -> use tie_request",
    "attack-type-options": "GET/POST /api/profiles/{profileId}/attack-types/{attackTypeId}/attack-type-options -> use tie_request",
    "reasons (checker)":   "GET  /api/profiles/{profileId}/checkers/{checkerId}/reasons                       -> use tie_request",
    "ad-objects (search)": "POST /api/profiles/{profileId}/checkers/{checkerId}/ad-objects/search             -> use tie_request",
}

# Catalogued resources that are never writable, whatever --allow-writes says:
# these reconfigure authentication, access control, alert/log forwarding, or the
# monitored AD topology itself. Enforced in server.py; declared here so
# catalog_as_text() can mark them, because advertising "GET,PATCH" for a
# resource whose PATCH is unconditionally refused invites exactly the retry loop
# BLOCKED_ENDPOINTS exists to prevent.
PROTECTED_RESOURCES: frozenset[str] = frozenset(
    {
        "users",
        "roles",
        "saml-configuration",
        "ldap-configuration",
        "syslogs",
        "email-notifiers",
        "lockout-policy",
        "application-settings",
        "attack-type-configuration",
        "license",
        "infrastructures",
        "directories",
    }
)

# Write-protected paths that are not catalogued resources. /api/login accepts a
# username and password pair, which with --allow-writes made this server a
# credential-testing oracle for the console it is supposed to be reading.
PROTECTED_EXTRA_PATHS: tuple[str, ...] = (
    "/api/login",
    "/api/logout",
    "/api/relays",
)

# Endpoints this server refuses for every method, credential-bearing ones
# included. Advertised here so the model is told once, instead of discovering
# the boundary one refusal at a time and retrying around it.
BLOCKED_ENDPOINTS: dict[str, str] = {
    "/api/api-key": "returns the console API key this server authenticates with",
    "/api/report-access-token": "returns the embedded-report access token",
    "/api/relays/linking-key": "returns the relay enrolment secret",
}

# Endpoints whose GET changes state. Read-only mode is defined as "non-GET is
# refused", which assumes GET is harmless; the spec has three routes that are
# not. Each sits under a resource that is never writable even with
# --allow-writes, so the write guards would refuse a PATCH there while waving
# through the GET that acts. Refused for every method, like BLOCKED_ENDPOINTS.
#
# The test-message routes have a POST form too, which the protected prefixes
# already refused; the GET /{id} form ("Send a test ... notification by id")
# was missed because it is a GET.
SIDE_EFFECT_ENDPOINTS: dict[str, str] = {
    "/api/saml-configuration/generate-certificate": (
        "a GET that generates a new SAML certificate; it can break console SSO"
    ),
    "/api/email-notifiers/test-message": (
        "a GET that sends a test email to a notifier's configured recipients"
    ),
    "/api/syslogs/test-message": (
        "a GET that sends a test message to a syslog collector"
    ),
}


class ProtectedWrite(NamedTuple):
    """A write-protected route whose shape is parameterised, so no prefix can
    express it. `route` is the human form shown in the catalogue; `pattern`
    matches the canonicalised path; only `methods` are refused, because POST on
    two of these paths is a search that has to stay available.

    `allowed_body_keys`, when set, narrows the refusal to bodies that carry any
    other key: the write is permitted only while it changes nothing but those
    fields. An allow-list, so a field the API adds later is refused, not
    silently writable."""

    methods: frozenset[str]
    route: str
    pattern: re.Pattern[str]
    allowed_body_keys: frozenset[str] | None = None


_MUTATING = frozenset({"PATCH", "PUT", "DELETE"})

# Enforced in server.py; declared here so catalog_as_text() lists exactly what
# the guard reads, instead of a sentence that has to be kept in step by hand.
#
# Deviance records ARE the findings: the two deviance routes close every
# deviance for a checker or an AD object in one call. The per-profile alerts
# route marks every alert read or archived in one call, emptying the operator's
# inbox the same way. A profile is the scope of every IoE/IoA record, so
# deleting one is a topology-class change; renaming it is not. PATCH on the
# profile is therefore rename-only: its body also accepts `deleted`, which
# soft-deletes the profile (DELETE by another verb), and `directories`, which
# re-scopes every record the profile holds.
PROTECTED_WRITE_PATTERNS: tuple[ProtectedWrite, ...] = (
    ProtectedWrite(
        _MUTATING,
        "/api/profiles/{profileId}/checkers/{checkerId}/deviances",
        re.compile(r"^/api/profiles/[^/]+/checkers/[^/]+/deviances$"),
    ),
    ProtectedWrite(
        _MUTATING,
        "/api/profiles/{profileId}/checkers/{checkerId}/ad-objects/{adObjectId}/deviances",
        re.compile(r"^/api/profiles/[^/]+/checkers/[^/]+/ad-objects/[^/]+/deviances$"),
    ),
    ProtectedWrite(
        _MUTATING,
        "/api/profiles/{profileId}/alerts",
        re.compile(r"^/api/profiles/[^/]+/alerts$"),
    ),
    ProtectedWrite(
        frozenset({"DELETE"}),
        "/api/profiles/{id}",
        re.compile(r"^/api/profiles/[^/]+$"),
    ),
    ProtectedWrite(
        frozenset({"PATCH", "PUT"}),
        "/api/profiles/{id} with any body key other than `name`",
        re.compile(r"^/api/profiles/[^/]+$"),
        allowed_body_keys=frozenset({"name"}),
    ),
)

# Writes that reconfigure DETECTION rather than the console or the topology,
# and are deliberately permitted with --allow-writes. Tuning a checker's
# options is a legitimate reason to enable writes at all; the decision is
# recorded here so the model, and the reader of the catalogue, are told rather
# than left to infer it from what is not refused. Changes are staged until
# /commit is called.
PERMITTED_TUNING_WRITES: tuple[str, ...] = (
    "POST /api/profiles/{profileId}/checkers/{checkerId}/checker-options",
    "POST /api/profiles/{profileId}/attack-types/{attackTypeId}/attack-type-options",
    "POST /api/profiles/{id}/commit and /unstage",
    "PATCH /api/profiles/{id} (rename only: a body with any key but `name` is refused)",
)

# Endpoints that stay readable but whose responses carry a plaintext credential.
#
# Per Tenable's published OpenAPI spec, GET /api/ldap-configuration returns
# searchUserPassword (with searchUserDN, that is a complete AD service-account
# bind pair -- a domain credential, not merely a console one) and GET
# /api/application-settings returns smtpAccountPassword. Both are already
# write-protected, but that only ever guarded writes: reading them puts a
# credential in the transcript, which is the same thing BLOCKED_ENDPOINTS exists
# to prevent.
#
# Blocked outright rather than redacted, they would take real capability with
# them -- whether LDAP is enabled, which SMTP relay is used, the log retention
# window and default roles are all legitimate audit material. So the endpoints
# stay readable and only the credential-bearing fields are removed.
REDACTED_RESPONSE_ENDPOINTS: dict[str, str] = {
    "/api/ldap-configuration": "searchUserPassword (the AD service account's bind password)",
    "/api/application-settings": "smtpAccountPassword (the SMTP account password)",
}


def catalog_as_text() -> str:
    lines = [
        "Flat resources (use with tie_resource_action).",
        "Methods shown are what the API actually serves: collection | item(/{id}).",
        "'-' means that level has no route, so the matching action is refused locally.",
        "[RO] marks a resource this server never writes, whatever --allow-writes says:",
        "     its non-GET methods are listed because the API serves them, but they are",
        "     refused here. Do not plan a write against one.\n",
    ]
    for name, r in sorted(TIE_RESOURCES.items()):
        coll = ",".join(sorted(r.collection)) or "-"
        item = ",".join(sorted(r.item)) or "-"
        flag = "[RO] " if name in PROTECTED_RESOURCES else "     "
        lines.append(f"  {flag}{name:<22} {r.path:<32} [{coll} | {item}]  {r.description}")
    lines.append("\nNested resources (use the dedicated tools noted):\n")
    for name, doc in NESTED_ENDPOINTS.items():
        lines.append(f"  {name:<20} {doc}")
    lines.append("\nNever accessible through this server, by any method or tool:\n")
    for path, why in BLOCKED_ENDPOINTS.items():
        lines.append(f"  {path:<30} {why}")
    for path, why in SIDE_EFFECT_ENDPOINTS.items():
        lines.append(f"  {path:<30} {why}")
    lines.append("\nReadable, but returned with the credential fields stripped:\n")
    for path, what in REDACTED_RESPONSE_ENDPOINTS.items():
        lines.append(f"  {path:<30} {what}")
    lines.append("\nNever writable, in addition to the [RO] resources above:\n")
    for extra in PROTECTED_EXTRA_PATHS:
        lines.append(f"  {extra}")
    for entry in PROTECTED_WRITE_PATTERNS:
        lines.append(f"  {'/'.join(sorted(entry.methods))} {entry.route}")
    lines.append(
        "  (POST on the deviance routes is a search and stays available; the "
        "single-deviance PATCH is covered by the infrastructures block)"
    )
    lines.append(
        "\nPermitted with --allow-writes (detection tuning; staged until commit):\n"
    )
    for permitted in PERMITTED_TUNING_WRITES:
        lines.append(f"  {permitted}")
    return "\n".join(lines)
