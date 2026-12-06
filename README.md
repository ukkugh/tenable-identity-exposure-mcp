# Tenable Identity Exposure MCP Server

An [MCP](https://modelcontextprotocol.io) server exposing the **Tenable Identity Exposure** (TIE, formerly Tenable.ad) REST API as tools for LLM clients. Built on `FastMCP` from the official `mcp` SDK.

Verified end-to-end against a live TIE SaaS instance (`v3.120.1`) on
2026-07-28, at the state of commit `c78bc19`. Everything since -- the guard
hardening, the redaction, `--allowed-host`, the pagination and result-shape
changes -- is covered by the test suite and the offline OpenAPI spec only; the
items that still need a live tenant are listed in `fable_적대적검증.md` §8 of
the workspace that hosts this clone.

> ⚠️ **Disclaimer:** This is **not an officially supported Tenable project**. It was
> built with assistance from Claude — treat its output as a starting point and
> validate responses against the Tenable console before acting on them.

> **Origin:** this repository builds on
> [knethteo/tenable-identity-exposure-mcp](https://github.com/knethteo/tenable-identity-exposure-mcp)
> by Kenneth Teo, MIT-licensed. See `LICENSE` for the original copyright.

### Credentials are never stored in this repository

There is no API key here, and there never has been — `.env` is git-ignored and
absent from the history. Every user supplies their own key at runtime; see
[Configuration](#configuration). TIE API keys are **per-user**, **do not
expire**, and inherit the issuing account's console permissions, so share a
single key only if you are willing to lose per-person attribution in the TIE
audit log. Prefer one least-privilege key per person.

## Tools

| Tool | Description |
|---|---|
| `tie_catalog` | List available resources (flat + nested) — call this first |
| `tie_request` | Raw HTTP call to any endpoint (`method`, `path`, `params`, `body`) |
| `tie_resource_action` | Generic CRUD (`list`/`get`/`create`/`update`/`delete`) on flat resources |
| `tie_recent_activity` | **Unified IoE+IoA timeline for the last N hours (one call)** |
| `tie_profiles` | List security profiles (IoE/IoA data is profile-scoped) |
| `tie_scores` | Per-directory security scores for a profile |
| `tie_topology` | AD topology (domains, forests, trusts) for a profile |
| `tie_attacks` | IoA attack instances (requires `resource_type` + `resource_value`) |
| `tie_alerts` | Alerts for a profile |
| `tie_deviances` | IoE deviant AD objects for a checker within a **time window** |
| `tie_deviances_by_checker` | Full IoE deviances for a checker (no date filter) |
| `tie_deviances_by_directory` | Full IoE deviances for a directory (no date filter) |
| `tie_search_events` | Search AD security events in a date range |
| `tie_search_ad_objects` | Search AD objects (users/computers/groups/OUs) |
| `tie_whoami` | Current user identity, roles, permissions |
| `tie_checkers_summary` | All IoE checker definitions, essential fields only (no description blobs) |
| `tie_deviances_bulk` | All active IoE deviances in a few paginated calls |

### Read-only by default

Non-GET calls are **refused** unless the server is started with `--allow-writes`
(or `TIE_ALLOW_WRITES=true`). This applies to `tie_request` and to the
`create`/`update`/`delete` actions of `tie_resource_action`.

Some endpoints are never writable, even with `--allow-writes`:
`users`, `roles`, `saml-configuration`, `ldap-configuration`, `syslogs`,
`email-notifiers`, `lockout-policy`, `application-settings`,
`attack-type-configuration`, `license`, `infrastructures`, `directories`, and
the uncatalogued `/api/login`, `/api/logout`, `/api/relays`. These reconfigure
authentication, access control, or alert/log forwarding, change the monitored AD
topology, or — in the case of `/api/login` — would turn the server into a
credential-testing oracle for the console. The block covers nested routes too,
so `PATCH /api/infrastructures/{i}/directories/{d}` is refused, not just the
top-level path.

**Deviance records are never writable either.** `PATCH`/`PUT`/`DELETE` is
refused on `/api/profiles/{p}/checkers/{c}/deviances` and
`/api/profiles/{p}/checkers/{c}/ad-objects/{a}/deviances`, alongside the
single-deviance route the topology block already covered. Those two bulk routes
close *every* deviance for a checker or an AD object in one call: silently
erasing findings is the worst thing this server could be talked into doing.
`POST` on the same paths is a search and stays available — TIE models several
reads as POST.

The same treatment applies to `PATCH`/`PUT`/`DELETE /api/profiles/{p}/alerts`,
which marks every alert of a profile read or archived in one call (the
single-alert route `/api/alerts/{id}` stays writable), and to
`DELETE /api/profiles/{id}`: a profile is the scope of every IoE/IoA record, so
deleting one is a topology-class change. `PATCH /api/profiles/{id}` is
rename-only: a body carrying any key but `name` is refused, because the same
call accepts `deleted: true` (a soft delete by another verb) and `directories`
(a re-scope of every record the profile holds).

**Detection tuning is deliberately permitted with `--allow-writes`.** Creating
checker options (`/api/profiles/{p}/checkers/{c}/checker-options`), attack-type
options, and committing or unstaging a profile reconfigure *what is detected*
rather than the console or the topology, and tuning is a legitimate reason to
enable writes at all. Note that a checker option can exclude objects from
detection; changes are staged until `POST /api/profiles/{id}/commit`.
`tie_catalog` lists these under "Permitted with --allow-writes" so the
boundary is stated, not inferred.

**Three GETs are refused for every method.** Read-only mode is defined as
"non-GET is refused", which assumes GET is harmless. The spec has three routes
that are not: `GET /api/saml-configuration/generate-certificate` generates a
new SAML certificate and can break console SSO, and
`GET /api/email-notifiers/test-message/{id}` and
`GET /api/syslogs/test-message/{id}` send a test message to the configured mail
recipients or syslog collector. Each sits under a resource that is never
writable even with `--allow-writes`. They are refused outright, like the
credential endpoints below.

**Credential endpoints are never *readable* either**, by any method or tool and
regardless of `--allow-writes`:

| Endpoint | Why |
|---|---|
| `/api/api-key` | returns the console API key this server authenticates with |
| `/api/report-access-token` | returns the embedded-report access token |
| `/api/relays/linking-key` | returns the relay enrolment secret |

Read-only mode is worth nothing if the model can read the key: TIE API keys do
not expire and carry the issuing account's full console permissions, so anyone
who sees the transcript could drive the console directly. `tie_catalog` declares
these endpoints as blocked so the model is told once rather than retrying around
one refusal at a time.

**Two more endpoints stay readable but come back redacted.** Per Tenable's
published OpenAPI spec, `GET /api/ldap-configuration` returns
`searchUserPassword` and `GET /api/application-settings` returns
`smtpAccountPassword`. Both were already write-protected, but that only guarded
writes — reading either one handed the model a live credential, and in the LDAP
case `searchUserDN` + `searchUserPassword` is a complete *Active Directory*
service-account bind pair, not merely a console one.

Blocking them outright would cost real audit capability (whether LDAP is
enabled, which SMTP relay is configured, the log-retention window), so the
endpoints remain readable and only the credential fields are replaced:

```json
{ "enabled": true, "url": "ldaps://dc1.example",
  "searchUserDN": "CN=svc-tie,OU=Service,DC=example",
  "searchUserPassword": "<redacted: credential; this server never returns it>" }
```

The redaction matches field *names* (`password`, `passphrase`, `secret`,
`privatekey`) so a credential field Tenable adds later is covered without a code
change, and it is applied **only** to those two endpoints — Active Directory
data legitimately carries `PasswordNeverExpires`, `passwordLastSet` and
"Password not required", and those are the findings this server exists to
report, not secrets to hide. A field that is absent or empty is left as-is, so
"no bind password is configured" stays a readable answer.

`tie_request` also refuses absolute URLs — only server-relative paths such as
`/api/about` are accepted, so the API key cannot be sent to another host. It
refuses paths containing characters no TIE route uses (a `;` path parameter,
whitespace, `\`, `.` outside a dot-segment, non-ASCII, a `?` query or `#`
fragment) and any percent-encoding, which would only spell the same characters
again: every guard decides on a decoded view of the path while httpx sends the
raw string, and those are exactly the characters on which the two can disagree
upstream. Every path parameter in the TIE API is numeric, so no route needs
encoding. Query parameters go through `params`.

Every tool carries MCP `readOnlyHint`/`destructiveHint` annotations: the 15
read tools are marked read-only, and `tie_request`/`tie_resource_action` are
marked write-capable, so a client can auto-approve the former and confirm the
latter.

None of this replaces server-side authorization. Scope the API key to a
least-privilege TIE role as well.

### Time windows, profiles, and token budget

- Time-aware tools (`tie_recent_activity`, `tie_deviances`) accept a relative
  `hours=N` window or explicit `date_start`/`date_end`. All timestamps are **UTC**.
- IoE/IoA data is **profile-scoped**, so pass `profile_id` explicitly.
  `tie_profiles` lists them together with the calling user's `preferredProfileId`
  (from `/api/preferences`, the closest thing the API has to "the profile the
  console has selected"), and with `dirty`/`hasEverBeenCommitted`, which explain
  a profile that returns nothing.
- By default, deviance/object results are **slimmed**: descriptions are rendered
  from their templates and oversized attribute values (SID lists, member dumps)
  are dropped. Pass `verbose=true` for the full raw payload. This applies to
  every deviance tool, `tie_deviances_bulk` included — at its default caps
  (4,000 records) the raw payload runs to tens of megabytes.
- Results that were **cut short say so**. Anything that stops at a page cap, a
  result cap, or a failed sub-lookup reports it in a `notes` array, and a
  directory list that cannot be read is an error rather than an empty timeline.
  Every paged tool (`tie_alerts`, `tie_attacks`, `tie_deviances*`) returns
  `{count, notes, ...}` and says when a page is full; `tie_deviances_bulk`
  follows the API's `_links.next` and says when it had to guess that a short
  page was the last one. An unexpected response shape is an error or a note,
  never an empty result. Read `notes` before concluding that something does
  not exist.

## Configuration

Set via environment variables (or the equivalent CLI flags):

| Variable | Flag | Description |
|---|---|---|
| `TIE_URL` | `--tie-url` | Base URL, e.g. `https://your-client.tenable.ad` |
| `TIE_API_KEY` | `--tie-api-key` | API key (see below) |
| `TIE_VERIFY_SSL` | `--no-verify-ssl` | `true` (default); `false` for self-signed certs |
| `TIE_ALLOW_WRITES` | `--allow-writes` | `false` (default) — see [Read-only by default](#read-only-by-default) |
| — | `--host` / `--port` | Bind address for `sse`/`http`; `127.0.0.1:8000` by default |
| — | `--allowed-host` | Extra `Host` header value to accept on `sse`/`http` (repeatable) — see below |

Auth uses the `X-API-Key` header.

**Getting the API key:** TIE console → user profile icon (top right) →
**My Account** / **Preferences** → **API key**. It is a *per-user* setting, the
same path on SaaS and on-premises. The key inherits the issuing account's role
permissions, so create a dedicated least-privilege service account for it.

**Not a Tenable Vulnerability Management key.** TIE uses a single opaque key in an
`x-api-key` header against your own console hostname (`https://<client>.tenable.ad`).
Tenable VM / Tenable One use an `accessKey`+`secretKey` pair in an
`X-ApiKeys` header against `cloud.tenable.com`. They are not interchangeable — and
if Tenable Cloud Data Collection is enabled, TIE auto-creates `tie-{username}-{random}`
accounts inside your Tenable VM container that will *not* work here.

## Install & run

**Setting this up for the first time?** [ONBOARDING.md](ONBOARDING.md) walks
through it end to end on Windows, Linux, and macOS — install, getting an API
key, registering with Claude Code, and a set of checks to confirm it works.
The rest of this section is the short version.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e .

cp .env.example .env   # fill in TIE_URL and TIE_API_KEY

# stdio (Claude Desktop / Claude Code)
set -a; . ./.env; set +a
tenable-tie-mcp

# or network transports (bind 127.0.0.1 by default — they have no auth of
# their own, so widen --host only behind an authenticating proxy)
tenable-tie-mcp --transport sse --port 8000
tenable-tie-mcp --transport http --port 8000
```

### Reaching a network transport from another host

FastMCP validates the `Host` header against an allow-list that contains only
loopback names, so `--host` alone is not enough: a server bound to `0.0.0.0`
answers **421 Misdirected Request** to any client that addresses it by IP or DNS
name. Name the host your clients actually use:

```bash
# clients connect to http://tie-mcp.internal:8000/sse
tenable-tie-mcp --transport sse --host 0.0.0.0 --port 8000 \
                --allowed-host tie-mcp.internal:8000
```

Passing `--host <name>` (rather than `0.0.0.0`) adds that name automatically.
Loopback stays accepted either way, and the server logs a warning whenever the
allow-list is widened — this is a `Host` header check, **not authentication**.
Anyone who can reach the port inherits the configured API key's permissions, so
put it behind an authenticating proxy.

### Tests

```bash
uv pip install --group dev
pytest
mypy
```

### Running with uv / uvx (alternative to a manual venv)

[uv](https://docs.astral.sh/uv/) can manage the environment for you. `uv` is the
full tool; `uvx` (alias for `uv tool run`) runs a package in a throwaway env, like
`npx`. Both need `uv` installed (`brew install uv`).

```bash
# uv run: resolves deps from pyproject.toml into a managed .venv, then runs
uv run tenable-tie-mcp

# uvx: run ephemerally from the project path, nothing persisted
uvx --from . tenable-tie-mcp
```

## Claude Desktop / Claude Code config

Use the **full path** to the executable. Claude Desktop does not launch from your
shell, so it does not inherit your `PATH` — a bare `tenable-tie-mcp` will fail with
"command not found" unless the tool is on the system PATH (e.g. a `pipx` install).

For a venv install, point at the venv's launcher:

```json
{
  "mcpServers": {
    "tenable-tie": {
      "command": "/absolute/path/to/tenable-identity-exposure-mcp/.venv/bin/tenable-tie-mcp",
      "env": {
        "TIE_URL": "https://your-host.tenable.ad",
        "TIE_API_KEY": "your-key"
      }
    }
  }
}
```

Find the exact path with `echo "$PWD/.venv/bin/tenable-tie-mcp"` from the project
root. See `claude_desktop_config.sample.json` for a complete example.

> If you installed globally with `pipx install .` (or `uv tool install`), the bare
> `"command": "tenable-tie-mcp"` works because it lands on the system PATH.

### With uv (alternative)

Point `command` at the **full path** of `uv` (`which uv`, e.g. `/opt/homebrew/bin/uv`)
and let it manage the environment:

```json
{
  "mcpServers": {
    "tenable-tie": {
      "command": "/opt/homebrew/bin/uv",
      "args": ["run", "--directory", "/absolute/path/to/tenable-identity-exposure-mcp", "tenable-tie-mcp"],
      "env": {
        "TIE_URL": "https://your-host.tenable.ad",
        "TIE_API_KEY": "your-key"
      }
    }
  }
}
```

## Docker

```bash
docker compose up --build   # reads TIE_URL / TIE_API_KEY from environment
```

## Example prompts

- "Show me IoE and IoA activity in the last 12 hours." → `tie_recent_activity`
- "Which security profiles exist?" → `tie_profiles`
- "List the monitored directories and their security scores."
- "Show the latest IoA attacks against directory 8."
- "What IoE deviances appeared for checker 15 in the last day?" → `tie_deviances`
- "Show unread alerts for profile 2." → `tie_alerts(profile_id=2, read=False)`

## Notes

- `profile_id` defaults to `1` (the default Tenable profile) in the convenience tools.
- Attacks must be scoped: `resource_type` ∈ `infrastructure|directory|hostname|ip`
  and `resource_value` is the id or name/ip.
- Non-JSON responses are returned as `{"content_type": ..., "text": ...}` rather
  than crashing.
- **Scoring and prioritization:** TIE checkers carry **no native severity or criticality
  score** — the published checker schema has no such field. `remediationCost` is the only
  effort hint, and note that it comes back as an *integer* (the console renders the
  easy / medium / hard labels itself) and Tenable marks it **deprecated**, so it is a weak
  basis for ranking on its own. If your workflow requires
  **AES (Asset Exposure Score)** or **ACR (Asset Criticality Rating)** — for example,
  to rank affected identities by business risk — connect your environment to
  [Tenable One](https://www.tenable.com/products/tenable-one). Tenable One aggregates
  data across TIE, Tenable Vulnerability Management, and other sources to produce
  unified AES/ACR scores that can be surfaced here via the API.
