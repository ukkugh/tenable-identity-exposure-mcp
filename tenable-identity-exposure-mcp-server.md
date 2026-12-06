---
name: "Tenable Identity Exposure MCP Server"
author: "knethteo"
github_url: "https://github.com/knethteo/tenable-identity-exposure-mcp"
description: "MCP server exposing the Tenable Identity Exposure (TIE) API as tools for LLM clients."
license: "MIT"
tier: "unreviewed"
tags: ["tenable", "identity-exposure", "active-directory", "ioe", "ioa", "security"]
integrations: ["Tenable"]
date_added: 2026-07-08
transport: "both"
runtime: "python"
auth_method: "api-key"
compatible_clients: ["Claude Desktop", "Claude Code"]
tools_exposed:
  - name: "tie_catalog"
    description: "List available resources (flat + nested) — call this first."
  - name: "tie_request"
    description: "Raw HTTP call to any endpoint (method, path, params, body)."
  - name: "tie_resource_action"
    description: "Generic CRUD (list/get/create/update/delete) on flat resources."
  - name: "tie_recent_activity"
    description: "Unified IoE+IoA timeline for the last N hours in one call."
  - name: "tie_profiles"
    description: "List security profiles (IoE/IoA data is profile-scoped)."
  - name: "tie_scores"
    description: "Per-directory security scores for a profile."
  - name: "tie_topology"
    description: "AD topology (domains, forests, trusts) for a profile."
  - name: "tie_attacks"
    description: "IoA attack instances (requires resource_type + resource_value)."
  - name: "tie_alerts"
    description: "Alerts for a profile."
  - name: "tie_deviances"
    description: "IoE deviant AD objects for a checker within a time window."
  - name: "tie_deviances_by_checker"
    description: "Full IoE deviances for a checker (no date filter)."
  - name: "tie_deviances_by_directory"
    description: "Full IoE deviances for a directory (no date filter)."
  - name: "tie_search_events"
    description: "Search AD security events in a date range."
  - name: "tie_search_ad_objects"
    description: "Search AD objects (users/computers/groups/OUs)."
  - name: "tie_whoami"
    description: "Current user identity, roles, and permissions."
  - name: "tie_checkers_summary"
    description: "All IoE checker definitions, essential fields only (no description blobs)."
  - name: "tie_deviances_bulk"
    description: "All active IoE deviances in a few paginated calls."
resources_exposed: []
prompts_exposed: []
---

An [MCP](https://modelcontextprotocol.io) server exposing the **Tenable Identity Exposure** (TIE, formerly Tenable.ad) REST API as tools for LLM clients. Built on `FastMCP` from the official `mcp` SDK and verified end-to-end against a live TIE SaaS instance.

> This is not an officially supported Tenable project. Validate responses against the Tenable console before acting on them.

## What it does

Turns the Tenable Identity Exposure API into 17 LLM-callable tools spanning both Indicators of Exposure (IoE) and Indicators of Attack (IoA). Highlights:

- **Unified activity timeline** — `tie_recent_activity` merges IoE deviances and IoA attacks for the last N hours in a single call.
- **Security posture** — list security profiles, per-directory security scores, and AD topology (domains, forests, trusts).
- **Deviance investigation** — pull IoE deviances by time window, checker, or directory, with rendered descriptions and slimmed payloads to conserve token budget.
- **AD search** — query AD objects (users, computers, groups, OUs) and security events over a date range.
- **Escape hatches** — `tie_catalog` for resource discovery, `tie_request` for raw calls to any endpoint, and `tie_resource_action` for generic CRUD.

## Security posture

The escape hatches above are bounded, and the boundaries are enforced in code rather than asked for in a prompt:

- **Read-only by default.** Non-GET calls are refused unless the server is started with `--allow-writes` / `TIE_ALLOW_WRITES=true`.
- **Some things are never writable, even then** — console users, roles, SAML/LDAP authentication, syslog and email forwarding, licensing, lockout policy, application and attack-type settings, the monitored AD topology, `/api/login`, the bulk deviance-mutation routes (which would close findings wholesale), the per-profile bulk alert update, and profile deletion (including `PATCH` with `deleted: true`; a profile `PATCH` may only rename). Detection tuning (checker and attack-type options, profile commit) is permitted with `--allow-writes`, and the catalogue says so.
- **Credential endpoints are never readable, by any method or tool** — the console API key, the report access token, and the relay linking key. The LDAP and application-settings endpoints stay readable but come back with their password fields stripped. The three GETs in the API that act rather than read, `/api/saml-configuration/generate-certificate` and the email and syslog `test-message/{id}` routes, are refused for every method too.
- **No absolute URLs**, so the API key cannot be sent to another host, and no path characters outside what TIE routes use, so the path the guard inspects is the path that is sent.
- **Tool annotations**: the 15 read tools carry `readOnlyHint`; `tie_request` and `tie_resource_action` carry `destructiveHint`.
- Results that were cut short say so in a `notes` array rather than reading as complete; every paged tool returns `{count, notes, ...}`.

None of this replaces server-side authorization: scope the API key to a least-privilege TIE role as well. The network transports (`sse`/`http`) have no authentication of their own — bind them to loopback or front them with an authenticating proxy.

## How it works

The server wraps the TIE REST API and authenticates with the `X-API-Key` header (`TIE_URL` / `TIE_API_KEY` via environment or CLI flags). It runs over stdio for Claude Desktop / Claude Code, or as an SSE/HTTP network service. Time-aware tools accept a relative `hours=N` window or explicit UTC `date_start`/`date_end`. IoE/IoA data is profile-scoped; the convenience tools default `profile_id` to 1 and `tie_profiles` reports the user's preferred profile. By default, deviance and object results are slimmed (descriptions rendered from templates, oversized attribute values dropped); pass `verbose=true` for the full raw payload.
