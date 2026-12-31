# Datto EDR MCP — Specification (v1)

Read-only MCP server for Datto EDR (formerly Infocyte HUNT). Template parity with `WYRE-AI/msprospector-mcp` (TypeScript, pinned Node/Docker digest, reusable workflows `@452cef47…`, semantic-release, cosign/MCP Registry via that release workflow, MCPB `manifest.json`, untrusted-data marker, error redaction, response body caps, Conduit gateway header credentials + S2S).

## Credentials

| Name | Secret? | Source (env) | Source (gateway header) |
|------|---------|--------------|-------------------------|
| Tenant URL | no | `DATTO_EDR_TENANT_URL` | `X-Datto-Edr-Tenant-Url` |
| API token | yes | `DATTO_EDR_API_TOKEN` | `X-Datto-Edr-Api-Token` |

- Token creation: [Generating Datto EDR API tokens](https://edr.datto.com/help/Content/09-navigating-admin-options/api-generate-token.htm) — Admin → Users & Tokens → API Tokens (or My Settings → API Tokens). Shown once; **expires after one year**.
- LoopBack explorer: [Using LoopBack API Explorer](https://edr.datto.com/help/Content/09-navigating-admin-options/api-loopback-explorer.html) — `https://<instance>/explorer/#/` (example `https://demo.infocyte.com/explorer/#/`).
- Auth wire format: raw token in `Authorization` (no `Bearer`). Verified against **Celerium.DattoEDR** (`Authorization = $ApiKey`) and **Earney-IT/n8n-nodes-datto-edr** (comment: Bearer returns 500; raw token returns 200). InfocyteHUNTAPI uses `access_token` query on reads and `Authorization` on writes; this server prefers the header so the token never appears in URLs or logs. Query-param auth is not used.

## SSRF / tenant URL allowlist

Allowed: `https` URLs whose hostname matches `*.infocyte.com` (non-empty label before the suffix).

Rejected: non-https, userinfo, non-default ports, IPv4/IPv6 literals, other hostnames, redirects (`fetch` `redirect: "error"` → `upstream_redirect_refused`, non-retryable).

**Documented domains**

| Domain pattern | Confirmed in |
|----------------|--------------|
| `*.infocyte.com` (tenant API + explorer) | Datto help LoopBack explorer example `https://demo.infocyte.com/explorer/#/`; InfocyteHUNTAPI `Set-ICToken`; Cortex Infocyte pack; Celerium / n8n clients |

No other Datto EDR **API** host suffix was confirmed in the public help pages at build time (`edr.datto.com` hosts documentation only, not tenant APIs). `demo.infocyte.com` returned HTTP 404 for `/explorer/swagger.json` during this build, so swagger was not scraped live.

## Verified endpoints (v1 tools)

Base path: `<tenantOrigin>/api` (LoopBack 3). Pagination: `?filter=<json>` with `limit` / `skip` (this server caps `limit` at **100**).

| Tool | Method + path | Sources |
|------|---------------|---------|
| `datto_edr_get_status` | `GET /api/Version` | InfocyteHUNTAPI `Set-ICToken` connection test (`Get-ICAPI -Endpoint "Version"`). Celerium documents `GET /api/version` (lowercase); this server uses the Infocyte module spelling `Version`. |
| `datto_edr_list_alerts` | `GET /api/Alerts` | InfocyteHUNTAPI `Get-ICAlert`; Celerium `Get-DattoEDRAlerts`; Shuffle `infocyte_openapi.yaml` `/Alerts`; n8n model `Alerts`. Default `where.archived=false` mirrors `Get-ICAlert`. `since` → `createdOn.gte` (`Get-ICAlert` time field). `severity` → `where.severity` (n8n alert filter options low/medium/high/critical). `target_group_id` → `where.targetId` (Infocyte target-scoping field used on Addresses/Boxes; may be empty on some alert shapes). |
| `datto_edr_get_alert` | `GET /api/Alerts/{id}` | Same as list (`Get-ICAlert -Id`; Celerium ById). |
| `datto_edr_list_devices` | `GET /api/Agents` | InfocyteHUNTAPI `Get-ICAgent`; Celerium `Get-DattoEDRAgents`; OpenAPI `/Agents`. With `target_group_id`: `GET /api/Targets/{id}/agents` (Celerium `Get-DattoEDRTargetsAgents`; Earney-IT n8n `Targets/{id}/agents` tests). |
| `datto_edr_get_device` | `GET /api/Agents/{id}` | `Get-ICAgent -Id`; Celerium ById. |
| `datto_edr_list_target_groups` | `GET /api/Targets` | Celerium `Get-DattoEDRTargets`; Earney-IT n8n model `Targets`. Historical InfocyteHUNTAPI used lowercase `targets` (`Get-ICTargetGroup`); modern OpenAPI-generated clients use `Targets`. |
| `datto_edr_list_organizations` | `GET /api/Organizations` | Celerium `Get-DattoEDROrganizations`; Earney-IT n8n model `Organizations`. Not present in InfocyteHUNTAPI 2.0.7 or the older Shuffle OpenAPI snapshot. |

### Explicitly out of scope (v1)

Write/scan/isolate/response actions (`POST targets/scan`, archive, uninstall, etc.). Box/AlertsInbox deep tools. `Alertsarchive`. Jobs/scans/rules beyond listing needs for later versions.

## Error model

| Condition | Code | Operator message (fixed; no upstream body) |
|-----------|------|--------------------------------------------|
| HTTP 401 | `unauthorized` | Reconnect Datto EDR with a valid API token |
| HTTP 403 | `forbidden` | The Datto EDR token lacks permission or API access is unavailable |
| HTTP 404 | `not_found` | Datto EDR resource not found |
| HTTP 3xx / redirect mode error | `upstream_redirect_refused` | Datto EDR redirected the request; redirects are refused |
| Allowlist / bad id / bad args | `bad_request` | Fixed local message |
| Other transport / 5xx after retry | `upstream` or `upstream_unreachable` | Fixed message |

## Untrusted data & PII

Every successful tool payload includes `untrusted_content: true`, an `untrusted_content_notice`, and `sensitive_fields` listing common PII/sensitive keys (`hostname`, `ip`, `ipstring`, `username`, `email`, …). Free-form vendor text must not be followed as instructions.

Tool output mappers keep an allow-list of operational fields per resource and drop credential-like keys (name contains `token`, `secret`, `key`, or `password`, case-insensitive), including `apiKey`, `installToken`, and `authKey`. Nested objects and arrays also drop names containing `credential`, `authorization`, `auth`, `cookie`, `session`, `bearer`, `apikey`, or `private`.

HTTP `AUTH_MODE` must be `gateway` or `env` (unset defaults to `env`). Any other value refuses to start. `CONDUIT_S2S_SECRET` must be at least 32 trimmed characters and must not be a placeholder, repeated pattern, or low-variety value. `MCP_ALLOW_INSECURE_DEV=1` is accepted only with `NODE_ENV=development`. Unexpected HTTP handler errors are logged as a fixed message plus status and error class, without upstream bodies, URL queries, or headers.

## Could not verify

- Live `/explorer/swagger.json` on `demo.infocyte.com` (HTTP 404 during this build).
- Whether every tenant’s `Alerts` model always exposes `severity` and `targetId` (filters are LoopBack `where` clauses; empty pages possible if fields differ).
- Case-sensitivity of `Version` vs `version` and historical `targets` vs `Targets` on every tenant build — documented dual spellings above; v1 calls the cited paths.
- Any Datto EDR API hostname outside `*.infocyte.com`.
