# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial read-only Datto EDR MCP server (WYREAI-335).
- Seven read-only tools: `datto_edr_list_alerts`, `datto_edr_get_alert`, `datto_edr_list_devices`, `datto_edr_get_device`, `datto_edr_list_target_groups`, `datto_edr_list_organizations`, `datto_edr_get_status`.
- stdio and Streamable HTTP transports.
- Docker image and `server.json` / `manifest.json` configuration with env vars `DATTO_EDR_*`, `AUTH_MODE`, `CONDUIT_S2S_SECRET`, `LOG_LEVEL`, and `MCP_ALLOW_INSECURE_DEV`.

### Security

- Fail-closed HTTP startup checks: S2S secret length and placeholder rejection, `MCP_ALLOW_INSECURE_DEV` only when `NODE_ENV=development`, and unknown `AUTH_MODE` refused.
- Credential-field redaction in tool output.
- Tenant URL allowlist with redirect refusal.
