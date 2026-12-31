/**
 * Credential resolution for datto-edr-mcp.
 *
 * Gateway (HTTP) mode stores per-request credentials in AsyncLocalStorage.
 * Stdio / AUTH_MODE=env falls back to DATTO_EDR_* environment variables.
 * Gateway mode never falls back to env credentials, including when headers
 * are missing. Unknown AUTH_MODE values refuse HTTP startup.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { DattoEdrClient } from "../sdk/datto-edr-client.js";

/** Per-request or env credentials for the Datto EDR API. */
export interface DattoEdrCredentials {
  tenantUrl: string;
  apiToken: string;
}

/** HTTP auth mode set by startHttp. Gateway never falls back to env. */
let httpAuthMode: "gateway" | "env" | null = null;

/** Record the HTTP AUTH_MODE resolved at startup. */
export function setHttpAuthMode(mode: "gateway" | "env" | null): void {
  httpAuthMode = mode;
}

/**
 * Request-scoped credential store. Gateway HTTP handlers run each request
 * inside {@link runWithCredentials} so concurrent tenants never share env.
 */
export const credentialStore = new AsyncLocalStorage<DattoEdrCredentials>();

/**
 * Run `fn` with `creds` bound to the current async context.
 */
export function runWithCredentials<T>(creds: DattoEdrCredentials, fn: () => T): T {
  return credentialStore.run(creds, fn);
}

// MCPB/DXT desktop bundles map env vars to `${user_config.X}` in manifest.json.
const CONFIG_PLACEHOLDER = /^\$\{.*\}$/;

/** Strip empty/whitespace and unresolved MCPB "${user_config.X}" placeholders. */
export function cleanCredential(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  if (!trimmed || CONFIG_PLACEHOLDER.test(trimmed)) return undefined;
  return trimmed;
}

/**
 * Resolve credentials for the current call.
 * Per-request AsyncLocalStorage values win over DATTO_EDR_* env vars.
 */
export function getCredentials(): DattoEdrCredentials | null {
  const perRequest = credentialStore.getStore();
  if (perRequest) return perRequest;

  // Gateway HTTP never falls back to process env credentials.
  if (httpAuthMode === "gateway") return null;

  const tenantUrl = cleanCredential(process.env.DATTO_EDR_TENANT_URL);
  const apiToken = cleanCredential(process.env.DATTO_EDR_API_TOKEN);
  if (!tenantUrl || !apiToken) return null;
  return { tenantUrl, apiToken };
}

/**
 * Return a Datto EDR client for the current request's credentials.
 * Gateway-mode clients are never cached so concurrent tenants cannot share state.
 * @throws If no credentials are configured.
 */
export function getClient(): DattoEdrClient {
  const creds = getCredentials();
  if (!creds) {
    throw new Error(
      "Datto EDR credentials not configured. Set DATTO_EDR_TENANT_URL and " +
        "DATTO_EDR_API_TOKEN in env, or provide X-Datto-Edr-Tenant-Url and " +
        "X-Datto-Edr-Api-Token headers in gateway mode.",
    );
  }
  return new DattoEdrClient({
    tenantUrl: creds.tenantUrl,
    apiToken: creds.apiToken,
  });
}
