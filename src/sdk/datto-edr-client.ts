/**
 * Stateless Datto EDR (Infocyte HUNT) LoopBack API client.
 *
 * Per-tenant origin from credentials. Host allowlist: https hosts matching
 * `*.infocyte.com` only (documented Datto EDR tenant domain). Rejects IPs,
 * non-443 ports, userinfo, and redirects. Never logs or returns the API token.
 * Upstream/transport error text is never forwarded into tool output.
 */

/** Max items per LoopBack page (v1 cap; Infocyte supports up to 1000). */
export const MAX_PAGE_SIZE = 100;

/** Default page size when the caller omits limit. */
export const DEFAULT_PAGE_SIZE = 25;

/** Per-request upstream timeout. */
export const UPSTREAM_REQUEST_TIMEOUT_MS = 8_000;

/** Overall tool-call deadline. */
export const TOOL_DEADLINE_MS = 20_000;

/**
 * Hard cap on a single upstream response body (bytes).
 */
export const MAX_RESPONSE_BYTES = 1_048_576;

/**
 * Allowed tenant host suffix. Confirmed in Datto EDR help (demo.infocyte.com)
 * and InfocyteHUNTAPI / Cortex / n8n / Celerium clients. No other Datto EDR
 * API host suffix was confirmed in the public docs at build time.
 */
export const ALLOWED_HOST_SUFFIX = ".infocyte.com";

/** GUID / opaque id path segment: letters, digits, underscore, hyphen. */
export const ENTITY_ID_PATTERN = /^[A-Za-z0-9_-]+$/;

/**
 * Fields commonly returned by Datto EDR that are PII or sensitive.
 * Callers include this list in tool payloads so agents treat them carefully.
 */
export const SENSITIVE_FIELD_NAMES = [
  "hostname",
  "ip",
  "ipstring",
  "username",
  "email",
  "userEmail",
  "macAddress",
  "mac",
  "domain",
  "loggedInUser",
  "lastLoggedInUser",
  "owner",
  "contactEmail",
  "phone",
] as const;

/**
 * Stable operator-facing error codes for Datto EDR client failures.
 * Codes never include upstream bodies, URLs, or credentials.
 */
export type DattoEdrErrorCode =
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "bad_request"
  | "upstream_unreachable"
  | "upstream_redirect_refused"
  | "upstream";

/**
 * Operator-facing API failure. `message` is a fixed string and never includes
 * upstream body text or credentials.
 */
export class DattoEdrApiError extends Error {
  readonly status: number;
  readonly code: DattoEdrErrorCode;

  constructor(status: number, code: DattoEdrErrorCode, message: string) {
    super(message);
    this.name = "DattoEdrApiError";
    this.status = status;
    this.code = code;
  }
}

/**
 * Construction options for {@link DattoEdrClient}.
 * `now` is an injectable clock (epoch ms) used for deadlines and retries;
 * tests pass a fixed clock. `sleep` and `fetchImpl` are similarly injectable.
 */
export interface DattoEdrClientOptions {
  /** Absolute https tenant URL (e.g. https://acme.infocyte.com). */
  tenantUrl: string;
  /** Per-user API token (raw Authorization value; never logged). */
  apiToken: string;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  /** Epoch milliseconds; defaults to `Date.now`. */
  now?: () => number;
}

/**
 * LoopBack-style filter object sent as the `filter` query parameter.
 * Only the fields the tools populate are set; others remain undefined.
 */
export interface LoopBackFilter {
  where?: Record<string, unknown>;
  limit?: number;
  skip?: number;
  order?: string | string[];
  fields?: string[] | Record<string, boolean>;
  include?: unknown;
}

/**
 * Normalized page of LoopBack results.
 * `next_skip` is the continuation offset for the next page (`skip + data.length`)
 * when the page was full; `null` when there is no further page.
 */
export interface PaginatedResult {
  data: unknown[];
  limit: number;
  skip: number;
  next_skip: number | null;
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isIpv4Literal(hostname: string): boolean {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname);
}

function isIpv6Literal(hostname: string): boolean {
  return hostname.includes(":");
}

/**
 * Validate and normalize a tenant URL to its https origin.
 * Allows only hosts ending in `.infocyte.com` (with a non-empty label before
 * the suffix). Rejects userinfo, IPs, and non-default ports.
 */
export function assertAllowedTenantUrl(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new DattoEdrApiError(
      400,
      "bad_request",
      "Datto EDR tenantUrl must be an absolute https URL (e.g. https://acme.infocyte.com)",
    );
  }

  if (parsed.protocol !== "https:") {
    throw new DattoEdrApiError(
      400,
      "bad_request",
      "Datto EDR tenantUrl must use https",
    );
  }

  if (parsed.username || parsed.password) {
    throw new DattoEdrApiError(
      400,
      "bad_request",
      "Datto EDR tenantUrl must not include userinfo",
    );
  }

  if (parsed.port && parsed.port !== "443") {
    throw new DattoEdrApiError(
      400,
      "bad_request",
      "Datto EDR tenantUrl must not include a non-default port",
    );
  }

  const host = parsed.hostname.toLowerCase();
  if (!host || isIpv4Literal(host) || isIpv6Literal(host)) {
    throw new DattoEdrApiError(
      400,
      "bad_request",
      "Datto EDR tenantUrl must use a hostname, not an IP address",
    );
  }

  if (!host.endsWith(ALLOWED_HOST_SUFFIX) || host === ALLOWED_HOST_SUFFIX.slice(1)) {
    throw new DattoEdrApiError(
      400,
      "bad_request",
      `Datto EDR tenantUrl host must match *${ALLOWED_HOST_SUFFIX}`,
    );
  }

  const label = host.slice(0, -ALLOWED_HOST_SUFFIX.length);
  if (!label || label.includes("/") || label.endsWith(".")) {
    throw new DattoEdrApiError(
      400,
      "bad_request",
      `Datto EDR tenantUrl host must match *${ALLOWED_HOST_SUFFIX}`,
    );
  }

  return parsed.origin;
}

/** Validate an entity id before path construction. */
export function assertValidEntityId(id: string, label = "id"): void {
  if (!id || id === "." || id === ".." || !ENTITY_ID_PATTERN.test(id)) {
    throw new DattoEdrApiError(
      400,
      "bad_request",
      `${label} must contain only letters, digits, underscores, and hyphens`,
    );
  }
}

/** Clamp pagination to [1, MAX_PAGE_SIZE]. */
export function clampPageSize(limit: number | undefined): number {
  if (limit === undefined) return DEFAULT_PAGE_SIZE;
  if (!Number.isSafeInteger(limit) || limit < 1) {
    throw new DattoEdrApiError(400, "bad_request", `limit must be an integer between 1 and ${MAX_PAGE_SIZE}`);
  }
  return Math.min(limit, MAX_PAGE_SIZE);
}

/** Clamp skip to a non-negative safe integer. */
export function clampSkip(skip: number | undefined): number {
  if (skip === undefined) return 0;
  if (!Number.isSafeInteger(skip) || skip < 0) {
    throw new DattoEdrApiError(400, "bad_request", "skip must be a non-negative integer");
  }
  return skip;
}

/**
 * True when native fetch refused a redirect under `redirect: "error"`.
 * Node puts "unexpected redirect" on `error.cause`, not always on `message`.
 */
function isRedirectRefusalError(error: unknown): boolean {
  if (!(error instanceof TypeError)) return false;
  if (/redirect/i.test(error.message)) return true;
  const cause = (error as { cause?: unknown }).cause;
  const causeMessage =
    cause instanceof Error ? cause.message : typeof cause === "string" ? cause : "";
  return /redirect/i.test(causeMessage);
}

function mapStatusError(status: number): DattoEdrApiError {
  switch (status) {
    case 401:
      return new DattoEdrApiError(
        401,
        "unauthorized",
        "Reconnect Datto EDR with a valid API token",
      );
    case 403:
      return new DattoEdrApiError(
        403,
        "forbidden",
        "The Datto EDR token lacks permission or API access is unavailable",
      );
    case 404:
      return new DattoEdrApiError(404, "not_found", "Datto EDR resource not found");
    case 400:
      return new DattoEdrApiError(
        400,
        "bad_request",
        "Datto EDR rejected the request (bad parameter)",
      );
    default:
      if (status >= 300 && status < 400) {
        return new DattoEdrApiError(
          status,
          "upstream_unreachable",
          "Datto EDR redirected the request; redirects are refused",
        );
      }
      return new DattoEdrApiError(status, "upstream", `Datto EDR API error (${status})`);
  }
}

async function discardResponseBody(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    console.error(
      `datto-edr-mcp: failed to cancel upstream response body (HTTP ${response.status})`,
    );
  }
}

/**
 * Read an upstream response body with a hard byte cap.
 */
export async function readResponseText(
  response: Response,
  maxBytes = MAX_RESPONSE_BYTES,
): Promise<string> {
  const declared = response.headers.get("content-length");
  if (declared !== null) {
    const length = Number(declared);
    if (Number.isFinite(length) && length > maxBytes) {
      await discardResponseBody(response);
      throw new DattoEdrApiError(502, "upstream", "Datto EDR response exceeded size limit");
    }
  }

  if (!response.body) return "";

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let exceeded = false;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        exceeded = true;
        break;
      }
      chunks.push(value);
    }
  } finally {
    try {
      await reader.cancel();
    } catch {
      console.error(
        `datto-edr-mcp: failed to cancel upstream response body (HTTP ${response.status})`,
      );
    }
  }

  if (exceeded) {
    throw new DattoEdrApiError(502, "upstream", "Datto EDR response exceeded size limit");
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8").decode(merged);
}

function encodeFilter(filter: LoopBackFilter): string {
  return encodeURIComponent(JSON.stringify(filter));
}

/**
 * Datto EDR LoopBack client. Holds tenant origin + token for this instance only.
 * Auth uses the raw token in the Authorization header (no Bearer prefix).
 */
export class DattoEdrClient {
  private readonly origin: string;
  private readonly apiToken: string;
  private readonly fetchImpl: typeof fetch;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly now: () => number;

  constructor(options: DattoEdrClientOptions) {
    this.origin = assertAllowedTenantUrl(options.tenantUrl);
    this.apiToken = options.apiToken;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.sleep = options.sleep ?? sleepMs;
    this.now = options.now ?? Date.now;
  }

  /** Tenant origin used for upstream calls (https://&lt;instance&gt;.infocyte.com). */
  get tenantOrigin(): string {
    return this.origin;
  }

  /** GET /api/Version — cheap token validation (InfocyteHUNTAPI Set-ICToken). */
  async getVersion(deadlineMs?: number): Promise<unknown> {
    return this.getJson("/api/Version", deadlineMs);
  }

  /** GET /api/Alerts with LoopBack filter. */
  async listAlerts(
    filter: LoopBackFilter,
    deadlineMs?: number,
  ): Promise<PaginatedResult> {
    return this.listModel("Alerts", filter, deadlineMs);
  }

  /** GET /api/Alerts/{id}. */
  async getAlert(id: string, deadlineMs?: number): Promise<unknown> {
    assertValidEntityId(id, "alert id");
    return this.getJson(`/api/Alerts/${encodeURIComponent(id)}`, deadlineMs);
  }

  /** GET /api/Agents with LoopBack filter. */
  async listAgents(
    filter: LoopBackFilter,
    deadlineMs?: number,
  ): Promise<PaginatedResult> {
    return this.listModel("Agents", filter, deadlineMs);
  }

  /** GET /api/Agents/{id}. */
  async getAgent(id: string, deadlineMs?: number): Promise<unknown> {
    assertValidEntityId(id, "device id");
    return this.getJson(`/api/Agents/${encodeURIComponent(id)}`, deadlineMs);
  }

  /**
   * GET /api/Targets/{id}/agents — agents in a target group (Celerium /
   * Earney-IT n8n Datto EDR clients).
   */
  async listAgentsForTarget(
    targetId: string,
    filter: LoopBackFilter,
    deadlineMs?: number,
  ): Promise<PaginatedResult> {
    assertValidEntityId(targetId, "target_group_id");
    const limit = clampPageSize(filter.limit);
    const skip = clampSkip(filter.skip);
    const pageFilter: LoopBackFilter = { ...filter, limit, skip };
    const path = `/api/Targets/${encodeURIComponent(targetId)}/agents?filter=${encodeFilter(pageFilter)}`;
    const json = await this.getJson(path, deadlineMs);
    return normalizePage(json, limit, skip);
  }

  /** GET /api/Targets — target groups. */
  async listTargets(
    filter: LoopBackFilter,
    deadlineMs?: number,
  ): Promise<PaginatedResult> {
    return this.listModel("Targets", filter, deadlineMs);
  }

  /** GET /api/Organizations — companies/tenants under the console. */
  async listOrganizations(
    filter: LoopBackFilter,
    deadlineMs?: number,
  ): Promise<PaginatedResult> {
    return this.listModel("Organizations", filter, deadlineMs);
  }

  private async listModel(
    model: string,
    filter: LoopBackFilter,
    deadlineMs?: number,
  ): Promise<PaginatedResult> {
    const limit = clampPageSize(filter.limit);
    const skip = clampSkip(filter.skip);
    const pageFilter: LoopBackFilter = { ...filter, limit, skip };
    const path = `/api/${model}?filter=${encodeFilter(pageFilter)}`;
    const json = await this.getJson(path, deadlineMs);
    return normalizePage(json, limit, skip);
  }

  private async getJson(path: string, deadlineMs = this.now() + TOOL_DEADLINE_MS): Promise<unknown> {
    const url = `${this.origin}${path}`;
    let attempt = 0;
    let lastError: unknown;

    while (attempt < 2) {
      attempt += 1;
      const remaining = deadlineMs - this.now();
      if (remaining <= 0) {
        throw new DattoEdrApiError(504, "upstream", "Datto EDR request deadline exceeded");
      }

      const timeoutMs = Math.min(UPSTREAM_REQUEST_TIMEOUT_MS, remaining);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);

      try {
        const response = await this.fetchImpl(url, {
          method: "GET",
          headers: {
            // Verified: raw token, no Bearer (Celerium.DattoEDR, Earney-IT n8n).
            Authorization: this.apiToken,
            Accept: "application/json",
          },
          redirect: "error",
          signal: controller.signal,
        });

        if (
          response.type === "opaqueredirect" ||
          (response.status >= 300 && response.status < 400)
        ) {
          await discardResponseBody(response);
          throw new DattoEdrApiError(
            response.status || 302,
            "upstream_redirect_refused",
            "Datto EDR redirected the request; redirects are refused",
          );
        }

        if (!response.ok) {
          await discardResponseBody(response);
          const retryable = response.status === 429 || response.status >= 500;
          if (retryable && attempt < 2) {
            const delay = Math.min(250, Math.max(0, deadlineMs - this.now() - 50));
            if (delay > 0) await this.sleep(delay);
            lastError = mapStatusError(response.status);
            continue;
          }
          throw mapStatusError(response.status);
        }

        const bodyText = await readResponseText(response);
        if (!bodyText.trim()) return {};
        try {
          return JSON.parse(bodyText) as unknown;
        } catch {
          throw new DattoEdrApiError(
            response.status,
            "upstream",
            "Datto EDR returned invalid JSON",
          );
        }
      } catch (error) {
        if (error instanceof DattoEdrApiError) throw error;
        if (isRedirectRefusalError(error)) {
          // Non-retryable: redirect: "error" refusals must not be retried.
          throw new DattoEdrApiError(
            302,
            "upstream_redirect_refused",
            "Datto EDR redirected the request; redirects are refused",
          );
        }
        if (
          error instanceof Error &&
          (error.name === "AbortError" || /aborted/i.test(error.message))
        ) {
          throw new DattoEdrApiError(504, "upstream", "Datto EDR request timed out");
        }
        lastError = error;
        if (attempt < 2) {
          const delay = Math.min(250, Math.max(0, deadlineMs - this.now() - 50));
          if (delay > 0) await this.sleep(delay);
          continue;
        }
        throw new DattoEdrApiError(502, "upstream_unreachable", "Datto EDR request failed");
      } finally {
        clearTimeout(timer);
      }
    }

    if (lastError instanceof DattoEdrApiError) throw lastError;
    throw new DattoEdrApiError(502, "upstream_unreachable", "Datto EDR request failed");
  }
}

function normalizePage(json: unknown, limit: number, skip: number): PaginatedResult {
  const data = Array.isArray(json) ? json : [];
  if (data.length < limit) {
    return { data, limit, skip, next_skip: null };
  }
  const next = skip + data.length;
  if (!Number.isSafeInteger(next)) {
    throw new DattoEdrApiError(
      400,
      "bad_request",
      "Pagination offset exceeded the supported range",
    );
  }
  return { data, limit, skip, next_skip: next };
}
