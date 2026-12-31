#!/usr/bin/env node
/**
 * Datto EDR MCP Server
 *
 * Provides MCP tools for Datto EDR / Infocyte HUNT (read-only LoopBack API).
 * All tools listed upfront for compatibility with remote connectors
 * (claude.ai, mcp-remote) that don't support tools/list_changed.
 *
 * Transports:
 *   stdio (default) — for local CLI usage
 *   http — set MCP_TRANSPORT=http for hosted/gateway deployments
 *
 * Credentials (stdio mode / AUTH_MODE=env):
 *   DATTO_EDR_TENANT_URL
 *   DATTO_EDR_API_TOKEN
 *
 * Credentials (gateway mode, AUTH_MODE=gateway): from request headers
 *   X-Datto-Edr-Tenant-Url
 *   X-Datto-Edr-Api-Token
 *   Gateway mode never falls back to DATTO_EDR_* env credentials.
 *
 * HTTP transport refuses to start unless CONDUIT_S2S_SECRET is a real secret
 * (trimmed length >= 32, not a placeholder, not repeated/low-variety).
 * MCP_ALLOW_INSECURE_DEV=1 is a local-only escape hatch and is refused unless
 * NODE_ENV=development: it logs a warning, skips X-Gateway-S2S, and binds
 * 127.0.0.1 only. In that mode Host (and Origin when present) must be loopback
 * unless MCP_ALLOWED_HOSTS is set. Unknown AUTH_MODE values refuse to start.
 * /health stays unauthenticated and does not read credentials.
 * Streamable HTTP is served at /mcp. stdio does not use S2S auth.
 *
 * S2S secret validation and Host allowlisting are ported from
 * WYRE-AI/alga-psa-mcp src/http.ts (main e9b5fcbfd957c91d4e240a1f38bbdda3c48b36b3).
 */

import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type CallToolResult,
} from "@modelcontextprotocol/sdk/types.js";
import { dispatchTool, listAllTools } from "./domains/index.js";
import {
  cleanCredential,
  runWithCredentials,
  setHttpAuthMode,
  type DattoEdrCredentials,
} from "./utils/client.js";
import { verifyS2sHeader, S2S_HEADER } from "./s2s-verify.js";

function buildServer(): Server {
  const server = new Server(
    { name: "datto-edr-mcp", version: "0.0.0" },
    {
      capabilities: {
        tools: {},
      },
    },
  );
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: listAllTools(),
  }));
  server.setRequestHandler(CallToolRequestSchema, async (req, _extra): Promise<CallToolResult> => {
    const { name } = req.params;
    try {
      return await dispatchTool(name, (req.params.arguments ?? {}) as Record<string, unknown>);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return {
        content: [{ type: "text", text: `Error: ${message}` }],
        isError: true,
      };
    }
  });
  return server;
}

/** Hosts the insecure-dev bypass is allowed to bind. Anything else is refused. */
const LOOPBACK_HOST = "127.0.0.1";

/**
 * Public example values. A copied placeholder must not verify as a real secret.
 * List matches WYRE-AI/alga-psa-mcp src/http.ts (main e9b5fcbf).
 */
const KNOWN_PLACEHOLDER_SECRETS = new Set([
  "replace-with-a-real-secret",
  "your-s2s-secret",
  "your-secret",
  "changeme",
  "change-me",
  "placeholder",
  "secret",
  "example",
  "replace-me",
  "s2s-secret",
]);

const MIN_S2S_SECRET_LENGTH = 32;

const MISSING_S2S_SECRET_ERROR =
  "Refusing to start HTTP transport: CONDUIT_S2S_SECRET is empty. " +
  "Set CONDUIT_S2S_SECRET, or set MCP_ALLOW_INSECURE_DEV=1 for local development only.";

const PLACEHOLDER_S2S_SECRET_ERROR =
  "Refusing to start HTTP transport: CONDUIT_S2S_SECRET is a known placeholder. " +
  "Generate a secret with `openssl rand -hex 32` and set CONDUIT_S2S_SECRET to that value. " +
  "MCP_ALLOW_INSECURE_DEV does not bypass a placeholder secret.";

const SHORT_S2S_SECRET_ERROR =
  "Refusing to start HTTP transport: CONDUIT_S2S_SECRET must be at least 32 characters. " +
  "Generate one with `openssl rand -hex 32`.";

const INSECURE_DEV_NODE_ENV_ERROR =
  "Refusing to start HTTP transport: MCP_ALLOW_INSECURE_DEV requires NODE_ENV=development.";

const INSECURE_DEV_WARNING =
  "SECURITY WARNING: CONDUIT_S2S_SECRET is empty and MCP_ALLOW_INSECURE_DEV=1. " +
  "HTTP /mcp is not enforcing X-Gateway-S2S and is limited to loopback (127.0.0.1). " +
  "Do not use this outside local development.";

function refuseStart(message: string): never {
  console.error(message);
  process.exit(1);
}

function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[(.+)\]$/, "$1");
  return normalized === "127.0.0.1" || normalized === "localhost" || normalized === "::1";
}

function headerValue(value: string | string[] | undefined): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

/** Split a Host-style value into hostname and optional port. */
function splitHostPort(raw: string): { hostname: string; port: number | null } | null {
  const host = raw.trim().toLowerCase();
  if (host === "") return null;
  const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(host);
  if (bracketed) {
    const port = bracketed[2] === undefined ? null : Number(bracketed[2]);
    if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) return null;
    return { hostname: bracketed[1], port };
  }
  // Bare IPv6 such as ::1 has multiple colons and no port.
  if (host.includes(":") && host.indexOf(":") !== host.lastIndexOf(":")) {
    return { hostname: host, port: null };
  }
  const colon = host.lastIndexOf(":");
  if (colon > 0) {
    const port = Number(host.slice(colon + 1));
    if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
    const hostname = host.slice(0, colon);
    return hostname === "" ? null : { hostname, port };
  }
  return { hostname: host, port: null };
}

/** Strip IPv6 brackets so Origin's URL.hostname matches Host allowlist keys. */
function normalizeHostname(hostname: string): string {
  const trimmed = hostname.trim().toLowerCase();
  const bracketed = /^\[([^\]]+)\]$/.exec(trimmed);
  return bracketed ? bracketed[1] : trimmed;
}

function canonicalHostPort(hostname: string, port: number): string {
  return `${normalizeHostname(hostname)}:${port}`;
}

/**
 * MCP_ALLOWED_HOSTS as host:port keys, or null when unset.
 * Entries without a port use the bound listen port. Insecure-dev defaults to
 * loopback names on that same port.
 */
function parseAllowedHosts(
  raw: string | undefined,
  insecureDev: boolean,
  boundPort: number,
): ReadonlySet<string> | null {
  const entries = (raw ?? "")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  const source = entries.length ? entries : insecureDev ? ["127.0.0.1", "localhost", "::1"] : [];
  if (source.length === 0) return null;
  const allowed = new Set<string>();
  for (const entry of source) {
    const parsed = splitHostPort(entry);
    if (!parsed) continue;
    allowed.add(canonicalHostPort(parsed.hostname, parsed.port ?? boundPort));
  }
  return allowed;
}

/** Host header host:port must match the allowlist. A missing port uses the bound listen port. */
function hostAllowed(
  req: IncomingMessage,
  allowed: ReadonlySet<string> | null,
  boundPort: number,
): boolean {
  if (!allowed) return true;
  const parsed = splitHostPort(req.headers.host ?? "");
  if (!parsed) return false;
  return allowed.has(canonicalHostPort(parsed.hostname, parsed.port ?? boundPort));
}

/**
 * When an allowlist is active, a present Origin must be http(s) and match the
 * allowlist with the same host:port rules as Host. A missing Origin port uses
 * the scheme default (80/443). Missing Origin is allowed for non-browser clients.
 */
function originAllowed(req: IncomingMessage, allowed: ReadonlySet<string> | null): boolean {
  if (!allowed) return true;
  const origin = headerValue(req.headers.origin);
  if (!origin) return true;
  try {
    const url = new URL(origin);
    if (url.protocol !== "http:" && url.protocol !== "https:") return false;
    const hostname = normalizeHostname(url.hostname);
    if (hostname === "") return false;
    const port = url.port === "" ? (url.protocol === "https:" ? 443 : 80) : Number(url.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
    return allowed.has(canonicalHostPort(hostname, port));
  } catch {
    return false;
  }
}

/**
 * Placeholder-looking, a short pattern repeated (e.g. "aaaa..." or "abcabc..."),
 * or low variety. Never echoes the secret or its length.
 */
function weakS2sSecretProblem(secret: string): string | null {
  if (/replace|changeme|change-me|placeholder|example|your-?secret/i.test(secret)) {
    return "looks like a placeholder";
  }
  if (/^(.{1,8}?)\1+$/.test(secret)) return "is a repeated character pattern";
  if (new Set(secret).size < 8) return "has too few distinct characters";
  return null;
}

/**
 * AUTH_MODE for HTTP. Unset or empty keeps this connector's local default (`env`).
 * `gateway` and `env` are accepted; any other value refuses to start and never
 * falls back to env credentials.
 */
export function resolveAuthMode(): "gateway" | "env" {
  const mode = (process.env.AUTH_MODE ?? "").trim();
  if (mode === "" || mode === "env") return "env";
  if (mode === "gateway") return "gateway";
  refuseStart("AUTH_MODE must be 'gateway' or 'env'.");
}

/**
 * Secret for X-Gateway-S2S. Read at HTTP startup, not module load, and never logged.
 * Empty is fail-closed unless MCP_ALLOW_INSECURE_DEV=1 and NODE_ENV=development.
 * Placeholders and weak secrets always refuse. The secret value and length are never logged.
 */
function resolveHttpS2s(): { secret: string; insecureDev: boolean } {
  const devFlag = (process.env.MCP_ALLOW_INSECURE_DEV ?? "").trim().toLowerCase();
  if (
    devFlag !== "" &&
    devFlag !== "0" &&
    devFlag !== "false" &&
    (process.env.NODE_ENV ?? "").trim().toLowerCase() !== "development"
  ) {
    refuseStart(INSECURE_DEV_NODE_ENV_ERROR);
  }

  const secret = (process.env.CONDUIT_S2S_SECRET ?? "").trim();
  if (secret && KNOWN_PLACEHOLDER_SECRETS.has(secret.toLowerCase())) {
    refuseStart(PLACEHOLDER_S2S_SECRET_ERROR);
  }
  if (secret.length > 0 && secret.length < MIN_S2S_SECRET_LENGTH) {
    refuseStart(SHORT_S2S_SECRET_ERROR);
  }
  const weak = secret ? weakS2sSecretProblem(secret) : null;
  if (weak) {
    refuseStart(
      `Refusing to start HTTP transport: CONDUIT_S2S_SECRET ${weak}. ` +
        "Generate one with `openssl rand -hex 32`.",
    );
  }
  if (secret) return { secret, insecureDev: false };

  if (process.env.MCP_ALLOW_INSECURE_DEV === "1") {
    console.error(INSECURE_DEV_WARNING);
    return { secret: "", insecureDev: true };
  }

  refuseStart(MISSING_S2S_SECRET_ERROR);
}

function resolveBindHost(insecureDev: boolean): string {
  const configured = (process.env.MCP_HTTP_HOST ?? "").trim();
  if (!insecureDev) return configured || LOOPBACK_HOST;
  if (configured === "" || isLoopbackHost(configured)) return LOOPBACK_HOST;
  refuseStart(
    "Refusing to start HTTP transport: MCP_ALLOW_INSECURE_DEV=1 without CONDUIT_S2S_SECRET " +
      `only binds 127.0.0.1. MCP_HTTP_HOST=${configured} is not loopback. ` +
      "Unset MCP_HTTP_HOST or set it to 127.0.0.1.",
  );
}

function resolveHttpPort(): number {
  const raw = (process.env.MCP_HTTP_PORT || process.env.PORT || "8080").trim();
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    refuseStart(`Refusing to start HTTP transport: invalid HTTP port "${raw}".`);
  }
  return port;
}

function credentialsFromHeaders(req: IncomingMessage): DattoEdrCredentials | null {
  const tenantUrl = cleanCredential(headerValue(req.headers["x-datto-edr-tenant-url"]));
  const apiToken = cleanCredential(headerValue(req.headers["x-datto-edr-api-token"]));
  if (!tenantUrl || !apiToken) return null;
  return { tenantUrl, apiToken };
}

/** Fixed diagnostic: status + error class only. Never logs body, URL, headers, or message. */
function logRequestFailure(error: unknown, status: number): void {
  const errorClass = error instanceof Error ? error.name : typeof error;
  console.error(`datto-edr-mcp request error: HTTP ${status} ${errorClass}`);
}

/**
 * Start the Streamable HTTP listener and return the bound server.
 */
export async function startHttp(): Promise<HttpServer> {
  const { secret: s2sSecret, insecureDev } = resolveHttpS2s();
  const authMode = resolveAuthMode();
  setHttpAuthMode(authMode);
  const host = resolveBindHost(insecureDev);
  const port = resolveHttpPort();
  const isGatewayMode = authMode === "gateway";
  const hostChecksEnabled =
    insecureDev || Boolean((process.env.MCP_ALLOWED_HOSTS ?? "").trim());
  // Deny until listen reports the bound port (MCP_HTTP_PORT=0).
  let boundPort = port;
  let allowedHosts: ReadonlySet<string> | null = hostChecksEnabled ? new Set() : null;

  const httpServer = createServer((req: IncomingMessage, res: ServerResponse) => {
    let url: URL;
    try {
      url = new URL(req.url || "/", "http://localhost");
    } catch {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Bad request" }));
      return;
    }

    if (url.pathname === "/health" || url.pathname === "/healthz") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "ok",
          transport: "http",
          timestamp: new Date().toISOString(),
        }),
      );
      return;
    }

    if (url.pathname !== "/mcp") {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
      return;
    }

    if (!hostAllowed(req, allowedHosts, boundPort) || !originAllowed(req, allowedHosts)) {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          error: "Forbidden: Host or Origin is not in MCP_ALLOWED_HOSTS.",
        }),
      );
      return;
    }

    // Empty secret is only reachable with MCP_ALLOW_INSECURE_DEV=1 and
    // NODE_ENV=development. That is the only S2S bypass.
    if (!insecureDev && !verifyS2sHeader(headerValue(req.headers[S2S_HEADER]), s2sSecret)) {
      console.error("datto-edr-mcp: rejected request with missing/invalid X-Gateway-S2S header");
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          error: {
            code: -32001,
            message: "Unauthorized: missing or invalid X-Gateway-S2S header",
          },
          id: null,
        }),
      );
      return;
    }

    const handleRequest = async (): Promise<void> => {
      const server = buildServer();
      const transport = new StreamableHTTPServerTransport({
        enableJsonResponse: true,
      });
      res.on("close", () => {
        void transport.close();
        void server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res);
    };

    const run = async (): Promise<void> => {
      const creds = credentialsFromHeaders(req);
      if (isGatewayMode && !creds) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            error: {
              code: -32001,
              message:
                "Unauthorized: missing required gateway credential headers " +
                "X-Datto-Edr-Tenant-Url and X-Datto-Edr-Api-Token",
            },
            id: null,
          }),
        );
        return;
      }
      if (creds) {
        await runWithCredentials(creds, handleRequest);
      } else if (!isGatewayMode) {
        await handleRequest();
      } else {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            error: {
              code: -32001,
              message:
                "Unauthorized: missing required gateway credential headers " +
                "X-Datto-Edr-Tenant-Url and X-Datto-Edr-Api-Token",
            },
            id: null,
          }),
        );
      }
    };

    run().catch((err: unknown) => {
      logRequestFailure(err, 500);
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            error: { code: -32603, message: "Internal error" },
            id: null,
          }),
        );
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(port, host, () => {
      httpServer.off("error", reject);
      const addr = httpServer.address();
      boundPort = addr && typeof addr === "object" ? addr.port : port;
      allowedHosts = parseAllowedHosts(process.env.MCP_ALLOWED_HOSTS, insecureDev, boundPort);
      console.error(`datto-edr-mcp HTTP listening on ${host}:${port}`);
      resolve();
    });
  });

  return httpServer;
}

async function startStdio(): Promise<void> {
  const server = buildServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("datto-edr-mcp stdio ready");
}

async function main(): Promise<void> {
  const mode = process.env.MCP_TRANSPORT ?? "stdio";
  if (mode === "http") {
    await startHttp();
  } else {
    await startStdio();
  }
}

if (process.env.VITEST !== "true") {
  main().catch((err) => {
    const errorClass = err instanceof Error ? err.name : typeof err;
    console.error(`datto-edr-mcp fatal: ${errorClass}`);
    process.exit(1);
  });
}
