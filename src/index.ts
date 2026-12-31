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
 * HTTP transport refuses to start unless CONDUIT_S2S_SECRET is a real secret.
 * Known placeholders are rejected. MCP_ALLOW_INSECURE_DEV=1 is a local-only
 * escape hatch: it logs a warning, skips X-Gateway-S2S, and binds 127.0.0.1 only.
 * /health stays unauthenticated and does not read credentials.
 * Streamable HTTP is served at /mcp. stdio does not use S2S auth.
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
 * Public example values. A copied placeholder must not verify as a real secret,
 * or anyone who knows the example can forge X-Gateway-S2S.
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

/**
 * Secret for X-Gateway-S2S. Read at HTTP startup, not module load, and never logged.
 */
function resolveHttpS2s(): { secret: string; insecureDev: boolean } {
  const raw = (process.env.CONDUIT_S2S_SECRET ?? "").trim();
  if (raw && KNOWN_PLACEHOLDER_SECRETS.has(raw.toLowerCase())) {
    refuseStart(
      "Refusing to start HTTP transport: CONDUIT_S2S_SECRET is a known placeholder. " +
        "Generate a secret with `openssl rand -hex 32` and set CONDUIT_S2S_SECRET to that value.",
    );
  }
  if (raw) return { secret: raw, insecureDev: false };

  if (process.env.MCP_ALLOW_INSECURE_DEV === "1") {
    console.error(
      "SECURITY WARNING: CONDUIT_S2S_SECRET is empty and MCP_ALLOW_INSECURE_DEV=1. " +
        "HTTP MCP is not enforcing X-Gateway-S2S and is limited to loopback (127.0.0.1). " +
        "Do not use this outside local development.",
    );
    return { secret: "", insecureDev: true };
  }

  refuseStart(
    "Refusing to start HTTP transport: CONDUIT_S2S_SECRET is empty. " +
      "Set CONDUIT_S2S_SECRET, or set MCP_ALLOW_INSECURE_DEV=1 for local development only.",
  );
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

/**
 * Start the Streamable HTTP listener and return the bound server.
 */
export async function startHttp(): Promise<HttpServer> {
  const { secret: s2sSecret, insecureDev } = resolveHttpS2s();
  const host = resolveBindHost(insecureDev);
  const port = resolveHttpPort();
  const isGatewayMode = process.env.AUTH_MODE === "gateway";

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

    if (s2sSecret && !verifyS2sHeader(headerValue(req.headers[S2S_HEADER]), s2sSecret)) {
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
      } else {
        await handleRequest();
      }
    };

    run().catch((err: unknown) => {
      console.error("datto-edr-mcp request error:", err);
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
    console.error("datto-edr-mcp fatal:", err);
    process.exit(1);
  });
}
