/**
 * HTTP transport fail-closed auth (CWE-306).
 */

import { createHmac } from "node:crypto";
import type { Server } from "node:http";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startHttp } from "../index.js";

const S2S_SECRET = "s2s-do-not-log-7f3a";
const ENV_TOKEN = "env-api-token-must-not-be-used";
const HEADER_TOKEN = "header-api-token-value";
const TENANT = "https://acme.infocyte.com";

const ENV_KEYS = [
  "CONDUIT_S2S_SECRET",
  "MCP_ALLOW_INSECURE_DEV",
  "MCP_HTTP_PORT",
  "MCP_HTTP_HOST",
  "PORT",
  "AUTH_MODE",
  "DATTO_EDR_TENANT_URL",
  "DATTO_EDR_API_TOKEN",
  "MCP_TRANSPORT",
] as const;

const savedEnv = new Map<string, string | undefined>();
const realFetch = globalThis.fetch;
const servers: Server[] = [];
let errorLogs: string[] = [];
let upstreamAuth: string | undefined;

function mintS2sHeader(secret: string, unixSeconds = Math.floor(Date.now() / 1000)): string {
  const message = `t=${unixSeconds}`;
  const hex = createHmac("sha256", secret).update(message).digest("hex");
  return `${message},v1=${hex}`;
}

function installFetchMock(): void {
  upstreamAuth = undefined;
  globalThis.fetch = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes("infocyte.com")) {
      upstreamAuth =
        init?.headers && typeof init.headers === "object" && "Authorization" in (init.headers as object)
          ? String((init.headers as Record<string, string>).Authorization)
          : undefined;
      return new Response(JSON.stringify({ version: "1.0.0" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return realFetch(input, init);
  }) as typeof fetch;
}

function exitSpy(): ReturnType<typeof vi.spyOn> {
  return vi.spyOn(process, "exit").mockImplementation(((code?: number) => {
    throw new Error(`process.exit:${String(code)}`);
  }) as typeof process.exit);
}

async function listen(): Promise<{ port: number; address: string }> {
  const server = await startHttp();
  servers.push(server);
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("expected TCP address");
  return { port: addr.port, address: addr.address };
}

describe("HTTP S2S + gateway credentials", () => {
  beforeEach(() => {
    for (const key of ENV_KEYS) {
      savedEnv.set(key, process.env[key]);
      delete process.env[key];
    }
    process.env.MCP_HTTP_HOST = "127.0.0.1";
    process.env.MCP_HTTP_PORT = "0";
    process.env.CONDUIT_S2S_SECRET = S2S_SECRET;
    process.env.AUTH_MODE = "gateway";
    process.env.DATTO_EDR_TENANT_URL = TENANT;
    process.env.DATTO_EDR_API_TOKEN = ENV_TOKEN;
    errorLogs = [];
    vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => {
      errorLogs.push(args.map(String).join(" "));
    });
    installFetchMock();
  });

  afterEach(async () => {
    while (servers.length > 0) {
      const server = servers.pop();
      if (server) {
        await new Promise<void>((resolve, reject) => {
          server.close((err) => (err ? reject(err) : resolve()));
        });
      }
    }
    for (const key of ENV_KEYS) {
      const value = savedEnv.get(key);
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    globalThis.fetch = realFetch;
    vi.restoreAllMocks();
  });

  afterAll(() => {
    globalThis.fetch = realFetch;
  });

  it("rejects gateway requests missing vendor credential headers", async () => {
    const { port } = await listen();
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "X-Gateway-S2S": mintS2sHeader(S2S_SECRET),
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "test", version: "0.0.0" },
        },
      }),
    });
    expect(res.status).toBe(401);
    const body = (await res.json()) as { error?: { message?: string } };
    expect(body.error?.message).toMatch(/X-Datto-Edr-Tenant-Url/);
    expect(upstreamAuth).toBeUndefined();
  });

  it("uses header credentials and never the env token in gateway mode", async () => {
    const { port } = await listen();
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "X-Gateway-S2S": mintS2sHeader(S2S_SECRET),
        "X-Datto-Edr-Tenant-Url": TENANT,
        "X-Datto-Edr-Api-Token": HEADER_TOKEN,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "datto_edr_get_status", arguments: {} },
      }),
    });
    expect(res.status).toBe(200);
    expect(upstreamAuth).toBe(HEADER_TOKEN);
    expect(upstreamAuth).not.toBe(ENV_TOKEN);
    const logged = errorLogs.join("\n");
    expect(logged).not.toContain(HEADER_TOKEN);
    expect(logged).not.toContain(ENV_TOKEN);
    expect(logged).not.toContain(S2S_SECRET);
  });

  it("health is unauthenticated", async () => {
    const { port } = await listen();
    const res = await fetch(`http://127.0.0.1:${port}/health`);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ status: "ok" });
  });

  it("refuses to start with a placeholder S2S secret", async () => {
    process.env.CONDUIT_S2S_SECRET = "changeme";
    const exit = exitSpy();
    await expect(startHttp()).rejects.toThrow(/process\.exit:1/);
    expect(exit).toHaveBeenCalledWith(1);
  });
});
