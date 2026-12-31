/**
 * HTTP transport fail-closed auth (CWE-306).
 */

import { createHmac } from "node:crypto";
import http from "node:http";
import type { Server } from "node:http";
import { createServer } from "node:net";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startHttp } from "../index.js";
import { setHttpAuthMode } from "../utils/client.js";

/** >=32 chars, mixed case/digits, not a placeholder or repeated pattern. */
const S2S_SECRET = "test-s2s-fixture-opaque-value-0123456789";
const VALID_32_SECRET = "0123456789abcdef0123456789ABCDEF";
const ENV_TOKEN = "env-api-token-must-not-be-used";
const HEADER_TOKEN = "header-api-token-value";
const TENANT = "https://acme.infocyte.com";

const ENV_KEYS = [
  "CONDUIT_S2S_SECRET",
  "MCP_ALLOW_INSECURE_DEV",
  "MCP_ALLOWED_HOSTS",
  "MCP_HTTP_PORT",
  "MCP_HTTP_HOST",
  "PORT",
  "AUTH_MODE",
  "DATTO_EDR_TENANT_URL",
  "DATTO_EDR_API_TOKEN",
  "MCP_TRANSPORT",
  "NODE_ENV",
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
    process.env.NODE_ENV = "production";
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
    setHttpAuthMode(null);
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

  it.each([
    ["missing", undefined],
    ["malformed", "not-a-valid-s2s-header"],
    ["wrong-key", mintS2sHeader("different-s2s-fixture-opaque-value-987654")],
    ["expired", mintS2sHeader(S2S_SECRET, Math.floor(Date.now() / 1000) - 10_000)],
  ] as const)(
    "rejects protected POSTs with %s S2S header (HTTP 401, no upstream)",
    async (_label, s2sHeader) => {
      const { port } = await listen();
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "X-Datto-Edr-Tenant-Url": TENANT,
        "X-Datto-Edr-Api-Token": HEADER_TOKEN,
      };
      if (s2sHeader !== undefined) headers["X-Gateway-S2S"] = s2sHeader;
      const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "datto_edr_get_status", arguments: {} },
        }),
      });
      expect(res.status).toBe(401);
      const body = (await res.json()) as { error?: { message?: string } };
      expect(body.error?.message).toMatch(/X-Gateway-S2S/);
      expect(upstreamAuth).toBeUndefined();
    },
  );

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
    expect(errorLogs.join("\n")).toContain("known placeholder");
    expect(errorLogs.join("\n")).not.toContain("changeme");
  });

  it("refuses a long placeholder-like S2S secret", async () => {
    const secret = "replace-with-a-real-secret-for-production";
    process.env.CONDUIT_S2S_SECRET = secret;
    const exit = exitSpy();
    await expect(startHttp()).rejects.toThrow(/process\.exit:1/);
    expect(exit).toHaveBeenCalledWith(1);
    expect(errorLogs.join("\n")).toContain("placeholder");
    expect(errorLogs.join("\n")).not.toContain(secret);
  });

  it.each(["a", "x".repeat(31), "test"])(
    "refuses a short S2S secret %j without echoing it or its length",
    async (secret) => {
      process.env.CONDUIT_S2S_SECRET = secret;
      const exit = exitSpy();
      await expect(startHttp()).rejects.toThrow(/process\.exit:1/);
      expect(exit).toHaveBeenCalledWith(1);
      const logged = errorLogs.join("\n");
      expect(logged).toContain("must be at least 32 characters");
      if (secret.length > 1) expect(logged).not.toContain(secret);
      expect(logged).not.toMatch(new RegExp(`length.{0,8}${secret.length}`, "i"));
    },
  );

  it("starts with a valid 32-character S2S secret", async () => {
    process.env.CONDUIT_S2S_SECRET = VALID_32_SECRET;
    const { port } = await listen();
    expect(port).toBeGreaterThan(0);
    expect(errorLogs.join("\n")).not.toContain(VALID_32_SECRET);
  });

  it.each(["production", "staging", "test", ""])(
    "refuses loopback insecure dev when NODE_ENV=%j",
    async (nodeEnv) => {
      process.env.NODE_ENV = nodeEnv;
      process.env.CONDUIT_S2S_SECRET = "";
      process.env.MCP_ALLOW_INSECURE_DEV = "1";
      const exit = exitSpy();
      await expect(startHttp()).rejects.toThrow(/process\.exit:1/);
      expect(exit).toHaveBeenCalledWith(1);
      expect(errorLogs.join("\n")).toContain("MCP_ALLOW_INSECURE_DEV requires NODE_ENV=development");
    },
  );

  it("allows loopback insecure dev only when NODE_ENV=development", async () => {
    process.env.NODE_ENV = " Development ";
    process.env.CONDUIT_S2S_SECRET = "";
    process.env.MCP_ALLOW_INSECURE_DEV = "1";
    process.env.AUTH_MODE = "env";
    const { address } = await listen();
    expect(address).toBe("127.0.0.1");
    expect(errorLogs.join("\n")).toContain("SECURITY WARNING");
  });

  it("rejects a non-loopback Origin in insecure-dev before dispatch", async () => {
    process.env.NODE_ENV = "development";
    process.env.CONDUIT_S2S_SECRET = "";
    process.env.MCP_ALLOW_INSECURE_DEV = "1";
    process.env.AUTH_MODE = "env";
    const { port } = await listen();
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Origin: "https://evil.example",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
      }),
    });
    expect(res.status).toBe(403);
    expect(upstreamAuth).toBeUndefined();
  });

  it("matches Origin and Host against allowlist host:port, including scheme and defaults", async () => {
    const port = await new Promise<number>((resolve, reject) => {
      const probe = createServer();
      probe.listen(0, "127.0.0.1", () => {
        const addr = probe.address();
        const chosen = typeof addr === "object" && addr ? addr.port : 0;
        probe.close((err) => (err ? reject(err) : resolve(chosen)));
      });
      probe.on("error", reject);
    });
    expect(port).toBeGreaterThan(0);
    process.env.MCP_HTTP_PORT = String(port);
    process.env.MCP_ALLOWED_HOSTS = `127.0.0.1:${port}`;
    await listen();

    const baseHeaders = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "X-Gateway-S2S": mintS2sHeader(S2S_SECRET),
      "X-Datto-Edr-Tenant-Url": TENANT,
      "X-Datto-Edr-Api-Token": HEADER_TOKEN,
    };
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });

    const matching = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { ...baseHeaders, Origin: `http://127.0.0.1:${port}` },
      body,
    });
    expect(matching.status).toBe(200);

    const otherPort = port === 65535 ? port - 1 : port + 1;
    const wrongOriginPort = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { ...baseHeaders, Origin: `http://127.0.0.1:${otherPort}` },
      body,
    });
    expect(wrongOriginPort.status).toBe(403);

    const omittedDefaultPort = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { ...baseHeaders, Origin: "http://127.0.0.1" },
      body,
    });
    expect(omittedDefaultPort.status).toBe(403);

    const nonHttp = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { ...baseHeaders, Origin: `ftp://127.0.0.1:${port}` },
      body,
    });
    expect(nonHttp.status).toBe(403);

    const mismatchedHost = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/mcp",
          method: "POST",
          headers: { ...baseHeaders, Host: `127.0.0.1:${otherPort}` },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on("error", reject);
      req.end(body);
    });
    expect(mismatchedHost).toBe(403);
    expect(upstreamAuth).toBeUndefined();
  });

  it("matches bracketed IPv6 Origin host:port against the allowlist", async () => {
    const port = await new Promise<number>((resolve, reject) => {
      const probe = createServer();
      probe.listen(0, "127.0.0.1", () => {
        const addr = probe.address();
        const chosen = typeof addr === "object" && addr ? addr.port : 0;
        probe.close((err) => (err ? reject(err) : resolve(chosen)));
      });
      probe.on("error", reject);
    });
    expect(port).toBeGreaterThan(0);
    process.env.MCP_HTTP_PORT = String(port);
    process.env.MCP_ALLOWED_HOSTS = `[::1]:${port}`;
    await listen();

    const baseHeaders = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Host: `[::1]:${port}`,
      "X-Gateway-S2S": mintS2sHeader(S2S_SECRET),
      "X-Datto-Edr-Tenant-Url": TENANT,
      "X-Datto-Edr-Api-Token": HEADER_TOKEN,
    };
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });

    const matching = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/mcp",
          method: "POST",
          headers: { ...baseHeaders, Origin: `http://[::1]:${port}` },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on("error", reject);
      req.end(body);
    });
    expect(matching).toBe(200);

    const otherPort = port === 65535 ? port - 1 : port + 1;
    const wrongOriginPort = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/mcp",
          method: "POST",
          headers: { ...baseHeaders, Origin: `http://[::1]:${otherPort}` },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on("error", reject);
      req.end(body);
    });
    expect(wrongOriginPort).toBe(403);

    const malformedOrigin = await new Promise<number>((resolve, reject) => {
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/mcp",
          method: "POST",
          headers: { ...baseHeaders, Origin: "http://[::1" },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        },
      );
      req.on("error", reject);
      req.end(body);
    });
    expect(malformedOrigin).toBe(403);
    expect(upstreamAuth).toBeUndefined();
  });

  it("rejects Host values outside MCP_ALLOWED_HOSTS", async () => {
    process.env.MCP_ALLOWED_HOSTS = "only-this-host.example";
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
        method: "tools/list",
      }),
    });
    expect(res.status).toBe(403);
    expect(upstreamAuth).toBeUndefined();
  });

  it.each(["Gateway", "garbage", "standalone"])(
    "refuses unknown AUTH_MODE=%j and never falls back to env credentials",
    async (mode) => {
      process.env.AUTH_MODE = mode;
      const exit = exitSpy();
      await expect(startHttp()).rejects.toThrow(/process\.exit:1/);
      expect(exit).toHaveBeenCalledWith(1);
      expect(errorLogs.join("\n")).toContain("AUTH_MODE must be 'gateway' or 'env'");
      expect(upstreamAuth).toBeUndefined();
    },
  );

  it("logs unexpected HTTP errors with a fixed message, status, and error class only", async () => {
    const leak =
      "upstream https://acme.infocyte.com/api/Version?token=LEAKED Authorization: Bearer leaked-body";
    vi.spyOn(StreamableHTTPServerTransport.prototype, "handleRequest").mockRejectedValue(
      Object.assign(new Error(leak), { name: "TypeError" }),
    );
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
        method: "tools/list",
      }),
    });
    expect(res.status).toBe(500);
    const logged = errorLogs.join("\n");
    expect(logged).toContain("datto-edr-mcp request error: HTTP 500 TypeError");
    expect(logged).not.toContain(leak);
    expect(logged).not.toContain("LEAKED");
    expect(logged).not.toContain("leaked-body");
    expect(logged).not.toContain("Authorization");
    expect(logged).not.toContain("acme.infocyte.com");
  });
});
