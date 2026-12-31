import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import {
  DattoEdrClient,
  DattoEdrApiError,
  MAX_PAGE_SIZE,
  MAX_RESPONSE_BYTES,
  assertAllowedTenantUrl,
  assertValidEntityId,
  clampPageSize,
} from "../../sdk/datto-edr-client.js";

const API_TOKEN = "a".repeat(64);
const TENANT = "https://acme.infocyte.com";

describe("assertAllowedTenantUrl", () => {
  it("accepts https *.infocyte.com origins and strips paths", () => {
    expect(assertAllowedTenantUrl("https://acme.infocyte.com")).toBe("https://acme.infocyte.com");
    expect(assertAllowedTenantUrl("https://acme.infocyte.com/api")).toBe("https://acme.infocyte.com");
    expect(assertAllowedTenantUrl("https://Demo.Infocyte.Com/explorer/")).toBe(
      "https://demo.infocyte.com",
    );
  });

  it("rejects http, IPs, ports, userinfo, and non-allowlisted hosts", () => {
    const bad = [
      "http://acme.infocyte.com",
      "https://127.0.0.1",
      "https://8.8.8.8",
      "https://[::1]",
      "https://acme.infocyte.com:8443",
      "https://user:pass@acme.infocyte.com",
      "https://evil.com",
      "https://infocyte.com",
      "https://acme.infocyte.com.evil.com",
      "not-a-url",
    ];
    for (const url of bad) {
      expect(() => assertAllowedTenantUrl(url)).toThrow(DattoEdrApiError);
    }
  });
});

describe("DattoEdrClient", () => {
  const realFetch = globalThis.fetch;
  let calls: Array<{ url: string; init?: RequestInit }> = [];

  beforeEach(() => {
    calls = [];
  });

  afterEach(() => {
    globalThis.fetch = realFetch;
    vi.restoreAllMocks();
  });

  function installFetch(handler: (url: string, init?: RequestInit) => Response | Promise<Response>) {
    globalThis.fetch = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      calls.push({ url, init });
      return handler(url, init);
    }) as typeof fetch;
  }

  it("lists alerts with raw Authorization header against the tenant origin", async () => {
    installFetch(() =>
      new Response(JSON.stringify([{ id: "1", name: "a1" }]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    const client = new DattoEdrClient({ tenantUrl: TENANT, apiToken: API_TOKEN });
    const page = await client.listAlerts({ limit: 10, skip: 0 });
    expect(page.data).toHaveLength(1);
    expect(page.next_skip).toBeNull();
    expect(calls[0]?.url).toContain(`${TENANT}/api/Alerts?filter=`);
    expect(calls[0]?.init?.headers).toMatchObject({
      Authorization: API_TOKEN,
    });
    expect(calls[0]?.init?.redirect).toBe("error");
    expect(JSON.stringify(calls[0]?.init?.headers)).not.toMatch(/Bearer/);
  });

  it("returns next_skip when a full page is returned", async () => {
    const rows = Array.from({ length: 25 }, (_, i) => ({ id: String(i) }));
    installFetch(() => new Response(JSON.stringify(rows), { status: 200 }));
    const client = new DattoEdrClient({ tenantUrl: TENANT, apiToken: API_TOKEN });
    const page = await client.listAgents({ limit: 25, skip: 50 });
    expect(page.next_skip).toBe(75);
    expect(page.skip).toBe(50);
    expect(page.limit).toBe(25);
  });

  it("rejects next_skip that would leave the safe-integer range", async () => {
    installFetch(() => new Response(JSON.stringify([{ id: "1" }]), { status: 200 }));
    const client = new DattoEdrClient({ tenantUrl: TENANT, apiToken: API_TOKEN });
    await expect(client.listAgents({ limit: 1, skip: Number.MAX_SAFE_INTEGER })).rejects.toMatchObject(
      {
        status: 400,
        code: "bad_request",
        message: "Pagination offset exceeded the supported range",
      },
    );
  });

  it("caps page size at MAX_PAGE_SIZE", () => {
    expect(clampPageSize(1000)).toBe(MAX_PAGE_SIZE);
    expect(clampPageSize(1)).toBe(1);
    expect(() => clampPageSize(0)).toThrow(DattoEdrApiError);
  });

  it("maps 401 and 403 to fixed operator messages without upstream body text", async () => {
    installFetch(
      () =>
        new Response(JSON.stringify({ error: "secret vendor detail" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        }),
    );
    const unauthorized = await new DattoEdrClient({ tenantUrl: TENANT, apiToken: API_TOKEN })
      .listAlerts({})
      .catch((e: unknown) => e);
    expect(unauthorized).toMatchObject({
      status: 401,
      code: "unauthorized",
      message: "Reconnect Datto EDR with a valid API token",
    });
    expect(String(unauthorized)).not.toContain("secret vendor");
    expect(String(unauthorized)).not.toContain(API_TOKEN);

    installFetch(
      () =>
        new Response(JSON.stringify({ error: "nope" }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        }),
    );
    const forbidden = await new DattoEdrClient({ tenantUrl: TENANT, apiToken: API_TOKEN })
      .getAgent("abc")
      .catch((e: unknown) => e);
    expect(forbidden).toMatchObject({
      status: 403,
      code: "forbidden",
    });
  });

  it("refuses 3xx redirects as upstream_redirect_refused without retry", async () => {
    installFetch(
      () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://evil.example/steal" },
        }),
    );
    const err = await new DattoEdrClient({ tenantUrl: TENANT, apiToken: API_TOKEN })
      .getVersion()
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DattoEdrApiError);
    expect(err).toMatchObject({
      code: "upstream_redirect_refused",
      message: "Datto EDR redirected the request; redirects are refused",
    });
    expect(calls).toHaveLength(1);
  });

  it("treats fetch redirect TypeErrors as upstream_redirect_refused without retry", async () => {
    installFetch(() => {
      throw new TypeError("redirect mode is set to error: 301 Moved Permanently");
    });
    const err = await new DattoEdrClient({
      tenantUrl: TENANT,
      apiToken: API_TOKEN,
      sleep: async () => undefined,
    })
      .listTargets({})
      .catch((e: unknown) => e);
    expect(err).toMatchObject({ code: "upstream_redirect_refused" });
    expect(calls).toHaveLength(1);
  });

  it("maps native fetch redirect refusals in error.cause without retry", async () => {
    installFetch(() => {
      throw new TypeError("fetch failed", { cause: new Error("unexpected redirect") });
    });
    const err = await new DattoEdrClient({
      tenantUrl: TENANT,
      apiToken: API_TOKEN,
      sleep: async () => undefined,
    })
      .getVersion()
      .catch((e: unknown) => e);
    expect(err).toMatchObject({
      status: 302,
      code: "upstream_redirect_refused",
      message: "Datto EDR redirected the request; redirects are refused",
    });
    expect(calls).toHaveLength(1);
  });

  it("rejects disallowed tenant hosts before any fetch", async () => {
    installFetch(() => new Response("[]", { status: 200 }));
    expect(
      () => new DattoEdrClient({ tenantUrl: "https://evil.example", apiToken: API_TOKEN }),
    ).toThrow(/must match \*\.infocyte\.com/);
    expect(calls).toHaveLength(0);
  });

  it("rejects invalid entity ids before building the path", async () => {
    installFetch(() => new Response("{}", { status: 200 }));
    const client = new DattoEdrClient({ tenantUrl: TENANT, apiToken: API_TOKEN });
    for (const id of [".", "..", "id/with spaces", "a?b", "../x", ""]) {
      const err = await client.getAlert(id).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(DattoEdrApiError);
      expect((err as DattoEdrApiError).code).toBe("bad_request");
    }
    expect(calls).toHaveLength(0);
    expect(() => assertValidEntityId("ok_id-1")).not.toThrow();
  });

  it("lists agents for a target group via /api/Targets/{id}/agents", async () => {
    installFetch(() => new Response(JSON.stringify([{ id: "agent-1" }]), { status: 200 }));
    const client = new DattoEdrClient({ tenantUrl: TENANT, apiToken: API_TOKEN });
    await client.listAgentsForTarget("tg-1", { limit: 10, skip: 0 });
    expect(calls[0]?.url).toContain(`${TENANT}/api/Targets/tg-1/agents?filter=`);
  });

  it("lists organizations via /api/Organizations", async () => {
    installFetch(() => new Response(JSON.stringify([{ id: "org-1" }]), { status: 200 }));
    const client = new DattoEdrClient({ tenantUrl: TENANT, apiToken: API_TOKEN });
    await client.listOrganizations({ limit: 5 });
    expect(calls[0]?.url).toContain(`${TENANT}/api/Organizations?filter=`);
  });

  it("validates status via GET /api/Version", async () => {
    installFetch(() => new Response(JSON.stringify({ version: "1.2.3" }), { status: 200 }));
    const client = new DattoEdrClient({ tenantUrl: TENANT, apiToken: API_TOKEN });
    const version = await client.getVersion();
    expect(version).toEqual({ version: "1.2.3" });
    expect(calls[0]?.url).toBe(`${TENANT}/api/Version`);
  });

  it("redacts transport errors that echo Authorization", async () => {
    installFetch(() => {
      throw new TypeError(
        `fetch failed: Header contains invalid characters: Authorization: ${API_TOKEN}`,
      );
    });
    const err = await new DattoEdrClient({
      tenantUrl: TENANT,
      apiToken: API_TOKEN,
      sleep: async () => undefined,
    })
      .listAlerts({})
      .catch((e: unknown) => e);
    expect(err).toMatchObject({
      code: "upstream_unreachable",
      message: "Datto EDR request failed",
    });
    expect(String(err)).not.toContain(API_TOKEN);
    expect(String(err)).not.toContain("Authorization");
  });

  it("maps an oversized 401 to the auth error without reading the body", async () => {
    const oversized = "x".repeat(MAX_RESPONSE_BYTES + 1);
    installFetch(
      () =>
        new Response(oversized, {
          status: 401,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(oversized.length),
          },
        }),
    );
    const err = await new DattoEdrClient({ tenantUrl: TENANT, apiToken: API_TOKEN })
      .listAlerts({})
      .catch((e: unknown) => e);
    expect(err).toMatchObject({
      status: 401,
      code: "unauthorized",
    });
    expect(String(err)).not.toMatch(/size limit/);
  });
});
