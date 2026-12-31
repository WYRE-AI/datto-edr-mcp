import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { edrHandler } from "../../domains/edr.js";
import { runWithCredentials } from "../../utils/client.js";

const API_TOKEN = "b".repeat(64);
const TENANT = "https://acme.infocyte.com";

describe("edr tools", () => {
  const realFetch = globalThis.fetch;
  let calls: Array<{ url: string; init?: RequestInit }> = [];

  beforeEach(() => {
    calls = [];
    globalThis.fetch = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      calls.push({ url, init });
      if (url.includes("/api/Version")) {
        return new Response(JSON.stringify({ version: "9.9.9" }), { status: 200 });
      }
      if (url.includes("/api/Alerts/") && !url.includes("filter=")) {
        return new Response(JSON.stringify({ id: "alert-1", hostname: "pc1" }), { status: 200 });
      }
      if (url.includes("/api/Agents/") && !url.includes("filter=") && !url.includes("/agents?")) {
        return new Response(JSON.stringify({ id: "agent-1", hostname: "pc1" }), { status: 200 });
      }
      return new Response(JSON.stringify([{ id: "row-1" }, { id: "row-2" }]), { status: 200 });
    }) as typeof fetch;
  });

  afterEach(() => {
    globalThis.fetch = realFetch;
    vi.restoreAllMocks();
  });

  async function withCreds<T>(fn: () => Promise<T>): Promise<T> {
    return runWithCredentials({ tenantUrl: TENANT, apiToken: API_TOKEN }, fn);
  }

  it("exposes the v1 read-only tool inventory", () => {
    expect(edrHandler.tools.map((t) => t.name)).toEqual([
      "datto_edr_list_alerts",
      "datto_edr_get_alert",
      "datto_edr_list_devices",
      "datto_edr_get_device",
      "datto_edr_list_target_groups",
      "datto_edr_list_organizations",
      "datto_edr_get_status",
    ]);
    for (const t of edrHandler.tools) {
      expect(t.annotations).toMatchObject({
        readOnlyHint: true,
        destructiveHint: false,
      });
    }
  });

  it("lists alerts with since/severity/target_group filters and pagination", async () => {
    const result = await withCreds(() =>
      edrHandler.handle("datto_edr_list_alerts", {
        since: "2026-01-01T00:00:00.000Z",
        severity: "high",
        target_group_id: "tg-1",
        limit: 2,
        skip: 0,
      }),
    );
    expect(result.isError).toBeFalsy();
    const url = calls[0]?.url ?? "";
    expect(url).toContain("/api/Alerts?filter=");
    const filterParam = decodeURIComponent(url.split("filter=")[1] ?? "");
    const filter = JSON.parse(filterParam) as {
      where: Record<string, unknown>;
      limit: number;
      skip: number;
    };
    expect(filter.where).toMatchObject({
      archived: false,
      severity: "high",
      targetId: "tg-1",
    });
    expect(filter.where.createdOn).toEqual({ gte: "2026-01-01T00:00:00.000Z" });
    expect(filter.limit).toBe(2);
    expect(result.structuredContent).toMatchObject({
      untrusted_content: true,
      limit: 2,
      next_skip: 2,
    });
  });

  it("rejects non-ISO and impossible calendar since values", async () => {
    for (const since of [
      "Thu, 01 Jan 2026 00:00:00 GMT",
      "2026-02-30T00:00:00.000Z",
      "0099-02-29T00:00:00.000Z",
      "not-a-timestamp",
    ]) {
      const result = await withCreds(() =>
        edrHandler.handle("datto_edr_list_alerts", { since }),
      );
      expect(result.isError).toBe(true);
      expect(result.content[0]).toMatchObject({
        type: "text",
        text: "since must be a valid ISO 8601 timestamp",
      });
    }
    expect(calls).toHaveLength(0);
  });

  it("accepts ISO-8601 since values with explicit offsets", async () => {
    const result = await withCreds(() =>
      edrHandler.handle("datto_edr_list_alerts", {
        since: "2026-01-01T00:00:00+00:00",
      }),
    );
    expect(result.isError).toBeFalsy();
    const url = calls[0]?.url ?? "";
    const filterParam = decodeURIComponent(url.split("filter=")[1] ?? "");
    const filter = JSON.parse(filterParam) as { where: { createdOn: { gte: string } } };
    expect(filter.where.createdOn.gte).toBe("2026-01-01T00:00:00.000Z");
  });

  it("accepts leap-day years below 100 without Date.UTC remapping", async () => {
    const result = await withCreds(() =>
      edrHandler.handle("datto_edr_list_alerts", {
        since: "0096-02-29T00:00:00.000Z",
      }),
    );
    expect(result.isError).toBeFalsy();
    const url = calls[0]?.url ?? "";
    const filterParam = decodeURIComponent(url.split("filter=")[1] ?? "");
    const filter = JSON.parse(filterParam) as { where: { createdOn: { gte: string } } };
    expect(filter.where.createdOn.gte).toBe("0096-02-29T00:00:00.000Z");
  });

  it("lists devices for a target group via Targets/{id}/agents", async () => {
    await withCreds(() =>
      edrHandler.handle("datto_edr_list_devices", { target_group_id: "tg-9", limit: 10 }),
    );
    expect(calls[0]?.url).toContain("/api/Targets/tg-9/agents?filter=");
  });

  it("get_status validates the token via Version without returning the token", async () => {
    const result = await withCreds(() => edrHandler.handle("datto_edr_get_status", {}));
    expect(result.isError).toBeFalsy();
    expect(calls[0]?.url).toBe(`${TENANT}/api/Version`);
    const text = result.content.map((c) => ("text" in c ? c.text : "")).join("");
    expect(text).not.toContain(API_TOKEN);
    expect(result.structuredContent).toMatchObject({
      ok: true,
      tenant_origin: TENANT,
      untrusted_content: true,
    });
  });

  it("surfaces 401 as a tool error without vendor body text", async () => {
    globalThis.fetch = vi.fn(async () => {
      return new Response(JSON.stringify({ error: "bad token leaked" }), { status: 401 });
    }) as typeof fetch;
    const result = await withCreds(() => edrHandler.handle("datto_edr_list_organizations", {}));
    expect(result.isError).toBe(true);
    const text = result.content.map((c) => ("text" in c ? c.text : "")).join("");
    expect(text).toContain("Reconnect Datto EDR");
    expect(text).toContain("HTTP 401 unauthorized");
    expect(text).not.toContain("bad token leaked");
  });
});
