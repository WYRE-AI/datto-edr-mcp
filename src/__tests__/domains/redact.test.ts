import { describe, expect, it } from "vitest";
import { edrHandler } from "../../domains/edr.js";
import {
  AGENT_ALLOWLIST,
  ALERT_ALLOWLIST,
  dropCredentialFields,
  mapRecord,
  mapRecords,
} from "../../domains/redact.js";
import { runWithCredentials } from "../../utils/client.js";

const TENANT = "https://acme.infocyte.com";
const API_TOKEN = "token-value";

describe("credential field redaction", () => {
  it("drops names containing token, secret, key, or password, case-insensitive", () => {
    const redacted = dropCredentialFields({
      id: "agent-1",
      hostname: "pc1",
      key: "drop-key",
      token: "drop-token",
      secret: "drop-secret",
      password: "drop-password",
      apiKey: "drop-apiKey",
      installToken: "drop-installToken",
      authKey: "drop-authKey",
      InstallToken: "drop-InstallToken",
      nested: { AuthKey: "nested-auth", hostname: "inner" },
    }) as Record<string, unknown>;

    expect(redacted).toEqual({
      id: "agent-1",
      hostname: "pc1",
      nested: { hostname: "inner" },
    });
    expect(JSON.stringify(redacted)).not.toMatch(/drop-|nested-auth/);
  });

  it("allow-lists device fields and still drops credential-like names", () => {
    const mapped = mapRecord(
      {
        id: "agent-1",
        hostname: "pc1",
        installToken: "enroll-secret",
        apiKey: "agent-key",
        extraUnknown: "should-drop",
        authKey: "should-drop-auth",
      },
      AGENT_ALLOWLIST,
    );
    expect(mapped).toEqual({ id: "agent-1", hostname: "pc1" });
  });

  it("maps arrays of records", () => {
    expect(
      mapRecords(
        [
          { id: "a", hostname: "h", token: "t" },
          { id: "b", password: "p" },
        ],
        AGENT_ALLOWLIST,
      ),
    ).toEqual([{ id: "a", hostname: "h" }, { id: "b" }]);
  });

  it("drops nested credentials, authorization, and cookie fields", () => {
    const mapped = mapRecord(
      {
        id: "agent-1",
        hostname: "pc1",
        authorized: true,
        status: {
          note: "keep-me",
          credentials: "NESTED-CREDENTIALS",
          authorization: "NESTED-AUTHORIZATION",
          cookie: "NESTED-COOKIE",
          Credentials: "NESTED-CREDENTIALS-CASE",
          Authorization: "NESTED-AUTHORIZATION-CASE",
          Cookie: "NESTED-COOKIE-CASE",
        },
      },
      AGENT_ALLOWLIST,
    );
    expect(mapped).toEqual({
      id: "agent-1",
      hostname: "pc1",
      authorized: true,
      status: { note: "keep-me" },
    });
    expect(JSON.stringify(mapped)).not.toMatch(/NESTED-/);
  });

  it("drops credentials, authorization, and cookie inside arrays of objects", () => {
    const mapped = mapRecord(
      {
        id: "alert-1",
        hostname: "pc1",
        description: [
          {
            note: "first",
            credentials: "ARRAY-CREDENTIALS",
            authorization: "ARRAY-AUTHORIZATION",
            cookie: "ARRAY-COOKIE",
          },
          {
            note: "second",
            nested: {
              Credentials: "DEEP-CREDENTIALS",
              Authorization: "DEEP-AUTHORIZATION",
              Cookie: "DEEP-COOKIE",
            },
          },
        ],
      },
      ALERT_ALLOWLIST,
    );
    expect(mapped).toEqual({
      id: "alert-1",
      hostname: "pc1",
      description: [{ note: "first" }, { note: "second", nested: {} }],
    });
    expect(JSON.stringify(mapped)).not.toMatch(/ARRAY-|DEEP-/);
  });
});

describe("tool output mappers drop credential-like fields", () => {
  it("strips enrollment and token fields from get_device", async () => {
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify({
          id: "agent-1",
          hostname: "pc1",
          installToken: "ENROLL-TOKEN-VALUE",
          apiKey: "AGENT-API-KEY",
          authKey: "AGENT-AUTH-KEY",
          password: "AGENT-PASSWORD",
        }),
        { status: 200 },
      )) as typeof fetch;

    try {
      const result = await runWithCredentials(
        { tenantUrl: TENANT, apiToken: API_TOKEN },
        () => edrHandler.handle("datto_edr_get_device", { id: "agent-1" }),
      );
      expect(result.isError).toBeFalsy();
      const text = result.content.map((c) => ("text" in c ? c.text : "")).join("");
      expect(result.structuredContent).toMatchObject({
        tool: "datto_edr_get_device",
        data: { id: "agent-1", hostname: "pc1" },
      });
      for (const leak of [
        "ENROLL-TOKEN-VALUE",
        "AGENT-API-KEY",
        "AGENT-AUTH-KEY",
        "AGENT-PASSWORD",
        "installToken",
        "apiKey",
        "authKey",
      ]) {
        expect(text).not.toContain(leak);
      }
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  it("strips credential-like fields from list_alerts", async () => {
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify([
          {
            id: "alert-1",
            hostname: "pc1",
            severity: "high",
            token: "ALERT-TOKEN",
            secret: "ALERT-SECRET",
          },
        ]),
        { status: 200 },
      )) as typeof fetch;

    try {
      const result = await runWithCredentials(
        { tenantUrl: TENANT, apiToken: API_TOKEN },
        () => edrHandler.handle("datto_edr_list_alerts", { limit: 1 }),
      );
      const text = result.content.map((c) => ("text" in c ? c.text : "")).join("");
      expect(text).not.toContain("ALERT-TOKEN");
      expect(text).not.toContain("ALERT-SECRET");
      expect(result.structuredContent).toMatchObject({
        data: [{ id: "alert-1", hostname: "pc1", severity: "high" }],
      });
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});
