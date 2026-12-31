import { describe, it, expect, beforeEach, afterEach } from "vitest";
import {
  cleanCredential,
  getCredentials,
  runWithCredentials,
  setHttpAuthMode,
} from "../../utils/client.js";

const originalEnv = { ...process.env };

function resetEnv(): void {
  for (const key of Object.keys(process.env)) {
    if (key.startsWith("DATTO_EDR_")) delete process.env[key];
  }
}

describe("cleanCredential", () => {
  it("strips blanks and unresolved MCPB placeholders", () => {
    expect(cleanCredential(undefined)).toBeUndefined();
    expect(cleanCredential("  ")).toBeUndefined();
    expect(cleanCredential("${user_config.token}")).toBeUndefined();
    expect(cleanCredential(" real ")).toBe("real");
  });
});

describe("getCredentials", () => {
  beforeEach(resetEnv);
  afterEach(() => {
    resetEnv();
    Object.assign(process.env, originalEnv);
    setHttpAuthMode(null);
  });

  it("reads env credentials when both are set", () => {
    process.env.DATTO_EDR_TENANT_URL = "https://acme.infocyte.com";
    process.env.DATTO_EDR_API_TOKEN = "token";
    expect(getCredentials()).toEqual({
      tenantUrl: "https://acme.infocyte.com",
      apiToken: "token",
    });
  });

  it("returns null when either env credential is missing", () => {
    process.env.DATTO_EDR_TENANT_URL = "https://acme.infocyte.com";
    expect(getCredentials()).toBeNull();
  });

  it("prefers AsyncLocalStorage credentials over env", () => {
    process.env.DATTO_EDR_TENANT_URL = "https://env.infocyte.com";
    process.env.DATTO_EDR_API_TOKEN = "env-token";
    const seen = runWithCredentials(
      { tenantUrl: "https://hdr.infocyte.com", apiToken: "hdr-token" },
      () => getCredentials(),
    );
    expect(seen).toEqual({
      tenantUrl: "https://hdr.infocyte.com",
      apiToken: "hdr-token",
    });
  });

  it("does not fall back to env credentials in gateway HTTP mode", () => {
    process.env.DATTO_EDR_TENANT_URL = "https://env.infocyte.com";
    process.env.DATTO_EDR_API_TOKEN = "env-token";
    setHttpAuthMode("gateway");
    expect(getCredentials()).toBeNull();
  });
});
