/**
 * Guards server.json's advertised credential env vars against the ones the
 * runtime actually reads (src/utils/client.ts).
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { getCredentials } from "../utils/client.js";
import { listAllTools } from "../domains/index.js";

const repoFile = (name: string): string =>
  fileURLToPath(new URL(`../../${name}`, import.meta.url));

interface EnvVar {
  name: string;
  isRequired?: boolean;
  isSecret?: boolean;
  default?: string;
}

const serverJson = JSON.parse(readFileSync(repoFile("server.json"), "utf8")) as {
  name: string;
  description: string;
  packages: Array<{ identifier: string; environmentVariables: EnvVar[] }>;
};

const manifestJson = JSON.parse(readFileSync(repoFile("manifest.json"), "utf8")) as {
  name: string;
};

const packageJson = JSON.parse(readFileSync(repoFile("package.json"), "utf8")) as {
  name: string;
};

const envVars = serverJson.packages[0].environmentVariables;
const byName = (name: string): EnvVar | undefined => envVars.find((v) => v.name === name);

const originalEnv = { ...process.env };

function resetDattoEnv(): void {
  for (const key of Object.keys(process.env)) {
    if (key.startsWith("DATTO_EDR_")) delete process.env[key];
  }
}

describe("package identity", () => {
  it("names the package, manifest, and registry server consistently", () => {
    expect(packageJson.name).toBe("@wyre-ai/datto-edr-mcp");
    expect(manifestJson.name).toBe("datto-edr-mcp");
    expect(serverJson.name).toBe("io.github.WYRE-AI/datto-edr-mcp");
    expect(serverJson.packages[0].identifier).toContain("ghcr.io/wyre-ai/datto-edr-mcp");
  });

  it("keeps the registry description within the schema maxLength of 100", () => {
    expect(serverJson.description.length).toBeGreaterThan(0);
    expect(serverJson.description.length).toBeLessThanOrEqual(100);
  });
});

describe("server.json credential env vars", () => {
  it("advertises exactly the DATTO_EDR_* vars the runtime reads", () => {
    const declared = envVars.map((v) => v.name).filter((n) => n.startsWith("DATTO_EDR_"));
    expect(declared).toEqual(["DATTO_EDR_TENANT_URL", "DATTO_EDR_API_TOKEN"]);
  });

  it("marks the token required and secret; tenant URL required and non-secret", () => {
    expect(byName("DATTO_EDR_API_TOKEN")?.isRequired).toBe(true);
    expect(byName("DATTO_EDR_API_TOKEN")?.isSecret).toBe(true);
    expect(byName("DATTO_EDR_TENANT_URL")?.isRequired).toBe(true);
    expect(byName("DATTO_EDR_TENANT_URL")?.isSecret).toBeFalsy();
  });
});

describe("server.json is actionable end to end", () => {
  beforeEach(resetDattoEnv);

  afterEach(() => {
    resetDattoEnv();
    Object.assign(process.env, originalEnv);
  });

  it("setting only the required vars yields working credentials", () => {
    for (const v of envVars.filter((e) => e.isRequired)) {
      process.env[v.name] = `value-for-${v.name}`;
    }
    const creds = getCredentials();
    expect(creds).not.toBeNull();
    expect(creds?.tenantUrl).toBe("value-for-DATTO_EDR_TENANT_URL");
    expect(creds?.apiToken).toBe("value-for-DATTO_EDR_API_TOKEN");
  });
});

describe("tool inventory", () => {
  it("exposes the seven read-only v1 tools", () => {
    expect(listAllTools().map((t) => t.name)).toEqual([
      "datto_edr_list_alerts",
      "datto_edr_get_alert",
      "datto_edr_list_devices",
      "datto_edr_get_device",
      "datto_edr_list_target_groups",
      "datto_edr_list_organizations",
      "datto_edr_get_status",
    ]);
  });
});
