/**
 * Guards server.json's advertised OCI launch against the image defaults
 * (HTTP + gateway) and the env vars the runtime actually requires.
 */

import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { listAllTools } from "../domains/index.js";

const repoFile = (name: string): string =>
  fileURLToPath(new URL(`../../${name}`, import.meta.url));

interface EnvVar {
  name: string;
  isRequired?: boolean;
  isSecret?: boolean;
  default?: string;
  value?: string;
}

const serverJson = JSON.parse(readFileSync(repoFile("server.json"), "utf8")) as {
  name: string;
  description: string;
  packages: Array<{
    identifier: string;
    transport: { type: string; url?: string };
    environmentVariables: EnvVar[];
  }>;
};

const dockerfile = readFileSync(repoFile("Dockerfile"), "utf8");

const manifestJson = JSON.parse(readFileSync(repoFile("manifest.json"), "utf8")) as {
  name: string;
  compatibility: { runtimes: { node: string } };
};

const packageJson = JSON.parse(readFileSync(repoFile("package.json"), "utf8")) as {
  name: string;
  engines: { node: string };
};

const pkg = serverJson.packages[0];
const envVars = pkg.environmentVariables;
const byName = (name: string): EnvVar | undefined => envVars.find((v) => v.name === name);

describe("package identity", () => {
  it("names the package, manifest, and registry server consistently", () => {
    expect(packageJson.name).toBe("@wyre-ai/datto-edr-mcp");
    expect(manifestJson.name).toBe("datto-edr-mcp");
    expect(serverJson.name).toBe("io.github.WYRE-AI/datto-edr-mcp");
    expect(pkg.identifier).toContain("ghcr.io/wyre-ai/datto-edr-mcp");
  });

  it("keeps the registry description within the schema maxLength of 100", () => {
    expect(serverJson.description.length).toBeGreaterThan(0);
    expect(serverJson.description.length).toBeLessThanOrEqual(100);
  });

  it("aligns Node engines with the locked dependency floor (>=22.12.0)", () => {
    expect(packageJson.engines.node).toBe(">=22.12.0");
    expect(manifestJson.compatibility.runtimes.node).toBe(">=22.12.0");
  });
});

describe("server.json advertised launch matches the image", () => {
  it("advertises streamable-http on the image listen port", () => {
    expect(pkg.transport.type).toBe("streamable-http");
    expect(pkg.transport.url).toBe("http://127.0.0.1:8080/mcp");
    expect(dockerfile).toMatch(/EXPOSE 8080/);
    expect(dockerfile).toMatch(/ENV MCP_TRANSPORT=http/);
    expect(dockerfile).toMatch(/ENV AUTH_MODE=gateway/);
    expect(dockerfile).toMatch(/ENV MCP_HTTP_PORT=8080/);
    expect(dockerfile).toMatch(/ENV MCP_HTTP_HOST=0\.0\.0\.0/);
  });

  it("requires CONDUIT_S2S_SECRET as a secret and does not advertise env credentials", () => {
    expect(byName("CONDUIT_S2S_SECRET")?.isRequired).toBe(true);
    expect(byName("CONDUIT_S2S_SECRET")?.isSecret).toBe(true);
    expect(byName("DATTO_EDR_TENANT_URL")).toBeUndefined();
    expect(byName("DATTO_EDR_API_TOKEN")).toBeUndefined();
    expect(byName("MCP_ALLOW_INSECURE_DEV")).toBeUndefined();
  });

  it("fixes MCP_TRANSPORT=http and AUTH_MODE=gateway via value (not optional defaults)", () => {
    expect(byName("MCP_TRANSPORT")?.isRequired).toBe(true);
    expect(byName("MCP_TRANSPORT")?.value).toBe("http");
    expect(byName("MCP_TRANSPORT")?.default).toBeUndefined();
    expect(byName("AUTH_MODE")?.isRequired).toBe(true);
    expect(byName("AUTH_MODE")?.value).toBe("gateway");
    expect(byName("AUTH_MODE")?.default).toBeUndefined();
    expect(byName("MCP_HTTP_PORT")?.value).toBe("8080");
    expect(byName("MCP_HTTP_HOST")?.value).toBe("0.0.0.0");
  });

  it("applies only the required and fixed image env when launching", () => {
    const applied = new Map<string, string>();
    for (const v of envVars) {
      if (v.value !== undefined) applied.set(v.name, v.value);
      else if (v.isRequired) applied.set(v.name, `value-for-${v.name}`);
    }
    expect(applied.get("MCP_TRANSPORT")).toBe("http");
    expect(applied.get("AUTH_MODE")).toBe("gateway");
    expect(applied.get("MCP_HTTP_PORT")).toBe("8080");
    expect(applied.get("MCP_HTTP_HOST")).toBe("0.0.0.0");
    expect(applied.get("CONDUIT_S2S_SECRET")).toBe("value-for-CONDUIT_S2S_SECRET");
    expect(applied.has("DATTO_EDR_API_TOKEN")).toBe(false);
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
