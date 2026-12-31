/**
 * Guards server.json's advertised launch: a registry client must be able to
 * run the OCI/npm package over stdio with env credentials (no gateway headers).
 * The container image may still default to HTTP + gateway for Conduit.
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

describe("server.json advertised launch is registry-runnable", () => {
  it("advertises stdio with MCP_TRANSPORT fixed to stdio (overrides image HTTP)", () => {
    expect(pkg.transport.type).toBe("stdio");
    expect(pkg.transport.url).toBeUndefined();
    expect(byName("MCP_TRANSPORT")?.isRequired).toBe(true);
    expect(byName("MCP_TRANSPORT")?.value).toBe("stdio");
    expect(byName("MCP_TRANSPORT")?.default).toBeUndefined();
  });

  it("requires DATTO_EDR env credentials and does not need gateway headers", () => {
    expect(byName("DATTO_EDR_TENANT_URL")?.isRequired).toBe(true);
    expect(byName("DATTO_EDR_API_TOKEN")?.isRequired).toBe(true);
    expect(byName("DATTO_EDR_API_TOKEN")?.isSecret).toBe(true);
    expect(byName("CONDUIT_S2S_SECRET")).toBeUndefined();
    expect(byName("AUTH_MODE")).toBeUndefined();
    expect(byName("MCP_ALLOW_INSECURE_DEV")).toBeUndefined();
    expect(byName("MCP_HTTP_PORT")).toBeUndefined();
    expect(byName("MCP_HTTP_HOST")).toBeUndefined();
  });

  it("applies a launch env that needs no X-Gateway-S2S or X-Datto-Edr-* headers", () => {
    const applied = new Map<string, string>();
    for (const v of envVars) {
      if (v.value !== undefined) applied.set(v.name, v.value);
      else if (v.isRequired) applied.set(v.name, `value-for-${v.name}`);
    }
    expect(applied.get("MCP_TRANSPORT")).toBe("stdio");
    expect(applied.get("DATTO_EDR_TENANT_URL")).toBe("value-for-DATTO_EDR_TENANT_URL");
    expect(applied.get("DATTO_EDR_API_TOKEN")).toBe("value-for-DATTO_EDR_API_TOKEN");
    expect(applied.has("CONDUIT_S2S_SECRET")).toBe(false);
    expect(applied.has("AUTH_MODE")).toBe(false);
    expect(applied.has("MCP_ALLOW_INSECURE_DEV")).toBe(false);
  });

  it("keeps the image defaults on HTTP + gateway for Conduit separately", () => {
    expect(dockerfile).toMatch(/EXPOSE 8080/);
    expect(dockerfile).toMatch(/ENV MCP_TRANSPORT=http/);
    expect(dockerfile).toMatch(/ENV AUTH_MODE=gateway/);
    expect(dockerfile).toMatch(/ENV MCP_HTTP_PORT=8080/);
    expect(dockerfile).toMatch(/ENV MCP_HTTP_HOST=0\.0\.0\.0/);
    expect(dockerfile).toMatch(/\$\{MCP_HTTP_PORT:-8080\}/);
    expect(dockerfile).not.toMatch(/ARG GITHUB_TOKEN/);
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
