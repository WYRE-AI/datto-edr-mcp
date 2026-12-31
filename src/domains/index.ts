import type { DomainHandler } from "../utils/types.js";
import { edrHandler } from "./edr.js";

/** The only domain for the Datto EDR connector. */
export const domains = ["edr"] as const;

/** Registered domain name for this connector (`"edr"` only in v1). */
export type DomainName = (typeof domains)[number];

/** Return the registered domain names for this server. */
export function getAvailableDomains(): DomainName[] {
  return [...domains];
}

/**
 * Resolve a domain handler.
 * Unknown names are excluded by {@link DomainName}; the exhaustive default
 * still throws if a new variant is added without a handler.
 */
export async function getDomainHandler(domain: DomainName): Promise<DomainHandler> {
  switch (domain) {
    case "edr":
      return edrHandler;
    default: {
      const _exhaustive: never = domain;
      throw new Error(`Unknown domain: ${String(_exhaustive)}`);
    }
  }
}

/** All tools exposed by this server. */
export function listAllTools() {
  return edrHandler.tools;
}

/**
 * Dispatch a tool call by name.
 * Unknown tools return an error result listing the available tool names.
 */
export async function dispatchTool(name: string, args: Record<string, unknown>) {
  if (edrHandler.tools.some((t) => t.name === name)) {
    return edrHandler.handle(name, args);
  }
  return {
    content: [
      {
        type: "text" as const,
        text: `Unknown tool: ${name}. Available: ${edrHandler.tools.map((t) => t.name).join(", ")}.`,
      },
    ],
    isError: true,
  };
}
