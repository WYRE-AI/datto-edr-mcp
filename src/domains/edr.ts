/**
 * Datto EDR read-only tools (LoopBack GET with limit/skip pagination).
 */

import type { DomainHandler } from "../utils/types.js";
import { getClient } from "../utils/client.js";
import {
  DattoEdrApiError,
  MAX_PAGE_SIZE,
  TOOL_DEADLINE_MS,
  type LoopBackFilter,
} from "../sdk/datto-edr-client.js";
import {
  json,
  optionalInt,
  optionalIsoString,
  optionalString,
  rejectUnknownArgs,
  requiredString,
  tool,
  toolError,
  UNTRUSTED_DATA_NOTICE,
} from "./common.js";
import {
  AGENT_ALLOWLIST,
  ALERT_ALLOWLIST,
  ORGANIZATION_ALLOWLIST,
  TARGET_ALLOWLIST,
  VERSION_ALLOWLIST,
  dropCredentialFields,
  mapRecord,
  mapRecords,
} from "./redact.js";

const SEVERITIES = ["low", "medium", "high", "critical"] as const;

const LIST_ALERTS_ARGS = ["since", "severity", "target_group_id", "limit", "skip"] as const;
const GET_ALERT_ARGS = ["id"] as const;
const LIST_DEVICES_ARGS = ["target_group_id", "limit", "skip"] as const;
const GET_DEVICE_ARGS = ["id"] as const;
const LIST_TARGET_GROUPS_ARGS = ["limit", "skip"] as const;
const LIST_ORGS_ARGS = ["limit", "skip"] as const;
const STATUS_ARGS = [] as const;

function mapToolError(error: unknown): ReturnType<typeof toolError> {
  if (error instanceof DattoEdrApiError) {
    // Fixed operator message plus vendor status/code. Never includes response body.
    return toolError(`${error.message} (HTTP ${error.status} ${error.code})`);
  }
  if (error instanceof Error) {
    return toolError(error.message);
  }
  return toolError("Datto EDR request failed");
}

function pageArgs(args: Record<string, unknown>): { limit: number; skip: number } {
  return {
    limit: optionalInt(args, "limit", 1, MAX_PAGE_SIZE, 25) ?? 25,
    skip: optionalInt(args, "skip", 0, Number.MAX_SAFE_INTEGER, 0) ?? 0,
  };
}

function buildAlertWhere(args: Record<string, unknown>): Record<string, unknown> {
  const where: Record<string, unknown> = { archived: false };

  const since = optionalIsoString(args, "since");
  if (since) {
    where.createdOn = { gte: since };
  }

  const severity = optionalString(args, "severity");
  if (severity) {
    const normalized = severity.toLowerCase();
    if (!(SEVERITIES as readonly string[]).includes(normalized)) {
      throw new Error(`severity must be one of: ${SEVERITIES.join(", ")}`);
    }
    where.severity = normalized;
  }

  const targetGroupId = optionalString(args, "target_group_id");
  if (targetGroupId) {
    // Infocyte models commonly scope by targetId (Addresses, Boxes). Alerts
    // may expose the same field on modern tenants; documented in SPEC.md.
    where.targetId = targetGroupId;
  }

  return where;
}

/**
 * Datto EDR domain handler: lists the seven read-only `datto_edr_*` tools and
 * dispatches validated arguments to the LoopBack client.
 */
export const edrHandler: DomainHandler = {
  tools: [
    tool(
      "datto_edr_list_alerts",
      `List Datto EDR alerts (GET /api/Alerts) newest-capable via LoopBack filter. Defaults to archived=false. Optional filters: since (createdOn gte), severity (low|medium|high|critical), target_group_id (where targetId). Pagination: limit (1–${MAX_PAGE_SIZE}, default 25) and skip. ${UNTRUSTED_DATA_NOTICE}`,
      {
        since: {
          type: "string",
          description: "ISO-8601 lower bound on alert createdOn (inclusive).",
        },
        severity: {
          type: "string",
          enum: [...SEVERITIES],
          description: "Alert severity filter (LoopBack where.severity).",
        },
        target_group_id: {
          type: "string",
          description: "Target group id; applied as where.targetId when set.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: MAX_PAGE_SIZE,
          description: `Page size (max ${MAX_PAGE_SIZE}).`,
        },
        skip: {
          type: "integer",
          minimum: 0,
          description: "LoopBack skip offset.",
        },
      },
    ),
    tool(
      "datto_edr_get_alert",
      `Fetch one Datto EDR alert by id (GET /api/Alerts/{id}). ${UNTRUSTED_DATA_NOTICE}`,
      {
        id: { type: "string", description: "Alert id (GUID)." },
      },
      ["id"],
    ),
    tool(
      "datto_edr_list_devices",
      `List Datto EDR agents/devices (GET /api/Agents, or GET /api/Targets/{id}/agents when target_group_id is set). Pagination: limit (1–${MAX_PAGE_SIZE}) and skip. ${UNTRUSTED_DATA_NOTICE}`,
      {
        target_group_id: {
          type: "string",
          description: "When set, list agents related to this target group.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: MAX_PAGE_SIZE,
          description: `Page size (max ${MAX_PAGE_SIZE}).`,
        },
        skip: {
          type: "integer",
          minimum: 0,
          description: "LoopBack skip offset.",
        },
      },
    ),
    tool(
      "datto_edr_get_device",
      `Fetch one Datto EDR agent/device by id (GET /api/Agents/{id}). ${UNTRUSTED_DATA_NOTICE}`,
      {
        id: { type: "string", description: "Agent id (GUID)." },
      },
      ["id"],
    ),
    tool(
      "datto_edr_list_target_groups",
      `List Datto EDR target groups (GET /api/Targets). Pagination: limit (1–${MAX_PAGE_SIZE}) and skip. ${UNTRUSTED_DATA_NOTICE}`,
      {
        limit: {
          type: "integer",
          minimum: 1,
          maximum: MAX_PAGE_SIZE,
          description: `Page size (max ${MAX_PAGE_SIZE}).`,
        },
        skip: {
          type: "integer",
          minimum: 0,
          description: "LoopBack skip offset.",
        },
      },
    ),
    tool(
      "datto_edr_list_organizations",
      `List Datto EDR organizations/companies (GET /api/Organizations). Pagination: limit (1–${MAX_PAGE_SIZE}) and skip. ${UNTRUSTED_DATA_NOTICE}`,
      {
        limit: {
          type: "integer",
          minimum: 1,
          maximum: MAX_PAGE_SIZE,
          description: `Page size (max ${MAX_PAGE_SIZE}).`,
        },
        skip: {
          type: "integer",
          minimum: 0,
          description: "LoopBack skip offset.",
        },
      },
    ),
    tool(
      "datto_edr_get_status",
      `Validate credentials with a cheap GET /api/Version call. Returns ok and a redacted version payload summary (no token). ${UNTRUSTED_DATA_NOTICE}`,
      {},
    ),
  ],

  async handle(toolName: string, args: Record<string, unknown>) {
    try {
      switch (toolName) {
        case "datto_edr_list_alerts":
          return await listAlerts(args);
        case "datto_edr_get_alert":
          return await getAlert(args);
        case "datto_edr_list_devices":
          return await listDevices(args);
        case "datto_edr_get_device":
          return await getDevice(args);
        case "datto_edr_list_target_groups":
          return await listTargetGroups(args);
        case "datto_edr_list_organizations":
          return await listOrganizations(args);
        case "datto_edr_get_status":
          return await getStatus(args);
        default: {
          const _exhaustive: never = toolName as never;
          return toolError(`Unknown tool: ${String(_exhaustive)}`);
        }
      }
    } catch (error) {
      return mapToolError(error);
    }
  },
};

async function listAlerts(args: Record<string, unknown>) {
  rejectUnknownArgs(args, LIST_ALERTS_ARGS);
  const { limit, skip } = pageArgs(args);
  const where = buildAlertWhere(args);
  const filter: LoopBackFilter = {
    where,
    limit,
    skip,
    order: "createdOn DESC",
  };
  const client = getClient();
  const page = await client.listAlerts(filter, Date.now() + TOOL_DEADLINE_MS);
  return json({
    tool: "datto_edr_list_alerts",
    ...page,
    data: mapRecords(page.data, ALERT_ALLOWLIST) as unknown[],
    filters: {
      since: optionalIsoString(args, "since") ?? null,
      severity: optionalString(args, "severity")?.toLowerCase() ?? null,
      target_group_id: optionalString(args, "target_group_id") ?? null,
      archived: false,
    },
  });
}

async function getAlert(args: Record<string, unknown>) {
  rejectUnknownArgs(args, GET_ALERT_ARGS);
  const id = requiredString(args, "id");
  const client = getClient();
  const alert = await client.getAlert(id, Date.now() + TOOL_DEADLINE_MS);
  return json({ tool: "datto_edr_get_alert", data: mapRecord(alert, ALERT_ALLOWLIST) });
}

async function listDevices(args: Record<string, unknown>) {
  rejectUnknownArgs(args, LIST_DEVICES_ARGS);
  const { limit, skip } = pageArgs(args);
  const targetGroupId = optionalString(args, "target_group_id");
  const filter: LoopBackFilter = { limit, skip, order: "id ASC" };
  const client = getClient();
  const page = targetGroupId
    ? await client.listAgentsForTarget(targetGroupId, filter, Date.now() + TOOL_DEADLINE_MS)
    : await client.listAgents(filter, Date.now() + TOOL_DEADLINE_MS);
  return json({
    tool: "datto_edr_list_devices",
    ...page,
    data: mapRecords(page.data, AGENT_ALLOWLIST) as unknown[],
    filters: { target_group_id: targetGroupId ?? null },
  });
}

async function getDevice(args: Record<string, unknown>) {
  rejectUnknownArgs(args, GET_DEVICE_ARGS);
  const id = requiredString(args, "id");
  const client = getClient();
  const device = await client.getAgent(id, Date.now() + TOOL_DEADLINE_MS);
  return json({ tool: "datto_edr_get_device", data: mapRecord(device, AGENT_ALLOWLIST) });
}

async function listTargetGroups(args: Record<string, unknown>) {
  rejectUnknownArgs(args, LIST_TARGET_GROUPS_ARGS);
  const { limit, skip } = pageArgs(args);
  const client = getClient();
  const page = await client.listTargets(
    { limit, skip, order: "name ASC" },
    Date.now() + TOOL_DEADLINE_MS,
  );
  return json({
    tool: "datto_edr_list_target_groups",
    ...page,
    data: mapRecords(page.data, TARGET_ALLOWLIST) as unknown[],
  });
}

async function listOrganizations(args: Record<string, unknown>) {
  rejectUnknownArgs(args, LIST_ORGS_ARGS);
  const { limit, skip } = pageArgs(args);
  const client = getClient();
  const page = await client.listOrganizations(
    { limit, skip, order: "name ASC" },
    Date.now() + TOOL_DEADLINE_MS,
  );
  return json({
    tool: "datto_edr_list_organizations",
    ...page,
    data: mapRecords(page.data, ORGANIZATION_ALLOWLIST) as unknown[],
  });
}

async function getStatus(args: Record<string, unknown>) {
  rejectUnknownArgs(args, STATUS_ARGS);
  const client = getClient();
  const version = await client.getVersion(Date.now() + TOOL_DEADLINE_MS);
  let summary: unknown = null;
  if (version !== null && typeof version === "object") {
    const mapped = mapRecord(version, VERSION_ALLOWLIST) as Record<string, unknown>;
    const keys = Object.keys(dropCredentialFields(version) as Record<string, unknown>).slice(0, 20);
    summary = {
      ...(typeof mapped.version === "string" ? { version: mapped.version } : {}),
      ...(typeof mapped.name === "string" ? { name: mapped.name } : {}),
      keys,
    };
  } else if (typeof version === "string" || typeof version === "number") {
    summary = { value: version };
  }
  return json({
    tool: "datto_edr_get_status",
    ok: true,
    tenant_origin: client.tenantOrigin,
    version: summary,
  });
}
