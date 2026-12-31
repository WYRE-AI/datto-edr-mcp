/**
 * Tool-output mappers: allow-list known fields at the top level, then drop
 * credential-like keys. Nested objects and arrays also drop names containing
 * credential, authorization, auth, cookie, session, bearer, apikey, or private.
 */

const TOP_LEVEL_CREDENTIAL_NAME = /token|secret|key|password/i;
const NESTED_CREDENTIAL_NAME =
  /token|secret|key|password|credential|authorization|auth|cookie|session|bearer|apikey|private/i;

/** Fields kept on alert records. */
export const ALERT_ALLOWLIST = [
  "id",
  "name",
  "type",
  "severity",
  "hostname",
  "agentId",
  "organizationId",
  "targetId",
  "locationId",
  "createdOn",
  "archived",
  "mitreId",
  "hostCount",
  "flag",
  "sha1",
  "sha256",
  "path",
  "description",
  "status",
  "source",
  "ruleId",
  "ruleName",
] as const;

/** Fields kept on agent/device records. Credential-like names are still dropped. */
export const AGENT_ALLOWLIST = [
  "id",
  "hostname",
  "name",
  "os",
  "osVersion",
  "osFullName",
  "platform",
  "active",
  "authorized",
  "isolated",
  "version",
  "agentVersion",
  "lastSeenOn",
  "createdOn",
  "organizationId",
  "locationId",
  "targetId",
  "ip",
  "ipstring",
  "macAddress",
  "domain",
  "status",
  "heartbeatOn",
] as const;

/** Fields kept on target-group records. */
export const TARGET_ALLOWLIST = [
  "id",
  "name",
  "description",
  "organizationId",
  "locationId",
  "createdOn",
  "updatedOn",
  "deleted",
] as const;

/** Fields kept on organization records. */
export const ORGANIZATION_ALLOWLIST = [
  "id",
  "name",
  "description",
  "createdOn",
  "updatedOn",
] as const;

/** Fields kept on the Version payload summary. */
export const VERSION_ALLOWLIST = ["version", "name", "apiVersion", "build"] as const;

function isTopLevelCredentialField(name: string): boolean {
  return TOP_LEVEL_CREDENTIAL_NAME.test(name);
}

function isNestedCredentialField(name: string): boolean {
  return NESTED_CREDENTIAL_NAME.test(name);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Recursively drop credential-like keys at every nested object and array level.
 */
export function dropCredentialFields(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => dropCredentialFields(item));
  }
  if (!isPlainObject(value)) return value;
  const out: Record<string, unknown> = {};
  for (const [key, nested] of Object.entries(value)) {
    if (isNestedCredentialField(key)) continue;
    out[key] = dropCredentialFields(nested);
  }
  return out;
}

/** Keep only allow-listed keys, then drop credential-like names. Nested values use the wider deny list. */
export function mapRecord(
  value: unknown,
  allowlist: readonly string[],
): Record<string, unknown> | unknown {
  if (!isPlainObject(value)) return dropCredentialFields(value);
  const allowed = new Set(allowlist);
  const picked: Record<string, unknown> = {};
  for (const [key, nested] of Object.entries(value)) {
    if (!allowed.has(key)) continue;
    if (isTopLevelCredentialField(key)) continue;
    picked[key] = dropCredentialFields(nested);
  }
  return picked;
}

/** Map a list payload (array or single object) through {@link mapRecord}. */
export function mapRecords(value: unknown, allowlist: readonly string[]): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => mapRecord(item, allowlist));
  }
  return mapRecord(value, allowlist);
}
