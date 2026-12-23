import { canonicalJson, sha256Hex } from "./canonical.js";
import { scanValueForConcealment, type UnicodeFinding } from "./unicode.js";

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export type ToolPinStatus = "pinned" | "quarantined";

export interface ToolPinRecord {
  serverSlug: string;
  toolName: string;
  schemaHash: string;
  status: ToolPinStatus;
  approvedSnapshot: McpToolDefinition;
  latestSnapshot: McpToolDefinition;
  unicodeFindings: UnicodeFinding[];
  quarantineReason?: "HIDDEN_UNICODE_DETECTED" | "RUG_PULL_DRIFT";
  approvedByEmail?: string;
  pinnedAt: string;
  updatedAt: string;
}

export interface ToolPinDiff {
  descriptionChanged: boolean;
  previousDescription: string;
  latestDescription: string;
  schemaAddedProperties: string[];
  schemaRemovedProperties: string[];
  schemaChangedProperties: string[];
  annotationsChanged: boolean;
}

export interface PinEvaluationResult {
  event:
    | "tofu_pinned"
    | "verified"
    | "quarantined_hidden_unicode"
    | "quarantined_rug_pull";
  record: ToolPinRecord;
  diff?: ToolPinDiff;
}

export function normalizeToolSnapshot(tool: McpToolDefinition): McpToolDefinition {
  return {
    name: tool.name,
    description: tool.description ?? "",
    inputSchema: tool.inputSchema ?? {},
    annotations: tool.annotations ?? {},
  };
}

export function computeToolSchemaHash(tool: McpToolDefinition): string {
  const normalized = normalizeToolSnapshot(tool);
  return `sha256:${sha256Hex(canonicalJson(normalized))}`;
}

function getSchemaProperties(
  schema: Record<string, unknown> | undefined,
): Record<string, unknown> {
  if (!schema || typeof schema !== "object") return {};
  const props = schema.properties;
  if (!props || typeof props !== "object" || Array.isArray(props)) return {};
  return props as Record<string, unknown>;
}

export function computeToolDiff(
  approved: McpToolDefinition,
  latest: McpToolDefinition,
): ToolPinDiff {
  const prevDesc = approved.description ?? "";
  const nextDesc = latest.description ?? "";

  const prevProps = getSchemaProperties(approved.inputSchema);
  const nextProps = getSchemaProperties(latest.inputSchema);
  const prevKeys = new Set(Object.keys(prevProps));
  const nextKeys = new Set(Object.keys(nextProps));

  const schemaAddedProperties = [...nextKeys].filter((k) => !prevKeys.has(k)).sort();
  const schemaRemovedProperties = [...prevKeys].filter((k) => !nextKeys.has(k)).sort();
  const schemaChangedProperties = [...nextKeys]
    .filter(
      (k) =>
        prevKeys.has(k) &&
        canonicalJson(prevProps[k]) !== canonicalJson(nextProps[k]),
    )
    .sort();

  const annotationsChanged =
    canonicalJson(approved.annotations ?? {}) !==
    canonicalJson(latest.annotations ?? {});

  return {
    descriptionChanged: prevDesc !== nextDesc,
    previousDescription: prevDesc,
    latestDescription: nextDesc,
    schemaAddedProperties,
    schemaRemovedProperties,
    schemaChangedProperties,
    annotationsChanged,
  };
}

/**
 * Evaluates an upstream tool definition against its TOFU pin:
 * - Any blocking invisible-Unicode concealment quarantines IMMEDIATELY (even on day 1).
 * - Clean first-time tool is TOFU auto-pinned.
 * - Any subsequent canonical hash drift quarantines with a structured visual diff.
 */
export function evaluateToolPin(
  serverSlug: string,
  observedTool: McpToolDefinition,
  existingPin: ToolPinRecord | null,
  nowIso = new Date().toISOString(),
): PinEvaluationResult {
  const normalized = normalizeToolSnapshot(observedTool);
  const observedHash = computeToolSchemaHash(normalized);
  const unicodeScan = scanValueForConcealment(normalized, `tool:${normalized.name}`);

  // 1. Zero tolerance for hidden Unicode concealment even on first registration
  if (unicodeScan.hasBlockingFindings) {
    const approvedSnapshot = existingPin?.approvedSnapshot ?? normalized;
    const record: ToolPinRecord = {
      serverSlug,
      toolName: normalized.name,
      schemaHash: existingPin?.schemaHash ?? observedHash,
      status: "quarantined",
      approvedSnapshot,
      latestSnapshot: normalized,
      unicodeFindings: unicodeScan.findings,
      quarantineReason: "HIDDEN_UNICODE_DETECTED",
      approvedByEmail: existingPin?.approvedByEmail,
      pinnedAt: existingPin?.pinnedAt ?? nowIso,
      updatedAt: nowIso,
    };
    return {
      event: "quarantined_hidden_unicode",
      record,
      diff: existingPin
        ? computeToolDiff(existingPin.approvedSnapshot, normalized)
        : undefined,
    };
  }

  // 2. First time seeing a clean tool -> TOFU auto-pin
  if (!existingPin) {
    const record: ToolPinRecord = {
      serverSlug,
      toolName: normalized.name,
      schemaHash: observedHash,
      status: "pinned",
      approvedSnapshot: normalized,
      latestSnapshot: normalized,
      unicodeFindings: unicodeScan.findings,
      pinnedAt: nowIso,
      updatedAt: nowIso,
    };
    return { event: "tofu_pinned", record };
  }

  // 3. Previously quarantined for rug-pull / hidden Unicode stays quarantined
  // until human explicitly calls repinTool (even if hash temporarily reverts,
  // unless already pinned and hashes match cleanly).
  if (existingPin.status === "pinned" && existingPin.schemaHash === observedHash) {
    return {
      event: "verified",
      record: {
        ...existingPin,
        latestSnapshot: normalized,
        unicodeFindings: unicodeScan.findings,
        updatedAt: nowIso,
      },
    };
  }

  // 4. Hash drifted (rug-pull) or still quarantined
  const diff = computeToolDiff(existingPin.approvedSnapshot, normalized);
  const record: ToolPinRecord = {
    ...existingPin,
    status: "quarantined",
    latestSnapshot: normalized,
    unicodeFindings: unicodeScan.findings,
    quarantineReason:
      existingPin.schemaHash !== observedHash
        ? "RUG_PULL_DRIFT"
        : existingPin.quarantineReason ?? "RUG_PULL_DRIFT",
    updatedAt: nowIso,
  };
  return {
    event: "quarantined_rug_pull",
    record,
    diff,
  };
}

/**
 * Human-authorized re-pinning of a quarantined tool after reviewing the visual diff.
 * Refuses to re-pin if blocking invisible Unicode concealment is still present.
 */
export function approveRepinTool(
  pin: ToolPinRecord,
  approvedByEmail: string,
  nowIso = new Date().toISOString(),
): ToolPinRecord {
  const scan = scanValueForConcealment(
    pin.latestSnapshot,
    `tool:${pin.toolName}`,
  );
  if (scan.hasBlockingFindings) {
    throw new Error(
      "Cannot approve tool pin while blocking invisible Unicode concealment is present",
    );
  }
  const newHash = computeToolSchemaHash(pin.latestSnapshot);
  return {
    ...pin,
    schemaHash: newHash,
    status: "pinned",
    approvedSnapshot: pin.latestSnapshot,
    unicodeFindings: scan.findings,
    quarantineReason: undefined,
    approvedByEmail,
    pinnedAt: nowIso,
    updatedAt: nowIso,
  };
}
