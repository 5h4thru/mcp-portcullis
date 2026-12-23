import crypto from "node:crypto";

/**
 * Produces deterministic JSON serialization with recursively sorted object keys.
 * Undefined object properties are omitted; array element order is preserved.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  const entries = keys.map(
    (k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`,
  );
  return `{${entries.join(",")}}`;
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

export function computeArgsHash(
  serverSlug: string,
  toolName: string,
  args: Record<string, unknown>,
): string {
  const payload = `${serverSlug}\0${toolName}\0${canonicalJson(args)}`;
  return `sha256:${sha256Hex(payload)}`;
}
