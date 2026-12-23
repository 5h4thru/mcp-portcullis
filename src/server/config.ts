import crypto from "node:crypto";
import { z } from "zod";
import { policyActionSchema, type PolicyAction } from "../core/policy.js";

const booleanString = z
  .string()
  .optional()
  .transform((val) => {
    if (val === undefined) return undefined;
    return val.toLowerCase() === "true";
  });

const csvList = (val: string | undefined): string[] =>
  (val ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

const envSchema = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(8080),
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  PUBLIC_BASE_URL: z
    .string()
    .url()
    .transform((u) => u.replace(/\/+$/, ""))
    .optional(),

  // Owner & OAuth 2.1
  ALLOWED_OWNER_EMAILS: z.string().min(1, "ALLOWED_OWNER_EMAILS is required"),
  GOOGLE_OAUTH_CLIENT_ID: z.string().default(""),
  GOOGLE_OAUTH_CLIENT_SECRET: z.string().default(""),
  PORTCULLIS_SIGNING_KEY: z
    .string()
    .min(32, "PORTCULLIS_SIGNING_KEY must be at least 32 characters")
    .optional(),
  MCP_ACCESS_TOKEN_TTL_SECONDS: z.coerce
    .number()
    .int()
    .min(60)
    .max(86400)
    .default(3600),

  // Storage
  STORE_BACKEND: z.enum(["firestore", "memory"]).optional(),
  GCP_PROJECT_ID: z.string().optional(),
  FIRESTORE_DATABASE_ID: z.string().min(1).default("mcp-portcullis-db"),

  // Policy & Gateway defaults
  DEFAULT_TOOL_ACTION: policyActionSchema.default("deny"),
  APPROVAL_TTL_SECONDS: z.coerce.number().int().min(30).max(3600).default(300),
  MAX_TOOL_CALLS_PER_MINUTE: z.coerce.number().int().min(1).max(600).default(30),
  MAX_APPROVALS_PER_MINUTE: z.coerce.number().int().min(1).max(120).default(10),
  ENABLE_DEMO_UPSTREAM: booleanString,
  UPSTREAM_TIMEOUT_MS: z.coerce.number().int().min(1000).max(60000).default(15000),
  MAX_UPSTREAM_RESPONSE_BYTES: z.coerce
    .number()
    .int()
    .min(1024)
    .max(4_194_304)
    .default(262_144),
});

export interface ServerConfig {
  port: number;
  nodeEnv: "development" | "test" | "production";
  publicBaseUrl: string;
  mcpResourceUrl: string;
  auth: {
    allowedOwnerEmails: Set<string>;
    googleClientId: string;
    googleClientSecret: string;
    signingKey: string;
    accessTokenTtlSeconds: number;
  };
  storage: {
    backend: "firestore" | "memory";
    gcpProjectId?: string;
    firestoreDatabaseId: string;
  };
  gateway: {
    defaultToolAction: PolicyAction;
    approvalTtlSeconds: number;
    maxToolCallsPerMinute: number;
    maxApprovalsPerMinute: number;
    enableDemoUpstream: boolean;
    upstreamTimeoutMs: number;
    maxUpstreamResponseBytes: number;
  };
}

export function loadServerConfig(
  env: NodeJS.ProcessEnv = process.env,
): ServerConfig {
  const parsed = envSchema.parse(env);
  const allowedOwnerEmails = new Set(
    csvList(parsed.ALLOWED_OWNER_EMAILS).map((e) => e.toLowerCase()),
  );
  if (allowedOwnerEmails.size === 0) {
    throw new Error("ALLOWED_OWNER_EMAILS must contain at least one email");
  }

  const defaultBackend = parsed.NODE_ENV === "test" ? "memory" : "firestore";
  const publicBaseUrl =
    parsed.PUBLIC_BASE_URL ?? `http://localhost:${parsed.PORT}`;
  const signingKey =
    parsed.PORTCULLIS_SIGNING_KEY ?? crypto.randomBytes(32).toString("base64url");

  return {
    port: parsed.PORT,
    nodeEnv: parsed.NODE_ENV,
    publicBaseUrl,
    mcpResourceUrl: `${publicBaseUrl}/mcp`,
    auth: {
      allowedOwnerEmails,
      googleClientId: parsed.GOOGLE_OAUTH_CLIENT_ID,
      googleClientSecret: parsed.GOOGLE_OAUTH_CLIENT_SECRET,
      signingKey,
      accessTokenTtlSeconds: parsed.MCP_ACCESS_TOKEN_TTL_SECONDS,
    },
    storage: {
      backend: parsed.STORE_BACKEND ?? defaultBackend,
      gcpProjectId: parsed.GCP_PROJECT_ID,
      firestoreDatabaseId: parsed.FIRESTORE_DATABASE_ID,
    },
    gateway: {
      defaultToolAction: parsed.DEFAULT_TOOL_ACTION,
      approvalTtlSeconds: parsed.APPROVAL_TTL_SECONDS,
      maxToolCallsPerMinute: parsed.MAX_TOOL_CALLS_PER_MINUTE,
      maxApprovalsPerMinute: parsed.MAX_APPROVALS_PER_MINUTE,
      enableDemoUpstream: parsed.ENABLE_DEMO_UPSTREAM ?? true,
      upstreamTimeoutMs: parsed.UPSTREAM_TIMEOUT_MS,
      maxUpstreamResponseBytes: parsed.MAX_UPSTREAM_RESPONSE_BYTES,
    },
  };
}
