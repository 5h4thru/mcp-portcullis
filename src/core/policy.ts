import { z } from "zod";
import { scanValueForConcealment, type UnicodeFinding } from "./unicode.js";

export const policyActionSchema = z.enum(["allow", "deny", "require_approval"]);
export type PolicyAction = z.infer<typeof policyActionSchema>;

export const argumentChecksSchema = z
  .object({
    blockPathTraversal: z.boolean().default(true),
    maxArgBytes: z.number().int().min(64).max(262144).default(16384),
    denyRegex: z.record(z.string(), z.string().max(256)).optional(),
    allowRegex: z.record(z.string(), z.string().max(256)).optional(),
    allowValues: z.record(z.string(), z.array(z.string()).min(1)).optional(),
    maxNumber: z.record(z.string(), z.number()).optional(),
    minNumber: z.record(z.string(), z.number()).optional(),
  })
  .strict();

export type ArgumentChecks = z.infer<typeof argumentChecksSchema>;

export const policyRuleSchema = z
  .object({
    id: z.string().min(1).max(64),
    toolPattern: z.string().min(1).max(128),
    action: policyActionSchema,
    argumentChecks: argumentChecksSchema.optional(),
    reason: z.string().max(256).optional(),
  })
  .strict();

export type PolicyRule = z.infer<typeof policyRuleSchema>;

export const policyDocumentSchema = z
  .object({
    version: z.literal("1"),
    serverSlug: z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}$/),
    defaultAction: policyActionSchema.default("deny"),
    rateLimits: z
      .object({
        maxCallsPerMinute: z.number().int().min(1).max(600).default(30),
        maxIdenticalCallsPer30s: z.number().int().min(1).max(60).default(5),
      })
      .strict()
      .default({ maxCallsPerMinute: 30, maxIdenticalCallsPer30s: 5 }),
    rules: z.array(policyRuleSchema).max(200).default([]),
  })
  .strict();

export type PolicyDocument = z.infer<typeof policyDocumentSchema>;

export interface PolicyEvaluationResult {
  action: PolicyAction;
  matchedRuleId: string | null;
  uniformCode: "ALLOWED" | "APPROVAL_REQUIRED" | "POLICY_DENIED";
  uniformMessage: string;
  internalReason: string;
  unicodeFindings: UnicodeFinding[];
}

const PATH_TRAVERSAL_PATTERNS: RegExp[] = [
  /(?:^|[\\/])\.\.(?:[\\/]|$)/, // ../ or ..\
  /(?:^|\s)~[\\/]/, // ~/...
  /\/etc\/(?:passwd|shadow|hosts|sudoers)/i,
  /(?:^|[\\/])\.ssh(?:[\\/]|$)/i,
  /(?:^|[\\/])\.aws[\\/]credentials/i,
  /(?:^|[\\/])\.env(?:\.[a-z0-9_-]+)?$/i,
  /\0/, // Null byte injection
  /^[a-zA-Z]:\\(?:Windows|Users)\\/i,
];

function globToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`);
}

function containsPathTraversal(value: unknown): string | null {
  if (typeof value === "string") {
    for (const pat of PATH_TRAVERSAL_PATTERNS) {
      if (pat.test(value)) {
        return "Argument matched blocked path-traversal or sensitive-file pattern";
      }
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = containsPathTraversal(item);
      if (hit) return hit;
    }
    return null;
  }
  if (value && typeof value === "object") {
    for (const val of Object.values(value as Record<string, unknown>)) {
      const hit = containsPathTraversal(val);
      if (hit) return hit;
    }
  }
  return null;
}

function safeCompileRegex(pattern: string): RegExp | null {
  try {
    // Support inline (?i) prefix cleanly in JS RegExp
    if (pattern.startsWith("(?i)")) {
      return new RegExp(pattern.slice(4), "i");
    }
    return new RegExp(pattern);
  } catch {
    return null;
  }
}

/**
 * Resolves the tool-level policy action (ignoring argument constraints),
 * used at tools/list time to hide denied tools without rejecting require_approval
 * tools that require non-empty arguments at call time.
 */
export function getToolRuleAction(
  policy: PolicyDocument,
  toolName: string,
): { action: PolicyAction; matchedRuleId: string | null } {
  for (const rule of policy.rules) {
    if (globToRegExp(rule.toolPattern).test(toolName)) {
      return { action: rule.action, matchedRuleId: rule.id };
    }
  }
  return { action: policy.defaultAction, matchedRuleId: null };
}

/**
 * Deterministic fail-closed policy evaluator.
 * - First matching rule wins; unmatched tools fall back to `policy.defaultAction` ("deny").
 * - Any blocking hidden Unicode in arguments or failed argument check denies the call.
 * - Model-facing refusal messages remain uniform (`POLICY_DENIED`) to prevent probing.
 */
export function evaluatePolicy(
  policy: PolicyDocument,
  toolName: string,
  args: Record<string, unknown>,
): PolicyEvaluationResult {
  const unicodeScan = scanValueForConcealment(args, `args:${toolName}`);
  if (unicodeScan.hasBlockingFindings) {
    return {
      action: "deny",
      matchedRuleId: null,
      uniformCode: "POLICY_DENIED",
      uniformMessage: "Tool execution is not permitted by gateway policy.",
      internalReason: "Blocking invisible Unicode concealment detected in tool arguments",
      unicodeFindings: unicodeScan.findings,
    };
  }

  let matchedRule: PolicyRule | undefined;
  for (const rule of policy.rules) {
    if (globToRegExp(rule.toolPattern).test(toolName)) {
      matchedRule = rule;
      break;
    }
  }

  if (!matchedRule) {
    const fallback = policy.defaultAction;
    if (fallback === "allow") {
      return {
        action: "allow",
        matchedRuleId: null,
        uniformCode: "ALLOWED",
        uniformMessage: "Allowed by default policy.",
        internalReason: "No rule matched; defaultAction=allow",
        unicodeFindings: unicodeScan.findings,
      };
    }
    if (fallback === "require_approval") {
      return {
        action: "require_approval",
        matchedRuleId: null,
        uniformCode: "APPROVAL_REQUIRED",
        uniformMessage: "Human approval is required before executing this tool.",
        internalReason: "No rule matched; defaultAction=require_approval",
        unicodeFindings: unicodeScan.findings,
      };
    }
    return {
      action: "deny",
      matchedRuleId: null,
      uniformCode: "POLICY_DENIED",
      uniformMessage: "Tool execution is not permitted by gateway policy.",
      internalReason: "Fail-closed defaultAction=deny (no matching rule)",
      unicodeFindings: unicodeScan.findings,
    };
  }

  if (matchedRule.action === "deny") {
    return {
      action: "deny",
      matchedRuleId: matchedRule.id,
      uniformCode: "POLICY_DENIED",
      uniformMessage: "Tool execution is not permitted by gateway policy.",
      internalReason: matchedRule.reason ?? `Denied by rule ${matchedRule.id}`,
      unicodeFindings: unicodeScan.findings,
    };
  }

  // Evaluate deterministic argument constraints
  const checks = matchedRule.argumentChecks ?? {
    blockPathTraversal: true,
    maxArgBytes: 16384,
  };

  const argBytes = Buffer.byteLength(JSON.stringify(args), "utf8");
  if (argBytes > checks.maxArgBytes) {
    return {
      action: "deny",
      matchedRuleId: matchedRule.id,
      uniformCode: "POLICY_DENIED",
      uniformMessage: "Tool execution is not permitted by gateway policy.",
      internalReason: `Arguments (${argBytes}B) exceed maxArgBytes (${checks.maxArgBytes}B)`,
      unicodeFindings: unicodeScan.findings,
    };
  }

  if (checks.blockPathTraversal) {
    const traversalHit = containsPathTraversal(args);
    if (traversalHit) {
      return {
        action: "deny",
        matchedRuleId: matchedRule.id,
        uniformCode: "POLICY_DENIED",
        uniformMessage: "Tool execution is not permitted by gateway policy.",
        internalReason: traversalHit,
        unicodeFindings: unicodeScan.findings,
      };
    }
  }

  if (checks.denyRegex) {
    for (const [field, pattern] of Object.entries(checks.denyRegex)) {
      const val = args[field];
      if (val === undefined || val === null) continue;
      const re = safeCompileRegex(pattern);
      if (!re) {
        // Fail closed on invalid policy regex
        return {
          action: "deny",
          matchedRuleId: matchedRule.id,
          uniformCode: "POLICY_DENIED",
          uniformMessage: "Tool execution is not permitted by gateway policy.",
          internalReason: `Invalid denyRegex on field "${field}" (fail-closed)`,
          unicodeFindings: unicodeScan.findings,
        };
      }
      if (re.test(String(val))) {
        return {
          action: "deny",
          matchedRuleId: matchedRule.id,
          uniformCode: "POLICY_DENIED",
          uniformMessage: "Tool execution is not permitted by gateway policy.",
          internalReason: `Argument "${field}" matched denyRegex`,
          unicodeFindings: unicodeScan.findings,
        };
      }
    }
  }

  if (checks.allowRegex) {
    for (const [field, pattern] of Object.entries(checks.allowRegex)) {
      const val = args[field];
      const re = safeCompileRegex(pattern);
      if (!re || typeof val !== "string" || !re.test(val)) {
        return {
          action: "deny",
          matchedRuleId: matchedRule.id,
          uniformCode: "POLICY_DENIED",
          uniformMessage: "Tool execution is not permitted by gateway policy.",
          internalReason: `Argument "${field}" failed allowRegex check`,
          unicodeFindings: unicodeScan.findings,
        };
      }
    }
  }

  if (checks.allowValues) {
    for (const [field, allowed] of Object.entries(checks.allowValues)) {
      const val = args[field];
      if (typeof val !== "string" || !allowed.includes(val)) {
        return {
          action: "deny",
          matchedRuleId: matchedRule.id,
          uniformCode: "POLICY_DENIED",
          uniformMessage: "Tool execution is not permitted by gateway policy.",
          internalReason: `Argument "${field}" is not in allowValues`,
          unicodeFindings: unicodeScan.findings,
        };
      }
    }
  }

  if (checks.maxNumber) {
    for (const [field, max] of Object.entries(checks.maxNumber)) {
      const val = args[field];
      if (typeof val !== "number" || !Number.isFinite(val) || val > max) {
        return {
          action: "deny",
          matchedRuleId: matchedRule.id,
          uniformCode: "POLICY_DENIED",
          uniformMessage: "Tool execution is not permitted by gateway policy.",
          internalReason: `Argument "${field}" exceeds maxNumber (${max})`,
          unicodeFindings: unicodeScan.findings,
        };
      }
    }
  }

  if (checks.minNumber) {
    for (const [field, min] of Object.entries(checks.minNumber)) {
      const val = args[field];
      if (typeof val !== "number" || !Number.isFinite(val) || val < min) {
        return {
          action: "deny",
          matchedRuleId: matchedRule.id,
          uniformCode: "POLICY_DENIED",
          uniformMessage: "Tool execution is not permitted by gateway policy.",
          internalReason: `Argument "${field}" is below minNumber (${min})`,
          unicodeFindings: unicodeScan.findings,
        };
      }
    }
  }

  if (matchedRule.action === "require_approval") {
    return {
      action: "require_approval",
      matchedRuleId: matchedRule.id,
      uniformCode: "APPROVAL_REQUIRED",
      uniformMessage:
        matchedRule.reason ??
        "Human approval is required before executing this tool.",
      internalReason:
        matchedRule.reason ?? `Approval required by rule ${matchedRule.id}`,
      unicodeFindings: unicodeScan.findings,
    };
  }

  return {
    action: "allow",
    matchedRuleId: matchedRule.id,
    uniformCode: "ALLOWED",
    uniformMessage: "Allowed by policy.",
    internalReason: `Allowed by rule ${matchedRule.id}`,
    unicodeFindings: unicodeScan.findings,
  };
}
