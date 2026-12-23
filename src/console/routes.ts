import { Router, type Response } from "express";
import type { Logger } from "pino";
import { z } from "zod";
import { verifyLedger } from "../core/ledger.js";
import { approveRepinTool, computeToolDiff } from "../core/pinning.js";
import { policyDocumentSchema } from "../core/policy.js";
import { validateUpstreamUrlSyntax } from "../core/ssrf.js";
import {
  DEMO_SERVER_SLUG,
  type AttackPlaygroundUpstream,
} from "../demo/playground.js";
import type { ServerConfig } from "../server/config.js";
import type { ApprovalTicketStatus, PortcullisStore } from "../store/types.js";
import type { ConsoleAuthenticatedRequest } from "./auth.js";

const registerServerSchema = z
  .object({
    slug: z.string().regex(/^[a-z0-9][a-z0-9-]{1,48}$/),
    name: z.string().min(1).max(100),
    upstreamUrl: z.string().url(),
    authHeaderName: z.string().min(1).max(64).optional(),
    authHeaderValue: z.string().min(1).max(512).optional(),
  })
  .strict();

const demoToggleSchema = z
  .object({
    simulateRugPull: z.boolean().optional(),
    injectHiddenUnicode: z.boolean().optional(),
    leakMockAwsKey: z.boolean().optional(),
  })
  .strict();

export function createConsoleRouter(params: {
  config: ServerConfig;
  store: PortcullisStore;
  logger: Logger;
  demoUpstream?: AttackPlaygroundUpstream;
  simulateDemoCall?: (params: {
    action: "list" | "read" | "transfer" | "delete";
    actorEmail: string;
  }) => Promise<unknown>;
}): Router {
  const { config, store, logger, demoUpstream, simulateDemoCall } = params;
  const router = Router();

  // Authenticated operator profile
  router.get("/me", (req: ConsoleAuthenticatedRequest, res: Response) => {
    res.json({
      user: req.consoleUser,
      gatewayBaseUrl: config.publicBaseUrl,
      demoEnabled: config.gateway.enableDemoUpstream,
    });
  });

  // --- Upstream Servers ---
  router.get("/servers", async (_req, res: Response) => {
    const servers = await store.listUpstreamServers();
    res.json({
      servers: servers.map((s) => ({
        slug: s.slug,
        name: s.name,
        kind: s.kind,
        upstreamUrl: s.upstreamUrl,
        hasAuthHeader: Boolean(s.authHeaderName && s.authHeaderValue),
        enabled: s.enabled,
        mcpEndpoint: `${config.publicBaseUrl}/mcp/${s.slug}`,
        createdAt: s.createdAt,
        updatedAt: s.updatedAt,
      })),
    });
  });

  router.post("/servers", async (req: ConsoleAuthenticatedRequest, res: Response) => {
    const parsed = registerServerSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "validation_error", issues: parsed.error.issues });
      return;
    }

    if (parsed.data.slug === DEMO_SERVER_SLUG) {
      res.status(409).json({ error: "reserved_slug", message: "Reserved for built-in Attack Playground" });
      return;
    }

    const ssrfCheck = validateUpstreamUrlSyntax(parsed.data.upstreamUrl);
    if (!ssrfCheck.valid || !ssrfCheck.normalizedUrl) {
      res.status(400).json({ error: "unsafe_upstream_url", message: ssrfCheck.reason });
      return;
    }

    const nowIso = new Date().toISOString();
    await store.saveUpstreamServer({
      slug: parsed.data.slug,
      name: parsed.data.name,
      kind: "http",
      upstreamUrl: ssrfCheck.normalizedUrl,
      authHeaderName: parsed.data.authHeaderName,
      authHeaderValue: parsed.data.authHeaderValue,
      enabled: true,
      ownerEmail: req.consoleUser!.email,
      createdAt: nowIso,
      updatedAt: nowIso,
    });

    logger.info({ action: "server_registered", slug: parsed.data.slug });
    res.status(201).json({
      slug: parsed.data.slug,
      mcpEndpoint: `${config.publicBaseUrl}/mcp/${parsed.data.slug}`,
    });
  });

  router.delete("/servers/:slug", async (req: ConsoleAuthenticatedRequest, res: Response) => {
    const rawSlug = req.params.slug;
    const slug = Array.isArray(rawSlug) ? (rawSlug[0] ?? "") : (rawSlug ?? "");
    if (slug === DEMO_SERVER_SLUG) {
      res.status(400).json({ error: "cannot_delete_demo" });
      return;
    }
    const deleted = await store.deleteUpstreamServer(slug);
    if (!deleted) {
      res.status(404).json({ error: "not_found" });
      return;
    }
    res.status(200).json({ deleted: true, slug });
  });

  // --- Policies ---
  router.get("/servers/:slug/policy", async (req, res: Response) => {
    const rawSlug = req.params.slug;
    const slug = Array.isArray(rawSlug) ? (rawSlug[0] ?? "") : (rawSlug ?? "");
    const policy = await store.getPolicy(slug);
    if (!policy) {
      res.status(404).json({ error: "policy_not_found" });
      return;
    }
    res.json({ policy });
  });

  router.put("/servers/:slug/policy", async (req, res: Response) => {
    const rawSlug = req.params.slug;
    const slug = Array.isArray(rawSlug) ? (rawSlug[0] ?? "") : (rawSlug ?? "");
    const parsed = policyDocumentSchema.safeParse({
      ...(req.body as Record<string, unknown>),
      serverSlug: slug,
    });
    if (!parsed.success) {
      res.status(400).json({ error: "invalid_policy", issues: parsed.error.issues });
      return;
    }
    await store.savePolicy(parsed.data);
    res.json({ policy: parsed.data });
  });

  // --- Tool Pins & Rug-Pull Visual Diffs ---
  router.get("/servers/:slug/pins", async (req, res: Response) => {
    const rawSlug = req.params.slug;
    const slug = Array.isArray(rawSlug) ? (rawSlug[0] ?? "") : (rawSlug ?? "");
    const pins = await store.listToolPins(slug);
    res.json({
      pins: pins.map((pin) => ({
        ...pin,
        diff:
          pin.status === "quarantined"
            ? computeToolDiff(pin.approvedSnapshot, pin.latestSnapshot)
            : null,
      })),
    });
  });

  router.post(
    "/servers/:slug/pins/:toolName/repin",
    async (req: ConsoleAuthenticatedRequest, res: Response) => {
      const rawSlug = req.params.slug;
      const slug = Array.isArray(rawSlug) ? (rawSlug[0] ?? "") : (rawSlug ?? "");
      const rawTool = req.params.toolName;
      const toolName = Array.isArray(rawTool) ? (rawTool[0] ?? "") : (rawTool ?? "");

      const pin = await store.getToolPin(slug, toolName);
      if (!pin) {
        res.status(404).json({ error: "pin_not_found" });
        return;
      }

      try {
        const nowIso = new Date().toISOString();
        const repinned = approveRepinTool(pin, req.consoleUser!.email, nowIso);
        await store.saveToolPin(repinned);
        await store.appendLedgerEntry({
          timestamp: nowIso,
          serverSlug: slug,
          toolName,
          actorEmail: req.consoleUser!.email,
          clientId: "console",
          decision: "approved",
          reasonCode: "HUMAN_REPINNED_TOOL",
          argsHash: repinned.schemaHash,
        });
        res.json({ pin: repinned });
      } catch (err) {
        res.status(400).json({
          error: "repin_blocked",
          message: err instanceof Error ? err.message : "Cannot re-pin tool",
        });
      }
    },
  );

  // --- Live Out-of-Band HITL Approval Queue ---
  router.get("/approvals", async (req, res: Response) => {
    const statusParam =
      typeof req.query.status === "string"
        ? (req.query.status as ApprovalTicketStatus)
        : undefined;
    const tickets = await store.listApprovalTickets({
      status: statusParam,
      limit: 100,
    });
    res.json({ tickets });
  });

  router.post(
    "/approvals/:ticketId/approve",
    async (req: ConsoleAuthenticatedRequest, res: Response) => {
      const rawId = req.params.ticketId;
      const ticketId = Array.isArray(rawId) ? (rawId[0] ?? "") : (rawId ?? "");
      const nowIso = new Date().toISOString();
      const updated = await store.decideApprovalTicket({
        ticketId,
        decision: "approved",
        decidedByEmail: req.consoleUser!.email,
        nowIso,
      });
      if (!updated) {
        res.status(404).json({ error: "ticket_not_pending_or_expired" });
        return;
      }
      await store.appendLedgerEntry({
        timestamp: nowIso,
        serverSlug: updated.serverSlug,
        toolName: updated.toolName,
        actorEmail: req.consoleUser!.email,
        clientId: "console",
        decision: "approved",
        reasonCode: "HUMAN_APPROVED",
        argsHash: updated.argsHash,
      });
      res.json({ ticket: updated });
    },
  );

  router.post(
    "/approvals/:ticketId/deny",
    async (req: ConsoleAuthenticatedRequest, res: Response) => {
      const rawId = req.params.ticketId;
      const ticketId = Array.isArray(rawId) ? (rawId[0] ?? "") : (rawId ?? "");
      const nowIso = new Date().toISOString();
      const updated = await store.decideApprovalTicket({
        ticketId,
        decision: "denied",
        decidedByEmail: req.consoleUser!.email,
        nowIso,
      });
      if (!updated) {
        res.status(404).json({ error: "ticket_not_pending_or_expired" });
        return;
      }
      await store.appendLedgerEntry({
        timestamp: nowIso,
        serverSlug: updated.serverSlug,
        toolName: updated.toolName,
        actorEmail: req.consoleUser!.email,
        clientId: "console",
        decision: "denied_by_human",
        reasonCode: "HUMAN_DENIED",
        argsHash: updated.argsHash,
      });
      res.json({ ticket: updated });
    },
  );

  // --- Hash-Chained Audit Ledger & Offline Verifier ---
  router.get("/ledger", async (req, res: Response) => {
    const limit = Math.min(Number(req.query.limit ?? 200) || 200, 1000);
    const entries = await store.listLedgerEntries(limit);
    res.json({ entries });
  });

  router.get("/ledger/verify", async (_req, res: Response) => {
    const entries = await store.listLedgerEntries(1000);
    const verification = verifyLedger(entries);
    res.json({ verification });
  });

  router.get("/ledger/export", async (_req, res: Response) => {
    const entries = await store.listLedgerEntries(1000);
    res.setHeader(
      "Content-Disposition",
      'attachment; filename="portcullis-audit-ledger.json"',
    );
    res.json({
      exportedAt: new Date().toISOString(),
      entries,
    });
  });

  // --- Built-In Attack Playground Toggles ---
  router.get("/demo/attacks", (_req, res: Response) => {
    if (!config.gateway.enableDemoUpstream || !demoUpstream) {
      res.status(404).json({ error: "demo_disabled" });
      return;
    }
    res.json({ toggles: demoUpstream.getToggles() });
  });

  router.put("/demo/attacks", (req, res: Response) => {
    if (!config.gateway.enableDemoUpstream || !demoUpstream) {
      res.status(404).json({ error: "demo_disabled" });
      return;
    }
    const parsed = demoToggleSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: "invalid_toggles", issues: parsed.error.issues });
      return;
    }
    const toggles = demoUpstream.setToggles(parsed.data);
    res.json({ toggles });
  });

  const simulateSchema = z
    .object({
      action: z.enum(["list", "read", "transfer", "delete"]),
    })
    .strict();

  router.post(
    "/demo/simulate",
    async (req: ConsoleAuthenticatedRequest, res: Response) => {
      if (!config.gateway.enableDemoUpstream || !simulateDemoCall) {
        res.status(404).json({ error: "demo_disabled" });
        return;
      }
      const parsed = simulateSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: "invalid_action" });
        return;
      }
      const response = await simulateDemoCall({
        action: parsed.data.action,
        actorEmail: req.consoleUser!.email,
      });
      res.json({ response });
    },
  );

  return router;
}
