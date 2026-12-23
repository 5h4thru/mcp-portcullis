import express, { type Express } from "express";
import type { Logger } from "pino";
import {
  createRequireConsoleAuth,
  FirebaseConsoleTokenVerifier,
  type ConsoleTokenVerifier,
} from "../console/auth.js";
import { createConsoleRouter } from "../console/routes.js";
import { CircuitBreaker } from "../core/circuit-breaker.js";
import {
  AttackPlaygroundUpstream,
  createDefaultDemoPolicy,
  DEMO_SERVER_SLUG,
  type UpstreamClient,
} from "../demo/playground.js";
import { createGatewayRouter } from "../gateway/proxy.js";
import {
  createOAuthRouters,
  createRequireMcpAuth,
} from "../oauth/routes.js";
import {
  OAuthService,
  type GoogleOAuthVerifier,
} from "../oauth/service.js";
import type {
  PortcullisStore,
  UpstreamServerRecord,
} from "../store/types.js";
import type { ServerConfig } from "./config.js";

export interface CreatePortcullisAppOptions {
  config: ServerConfig;
  store: PortcullisStore;
  logger: Logger;
  googleVerifier?: GoogleOAuthVerifier;
  consoleTokenVerifier?: ConsoleTokenVerifier;
  demoUpstream?: AttackPlaygroundUpstream;
  circuitBreaker?: CircuitBreaker;
  upstreamFactory?: (server: UpstreamServerRecord) => UpstreamClient;
}

export async function seedDemoServerIfEnabled(
  config: ServerConfig,
  store: PortcullisStore,
): Promise<void> {
  if (!config.gateway.enableDemoUpstream) return;
  const existing = await store.getUpstreamServer(DEMO_SERVER_SLUG);
  if (!existing) {
    const nowIso = new Date().toISOString();
    const ownerEmail = Array.from(config.auth.allowedOwnerEmails)[0] ?? "owner@example.com";
    await store.saveUpstreamServer({
      slug: DEMO_SERVER_SLUG,
      name: "Demo Bank (Attack Playground)",
      kind: "demo",
      upstreamUrl: "internal://demo-bank",
      enabled: true,
      ownerEmail,
      createdAt: nowIso,
      updatedAt: nowIso,
    });
  }
  const existingPolicy = await store.getPolicy(DEMO_SERVER_SLUG);
  if (!existingPolicy) {
    await store.savePolicy(createDefaultDemoPolicy());
  }
}

export function createPortcullisApp(options: CreatePortcullisAppOptions): {
  app: Express;
  oauthService: OAuthService;
  demoUpstream?: AttackPlaygroundUpstream;
} {
  const { config, store, logger } = options;
  const app = express();

  app.disable("x-powered-by");
  app.set("trust proxy", 1);

  app.get("/healthz", (_req, res) => {
    res.status(200).json({ status: "ok" });
  });

  app.use(express.json({ limit: "256kb" }));
  app.use(express.urlencoded({ extended: false, limit: "64kb" }));

  const demoUpstream = config.gateway.enableDemoUpstream
    ? (options.demoUpstream ?? new AttackPlaygroundUpstream())
    : undefined;

  // Plane 1: OAuth 2.1 + Streamable HTTP MCP Gateway (/mcp/:serverSlug)
  const oauthService = new OAuthService(config, store, options.googleVerifier);
  const { wellKnownRouter, oauthRouter } = createOAuthRouters(
    config,
    oauthService,
    logger,
  );
  const requireMcpAuth = createRequireMcpAuth(config, oauthService, logger);

  app.use("/.well-known", wellKnownRouter);
  app.use("/oauth", oauthRouter);
  app.use(
    "/mcp",
    requireMcpAuth,
    createGatewayRouter({
      config,
      store,
      logger,
      demoUpstream,
      circuitBreaker: options.circuitBreaker,
      upstreamFactory: options.upstreamFactory,
    }),
  );

  // Plane 2: Human-Only Approval & Governance Console API (/api/*)
  const consoleVerifier =
    options.consoleTokenVerifier ??
    new FirebaseConsoleTokenVerifier(config.storage.gcpProjectId);
  const requireConsoleAuth = createRequireConsoleAuth(
    config,
    consoleVerifier,
    logger,
  );
  app.use(
    "/api",
    requireConsoleAuth,
    createConsoleRouter({ config, store, logger, demoUpstream }),
  );

  return { app, oauthService, demoUpstream };
}
