import fs from "node:fs";
import path from "node:path";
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

function loadPublicFirebaseConfig(): Record<string, unknown> | null {
  if (process.env.FIREBASE_WEB_CONFIG_JSON) {
    try {
      return JSON.parse(process.env.FIREBASE_WEB_CONFIG_JSON) as Record<
        string,
        unknown
      >;
    } catch {
      return null;
    }
  }
  const configPath = path.resolve(process.cwd(), "firebase-applet-config.json");
  if (!fs.existsSync(configPath)) {
    return null;
  }
  try {
    return JSON.parse(fs.readFileSync(configPath, "utf8")) as Record<
      string,
      unknown
    >;
  } catch {
    return null;
  }
}

export async function seedDemoServerIfEnabled(
  config: ServerConfig,
  store: PortcullisStore,
): Promise<void> {
  if (!config.gateway.enableDemoUpstream) return;
  const existing = await store.getUpstreamServer(DEMO_SERVER_SLUG);
  if (!existing) {
    const nowIso = new Date().toISOString();
    const ownerEmail =
      Array.from(config.auth.allowedOwnerEmails)[0] ?? "owner@example.com";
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

  // Safe public configuration for Console Web App (zero secrets exposed)
  app.get("/api/public-config", (_req, res) => {
    res.status(200).json({
      gatewayBaseUrl: config.publicBaseUrl,
      demoEnabled: config.gateway.enableDemoUpstream,
      firebaseConfig: loadPublicFirebaseConfig(),
    });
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
  const gatewayRouter = createGatewayRouter({
    config,
    store,
    logger,
    demoUpstream,
    circuitBreaker: options.circuitBreaker,
    upstreamFactory: options.upstreamFactory,
  });

  app.use("/.well-known", wellKnownRouter);
  app.use("/oauth", oauthRouter);
  app.use("/mcp", requireMcpAuth, gatewayRouter);

  // Plane 2: Human-Only Approval & Governance Console API (/api/*)
  const consoleVerifier =
    options.consoleTokenVerifier ??
    new FirebaseConsoleTokenVerifier(config.storage.gcpProjectId);
  const requireConsoleAuth = createRequireConsoleAuth(
    config,
    consoleVerifier,
    logger,
  );

  // In-process demo simulator that executes genuine 6-stage gateway JSON-RPC calls
  const simulateDemoCall = async (sim: {
    action: "list" | "read" | "transfer" | "delete";
    actorEmail: string;
  }): Promise<unknown> => {
    const rpcBody =
      sim.action === "list"
        ? { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }
        : sim.action === "read"
          ? {
              jsonrpc: "2.0",
              id: 2,
              method: "tools/call",
              params: {
                name: "get_account_summary",
                arguments: { account_id: "checking-01" },
              },
            }
          : sim.action === "transfer"
            ? {
                jsonrpc: "2.0",
                id: 3,
                method: "tools/call",
                params: {
                  name: "transfer_funds",
                  arguments: {
                    to_account: "savings-02",
                    amount: 250,
                    currency: "USD",
                    memo: "Playground transfer test",
                  },
                },
              }
            : {
                jsonrpc: "2.0",
                id: 4,
                method: "tools/call",
                params: {
                  name: "delete_account",
                  arguments: { account_id: "checking-01" },
                },
              };

    return new Promise((resolve, reject) => {
      const fakeReq = {
        method: "POST",
        url: `/${DEMO_SERVER_SLUG}`,
        params: { serverSlug: DEMO_SERVER_SLUG },
        query: {},
        body: rpcBody,
        mcpAuth: {
          email: sim.actorEmail,
          clientId: "playground_simulator",
          scopes: new Set(["mcp:tools"]),
        },
        header: () => undefined,
      } as unknown as express.Request;

      let statusCode = 200;
      const fakeRes = {
        status(code: number) {
          statusCode = code;
          return this;
        },
        json(payload: unknown) {
          void statusCode;
          resolve(payload);
          return this;
        },
        end() {
          resolve({ status: statusCode });
          return this;
        },
      } as unknown as express.Response;

      gatewayRouter(fakeReq, fakeRes, (err?: unknown) => {
        if (err) reject(err);
        else resolve({ error: "unhandled_simulation" });
      });
    });
  };

  app.use(
    "/api",
    requireConsoleAuth,
    createConsoleRouter({
      config,
      store,
      logger,
      demoUpstream,
      simulateDemoCall,
    }),
  );

  // Serve Web & Mobile Approval Console UI from public/
  const publicDir = path.resolve(process.cwd(), "public");
  if (fs.existsSync(publicDir)) {
    app.use(express.static(publicDir, { index: "index.html" }));
  }

  return { app, oauthService, demoUpstream };
}
