import {
  Router,
  type NextFunction,
  type Request,
  type Response,
} from "express";
import type { Logger } from "pino";
import type { ServerConfig } from "../server/config.js";
import {
  OAuthError,
  type OAuthService,
  type VerifiedMcpToken,
} from "./service.js";

export interface McpAuthenticatedRequest extends Request {
  mcpAuth?: VerifiedMcpToken;
}

const DCR_WINDOW_MS = 60_000;
const DCR_MAX_PER_WINDOW = 10;

export function createOAuthRouters(
  config: ServerConfig,
  oauthService: OAuthService,
  logger: Logger,
): { wellKnownRouter: Router; oauthRouter: Router } {
  const wellKnownRouter = Router();
  const oauthRouter = Router();
  const dcrBuckets = new Map<string, number[]>();

  wellKnownRouter.get("/oauth-protected-resource", (_req, res) => {
    res.json({
      resource: config.mcpResourceUrl,
      authorization_servers: [config.publicBaseUrl],
      bearer_methods_supported: ["header"],
      scopes_supported: oauthService.getSupportedScopes(),
    });
  });

  wellKnownRouter.get("/oauth-authorization-server", (_req, res) => {
    res.json({
      issuer: config.publicBaseUrl,
      authorization_endpoint: `${config.publicBaseUrl}/oauth/authorize`,
      token_endpoint: `${config.publicBaseUrl}/oauth/token`,
      registration_endpoint: `${config.publicBaseUrl}/oauth/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
      scopes_supported: oauthService.getSupportedScopes(),
    });
  });

  oauthRouter.post("/register", async (req: Request, res: Response) => {
    const ip = req.ip ?? "unknown";
    const now = Date.now();
    const recent = (dcrBuckets.get(ip) ?? []).filter(
      (t) => now - t < DCR_WINDOW_MS,
    );
    if (recent.length >= DCR_MAX_PER_WINDOW) {
      res.status(429).json({
        error: "invalid_client_metadata",
        error_description: "Rate limit exceeded for client registration",
      });
      return;
    }
    recent.push(now);
    dcrBuckets.set(ip, recent);

    try {
      const body = (req.body ?? {}) as {
        client_name?: unknown;
        redirect_uris?: unknown;
      };
      const clientName =
        typeof body.client_name === "string" ? body.client_name : "MCP Client";
      const redirectUris = Array.isArray(body.redirect_uris)
        ? body.redirect_uris.filter((u): u is string => typeof u === "string")
        : [];
      const created = await oauthService.registerClient(
        clientName,
        redirectUris,
      );
      logger.info({
        action: "oauth_dcr_register",
        clientId: created.clientId,
        outcome: "allowed",
      });
      res.status(201).json({
        client_id: created.clientId,
        client_name: created.clientName,
        redirect_uris: created.redirectUris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      });
    } catch (err) {
      handleOAuthError(err, res, logger, "oauth_dcr_register");
    }
  });

  oauthRouter.get("/authorize", async (req: Request, res: Response) => {
    try {
      const q = req.query;
      const authorizeUrl = await oauthService.beginAuthorization({
        clientId: typeof q.client_id === "string" ? q.client_id : "",
        redirectUri: typeof q.redirect_uri === "string" ? q.redirect_uri : "",
        responseType:
          typeof q.response_type === "string" ? q.response_type : "",
        codeChallenge:
          typeof q.code_challenge === "string" ? q.code_challenge : "",
        codeChallengeMethod:
          typeof q.code_challenge_method === "string"
            ? q.code_challenge_method
            : "",
        scope: typeof q.scope === "string" ? q.scope : undefined,
        state: typeof q.state === "string" ? q.state : undefined,
        resource: typeof q.resource === "string" ? q.resource : undefined,
      });
      res.redirect(302, authorizeUrl);
    } catch (err) {
      handleOAuthError(err, res, logger, "oauth_authorize");
    }
  });

  oauthRouter.get("/callback", async (req: Request, res: Response) => {
    try {
      const state = typeof req.query.state === "string" ? req.query.state : "";
      const code = typeof req.query.code === "string" ? req.query.code : "";
      if (!state || !code) {
        throw new OAuthError(
          "invalid_request",
          "Missing state or code parameter",
          400,
        );
      }
      const result = await oauthService.completeGoogleCallback(state, code);
      logger.info({
        action: "oauth_callback",
        clientId: result.clientId,
        outcome: "allowed",
      });
      res.redirect(302, result.redirectUrl);
    } catch (err) {
      handleOAuthError(err, res, logger, "oauth_callback");
    }
  });

  oauthRouter.post("/token", async (req: Request, res: Response) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const grantType =
        typeof body.grant_type === "string" ? body.grant_type : "";

      if (grantType === "authorization_code") {
        const result = await oauthService.exchangeAuthCode({
          code: typeof body.code === "string" ? body.code : "",
          codeVerifier:
            typeof body.code_verifier === "string" ? body.code_verifier : "",
          clientId: typeof body.client_id === "string" ? body.client_id : "",
          redirectUri:
            typeof body.redirect_uri === "string" ? body.redirect_uri : "",
          resource:
            typeof body.resource === "string" ? body.resource : undefined,
        });
        res.setHeader("Cache-Control", "no-store");
        res.status(200).json(result);
        return;
      }

      if (grantType === "refresh_token") {
        const result = await oauthService.exchangeRefreshToken({
          refreshToken:
            typeof body.refresh_token === "string" ? body.refresh_token : "",
          clientId:
            typeof body.client_id === "string" ? body.client_id : undefined,
          resource:
            typeof body.resource === "string" ? body.resource : undefined,
        });
        res.setHeader("Cache-Control", "no-store");
        res.status(200).json(result);
        return;
      }

      throw new OAuthError(
        "unsupported_grant_type",
        "Supported grant types: authorization_code, refresh_token",
        400,
      );
    } catch (err) {
      handleOAuthError(err, res, logger, "oauth_token");
    }
  });

  return { wellKnownRouter, oauthRouter };
}

export function createRequireMcpAuth(
  config: ServerConfig,
  oauthService: OAuthService,
  logger: Logger,
) {
  const resourceMetadataUrl = `${config.publicBaseUrl}/.well-known/oauth-protected-resource`;

  return async (
    req: McpAuthenticatedRequest,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    const authHeader = req.header("authorization");
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      res.setHeader(
        "WWW-Authenticate",
        `Bearer resource_metadata="${resourceMetadataUrl}"`,
      );
      res.status(401).json({ error: "unauthorized" });
      return;
    }

    const token = authHeader.slice("Bearer ".length).trim();
    if (!token) {
      res.setHeader(
        "WWW-Authenticate",
        `Bearer resource_metadata="${resourceMetadataUrl}"`,
      );
      res.status(401).json({ error: "unauthorized" });
      return;
    }

    try {
      req.mcpAuth = await oauthService.verifyAccessToken(token);
      next();
    } catch {
      logger.warn({ action: "mcp_auth", outcome: "denied" });
      res.setHeader(
        "WWW-Authenticate",
        `Bearer resource_metadata="${resourceMetadataUrl}", error="invalid_token"`,
      );
      res.status(401).json({ error: "invalid_token" });
    }
  };
}

function handleOAuthError(
  err: unknown,
  res: Response,
  logger: Logger,
  action: string,
): void {
  if (err instanceof OAuthError) {
    logger.warn({ action, outcome: "denied", reason: err.oauthCode });
    res.status(err.statusCode).json({
      error: err.oauthCode,
      error_description: err.message,
    });
    return;
  }
  logger.error({ action, outcome: "error" });
  res.status(500).json({
    error: "server_error",
    error_description: "Internal authorization error",
  });
}
