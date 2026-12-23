import type { NextFunction, Request, Response } from "express";
import { createRemoteJWKSet, jwtVerify } from "jose";
import type { Logger } from "pino";
import type { ServerConfig } from "../server/config.js";

const FIREBASE_SECURETOKEN_JWKS = createRemoteJWKSet(
  new URL(
    "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com",
  ),
);

export interface VerifiedConsoleUser {
  uid: string;
  email: string;
  name?: string;
}

export interface ConsoleAuthenticatedRequest extends Request {
  consoleUser?: VerifiedConsoleUser;
}

export interface ConsoleTokenVerifier {
  verifyIdToken(idToken: string): Promise<{
    uid: string;
    email: string;
    emailVerified: boolean;
    name?: string;
  }>;
}

/**
 * Cryptographically verifies Firebase Auth ID tokens (RS256) against Google's
 * official SecureToken JWKS endpoint per Firebase's third-party JWT verification
 * specification (checks RS256 signature, issuer, audience, exp/iat, and sub).
 */
export class FirebaseConsoleTokenVerifier implements ConsoleTokenVerifier {
  constructor(private readonly projectId?: string) {}

  async verifyIdToken(idToken: string): Promise<{
    uid: string;
    email: string;
    emailVerified: boolean;
    name?: string;
  }> {
    const projectId =
      this.projectId ??
      process.env.GCP_PROJECT_ID ??
      process.env.GOOGLE_CLOUD_PROJECT;
    if (!projectId) {
      throw new Error("GCP_PROJECT_ID is required to verify Firebase Auth ID tokens");
    }

    const { payload } = await jwtVerify(idToken, FIREBASE_SECURETOKEN_JWKS, {
      algorithms: ["RS256"],
      issuer: `https://securetoken.google.com/${projectId}`,
      audience: projectId,
    });

    const uid = typeof payload.sub === "string" ? payload.sub : "";
    const email = typeof payload.email === "string" ? payload.email : "";
    const emailVerified = payload.email_verified === true;
    const name = typeof payload.name === "string" ? payload.name : undefined;

    if (!uid || !email) {
      throw new Error("Firebase ID token missing required sub or email claims");
    }

    return { uid, email, emailVerified, name };
  }
}

/**
 * Human-only Console authentication middleware.
 * Strictly verifies Firebase Auth RS256 ID tokens (never MCP OAuth HS256 Bearer tokens),
 * enforcing non-impersonating separation of duties so AI agents cannot
 * self-approve their own pending tickets.
 */
export function createRequireConsoleAuth(
  config: ServerConfig,
  verifier: ConsoleTokenVerifier,
  logger: Logger,
) {
  return async (
    req: ConsoleAuthenticatedRequest,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    const header = req.header("authorization");
    if (!header || !header.startsWith("Bearer ")) {
      res
        .status(401)
        .json({ error: "unauthorized", message: "Firebase ID token required" });
      return;
    }

    const idToken = header.slice("Bearer ".length).trim();
    if (!idToken) {
      res
        .status(401)
        .json({ error: "unauthorized", message: "Firebase ID token required" });
      return;
    }

    try {
      const identity = await verifier.verifyIdToken(idToken);
      const email = identity.email.toLowerCase();
      if (
        !identity.emailVerified ||
        !config.auth.allowedOwnerEmails.has(email)
      ) {
        logger.warn({
          action: "console_auth",
          outcome: "denied",
          reason: "email_not_allowed",
        });
        res.status(403).json({
          error: "forbidden",
          message:
            "Signed-in account is not authorized to administer this gateway",
        });
        return;
      }

      req.consoleUser = {
        uid: identity.uid,
        email,
        name: identity.name,
      };
      next();
    } catch {
      logger.warn({
        action: "console_auth",
        outcome: "denied",
        reason: "invalid_id_token",
      });
      res.status(401).json({
        error: "unauthorized",
        message: "Invalid or non-human authentication token",
      });
    }
  };
}
