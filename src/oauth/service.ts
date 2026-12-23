import crypto from "node:crypto";
import { createRemoteJWKSet, jwtVerify, SignJWT } from "jose";
import type { ServerConfig } from "../server/config.js";
import type { PortcullisStore } from "../store/types.js";

const GOOGLE_JWKS = createRemoteJWKSet(
  new URL("https://www.googleapis.com/oauth2/v3/certs"),
);
const GOOGLE_ISSUERS = ["https://accounts.google.com", "accounts.google.com"];
const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
const MAX_REGISTERED_CLIENTS = 50;

export interface VerifiedMcpToken {
  email: string;
  clientId: string;
  scopes: Set<string>;
}

export interface UpstreamGoogleIdentity {
  email: string;
  emailVerified: boolean;
}

export interface GoogleOAuthVerifier {
  buildAuthorizeUrl(stateId: string, callbackUrl: string): string;
  exchangeCodeForIdentity(
    code: string,
    callbackUrl: string,
  ): Promise<UpstreamGoogleIdentity>;
}

export function sha256Base64Url(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("base64url");
}

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

export function isValidRedirectUri(uri: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  if (parsed.hash) return false;
  if (parsed.protocol === "https:") {
    return Boolean(parsed.hostname) && !parsed.hostname.includes("*");
  }
  if (
    parsed.protocol === "http:" &&
    (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
  ) {
    return true;
  }
  return false;
}

export class DefaultGoogleOAuthVerifier implements GoogleOAuthVerifier {
  constructor(
    private readonly clientId: string,
    private readonly clientSecret: string,
  ) {}

  buildAuthorizeUrl(stateId: string, callbackUrl: string): string {
    if (!this.clientId) {
      throw new Error("GOOGLE_OAUTH_CLIENT_ID is not configured");
    }
    const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    url.searchParams.set("client_id", this.clientId);
    url.searchParams.set("redirect_uri", callbackUrl);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("scope", "openid email");
    url.searchParams.set("state", stateId);
    url.searchParams.set("prompt", "select_account");
    return url.toString();
  }

  async exchangeCodeForIdentity(
    code: string,
    callbackUrl: string,
  ): Promise<UpstreamGoogleIdentity> {
    if (!this.clientId || !this.clientSecret) {
      throw new Error("Google OAuth client credentials are not configured");
    }

    const body = new URLSearchParams({
      code,
      client_id: this.clientId,
      client_secret: this.clientSecret,
      redirect_uri: callbackUrl,
      grant_type: "authorization_code",
    });

    const response = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });
    if (!response.ok) {
      throw new Error(`Google token exchange failed (${response.status})`);
    }
    const tokenJson = (await response.json()) as { id_token?: string };
    if (!tokenJson.id_token) {
      throw new Error("Google token response missing id_token");
    }

    const { payload } = await jwtVerify(tokenJson.id_token, GOOGLE_JWKS, {
      issuer: GOOGLE_ISSUERS,
      audience: this.clientId,
    });

    const email = typeof payload.email === "string" ? payload.email : "";
    const emailVerified = payload.email_verified === true;
    if (!email) {
      throw new Error("Google ID token missing email claim");
    }
    return { email, emailVerified };
  }
}

export class OAuthError extends Error {
  constructor(
    public readonly oauthCode: string,
    message: string,
    public readonly statusCode: number,
  ) {
    super(message);
    this.name = "OAuthError";
  }
}

export class OAuthService {
  private readonly signingKeyBytes: Uint8Array;
  private readonly googleVerifier: GoogleOAuthVerifier;

  constructor(
    private readonly config: ServerConfig,
    private readonly store: PortcullisStore,
    googleVerifier?: GoogleOAuthVerifier,
  ) {
    this.signingKeyBytes = new TextEncoder().encode(config.auth.signingKey);
    this.googleVerifier =
      googleVerifier ??
      new DefaultGoogleOAuthVerifier(
        config.auth.googleClientId,
        config.auth.googleClientSecret,
      );
  }

  getSupportedScopes(): string[] {
    return ["mcp:tools"];
  }

  isAllowedResource(resource?: string): boolean {
    if (!resource) return true;
    const normalized = resource.replace(/\/+$/, "");
    return (
      normalized === this.config.publicBaseUrl ||
      normalized === this.config.mcpResourceUrl ||
      normalized.startsWith(`${this.config.mcpResourceUrl}/`)
    );
  }

  async registerClient(
    clientName: string,
    redirectUris: string[],
  ): Promise<{ clientId: string; clientName: string; redirectUris: string[] }> {
    const count = await this.store.countOAuthClients();
    if (count >= MAX_REGISTERED_CLIENTS) {
      throw new OAuthError(
        "invalid_client_metadata",
        "Maximum registered client limit reached",
        429,
      );
    }

    if (!Array.isArray(redirectUris) || redirectUris.length === 0) {
      throw new OAuthError(
        "invalid_redirect_uri",
        "At least one redirect_uri is required",
        400,
      );
    }

    for (const uri of redirectUris) {
      if (typeof uri !== "string" || !isValidRedirectUri(uri)) {
        throw new OAuthError(
          "invalid_redirect_uri",
          "Redirect URIs must use https:// (or http://localhost for local dev)",
          400,
        );
      }
    }

    const clientId = `pc_${randomToken(18)}`;
    const record = {
      clientId,
      clientName: clientName.slice(0, 100) || "MCP Client",
      redirectUris,
      createdAt: new Date().toISOString(),
    };
    await this.store.saveOAuthClient(record);
    return {
      clientId: record.clientId,
      clientName: record.clientName,
      redirectUris: record.redirectUris,
    };
  }

  async beginAuthorization(params: {
    clientId: string;
    redirectUri: string;
    responseType: string;
    codeChallenge: string;
    codeChallengeMethod: string;
    scope?: string;
    state?: string;
    resource?: string;
  }): Promise<string> {
    if (params.responseType !== "code") {
      throw new OAuthError(
        "unsupported_response_type",
        "Only response_type=code is supported",
        400,
      );
    }
    if (params.codeChallengeMethod !== "S256" || !params.codeChallenge) {
      throw new OAuthError(
        "invalid_request",
        "PKCE S256 code_challenge is required",
        400,
      );
    }
    if (!this.isAllowedResource(params.resource)) {
      throw new OAuthError(
        "invalid_target",
        "Requested resource does not match this gateway",
        400,
      );
    }

    const client = await this.store.getOAuthClient(params.clientId);
    if (!client || !client.redirectUris.includes(params.redirectUri)) {
      throw new OAuthError(
        "invalid_client",
        "Unknown client_id or unregistered redirect_uri",
        400,
      );
    }

    const stateId = randomToken(24);
    await this.store.savePendingOAuthState({
      stateId,
      clientId: client.clientId,
      redirectUri: params.redirectUri,
      scope: "mcp:tools",
      codeChallenge: params.codeChallenge,
      codeChallengeMethod: "S256",
      clientState: params.state,
      resource: this.config.mcpResourceUrl,
      expiresAt: new Date(Date.now() + AUTH_CODE_TTL_MS).toISOString(),
    });

    const callbackUrl = `${this.config.publicBaseUrl}/oauth/callback`;
    return this.googleVerifier.buildAuthorizeUrl(stateId, callbackUrl);
  }

  async completeGoogleCallback(
    stateId: string,
    googleCode: string,
  ): Promise<{ redirectUrl: string; userEmail: string; clientId: string }> {
    const pending = await this.store.consumePendingOAuthState(stateId);
    if (!pending) {
      throw new OAuthError("invalid_request", "Invalid or expired OAuth state", 400);
    }

    const callbackUrl = `${this.config.publicBaseUrl}/oauth/callback`;
    const identity = await this.googleVerifier.exchangeCodeForIdentity(
      googleCode,
      callbackUrl,
    );
    const normalizedEmail = identity.email.toLowerCase();

    if (
      !identity.emailVerified ||
      !this.config.auth.allowedOwnerEmails.has(normalizedEmail)
    ) {
      await this.store.appendLedgerEntry({
        timestamp: new Date().toISOString(),
        serverSlug: "_gateway",
        toolName: "oauth_login",
        actorEmail: normalizedEmail || "unknown",
        clientId: pending.clientId,
        decision: "deny",
        reasonCode: "OWNER_EMAIL_NOT_ALLOWED",
        argsHash: "sha256:none",
      });
      throw new OAuthError(
        "access_denied",
        "Signed-in Google account is not authorized for this gateway",
        403,
      );
    }

    const authCode = randomToken(32);
    await this.store.saveOAuthAuthCode({
      codeHash: sha256Base64Url(authCode),
      clientId: pending.clientId,
      userEmail: normalizedEmail,
      scope: pending.scope,
      codeChallenge: pending.codeChallenge,
      resource: pending.resource,
      redirectUri: pending.redirectUri,
      expiresAt: new Date(Date.now() + AUTH_CODE_TTL_MS).toISOString(),
    });

    const redirect = new URL(pending.redirectUri);
    redirect.searchParams.set("code", authCode);
    if (pending.clientState) {
      redirect.searchParams.set("state", pending.clientState);
    }
    return {
      redirectUrl: redirect.toString(),
      userEmail: normalizedEmail,
      clientId: pending.clientId,
    };
  }

  async exchangeAuthCode(params: {
    code: string;
    codeVerifier: string;
    clientId: string;
    redirectUri: string;
    resource?: string;
  }) {
    if (!this.isAllowedResource(params.resource)) {
      throw new OAuthError(
        "invalid_target",
        "Requested resource does not match this gateway",
        400,
      );
    }

    const record = await this.store.consumeOAuthAuthCode(
      sha256Base64Url(params.code),
    );
    if (!record) {
      throw new OAuthError(
        "invalid_grant",
        "Authorization code is invalid or expired",
        400,
      );
    }
    if (
      record.clientId !== params.clientId ||
      record.redirectUri !== params.redirectUri
    ) {
      throw new OAuthError("invalid_grant", "Client or redirect URI mismatch", 400);
    }

    const computedChallenge = sha256Base64Url(params.codeVerifier);
    const a = Buffer.from(computedChallenge, "utf8");
    const b = Buffer.from(record.codeChallenge, "utf8");
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      throw new OAuthError(
        "invalid_grant",
        "PKCE code_verifier verification failed",
        400,
      );
    }

    const accessToken = await this.signAccessToken({
      email: record.userEmail,
      clientId: record.clientId,
      scope: record.scope,
      resource: record.resource,
    });

    const refreshToken = `rt_${randomToken(32)}`;
    const nowIso = new Date().toISOString();
    await this.store.saveOAuthRefreshToken({
      tokenHash: sha256Base64Url(refreshToken),
      clientId: record.clientId,
      userEmail: record.userEmail,
      scope: record.scope,
      resource: record.resource,
      revoked: false,
      createdAt: nowIso,
      lastUsedAt: nowIso,
    });

    return {
      access_token: accessToken,
      token_type: "Bearer" as const,
      expires_in: this.config.auth.accessTokenTtlSeconds,
      refresh_token: refreshToken,
      scope: record.scope,
    };
  }

  async exchangeRefreshToken(params: {
    refreshToken: string;
    clientId?: string;
    resource?: string;
  }) {
    if (!this.isAllowedResource(params.resource)) {
      throw new OAuthError(
        "invalid_target",
        "Requested resource does not match this gateway",
        400,
      );
    }

    const tokenHash = sha256Base64Url(params.refreshToken);
    const stored = await this.store.getOAuthRefreshToken(tokenHash);
    if (!stored || stored.revoked) {
      throw new OAuthError("invalid_grant", "Refresh token is invalid or revoked", 400);
    }
    if (params.clientId && stored.clientId !== params.clientId) {
      throw new OAuthError("invalid_grant", "Client mismatch for refresh token", 400);
    }
    if (!this.config.auth.allowedOwnerEmails.has(stored.userEmail.toLowerCase())) {
      throw new OAuthError("invalid_grant", "User is no longer authorized", 403);
    }

    await this.store.touchOAuthRefreshToken(tokenHash, new Date().toISOString());
    const accessToken = await this.signAccessToken({
      email: stored.userEmail,
      clientId: stored.clientId,
      scope: stored.scope,
      resource: stored.resource,
    });

    return {
      access_token: accessToken,
      token_type: "Bearer" as const,
      expires_in: this.config.auth.accessTokenTtlSeconds,
      refresh_token: params.refreshToken,
      scope: stored.scope,
    };
  }

  async signAccessToken(params: {
    email: string;
    clientId: string;
    scope: string;
    resource?: string;
  }): Promise<string> {
    return new SignJWT({
      client_id: params.clientId,
      scope: params.scope,
      token_plane: "mcp_client",
    })
      .setProtectedHeader({ alg: "HS256", typ: "at+jwt" })
      .setIssuer(this.config.publicBaseUrl)
      .setAudience(params.resource ?? this.config.mcpResourceUrl)
      .setSubject(params.email)
      .setIssuedAt()
      .setExpirationTime(`${this.config.auth.accessTokenTtlSeconds}s`)
      .sign(this.signingKeyBytes);
  }

  async verifyAccessToken(token: string): Promise<VerifiedMcpToken> {
    const { payload } = await jwtVerify(token, this.signingKeyBytes, {
      issuer: this.config.publicBaseUrl,
      audience: this.config.mcpResourceUrl,
      algorithms: ["HS256"],
    });

    if (payload.token_plane !== "mcp_client") {
      throw new Error("Invalid token plane");
    }

    const email = typeof payload.sub === "string" ? payload.sub.toLowerCase() : "";
    const clientId =
      typeof payload.client_id === "string" ? payload.client_id : "";
    const scopeStr = typeof payload.scope === "string" ? payload.scope : "";

    if (!email || !this.config.auth.allowedOwnerEmails.has(email)) {
      throw new Error("Token subject is not authorized");
    }

    const scopes = new Set(
      scopeStr
        .split(/\s+/)
        .map((s) => s.trim())
        .filter(Boolean),
    );
    return { email, clientId, scopes };
  }
}
