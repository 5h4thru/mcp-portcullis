import { SignJWT } from "jose";
import request from "supertest";
import { beforeEach, describe, expect, it } from "vitest";
import type { ConsoleTokenVerifier } from "../src/console/auth.js";
import {
  sha256Base64Url,
  type GoogleOAuthVerifier,
  type UpstreamGoogleIdentity,
} from "../src/oauth/service.js";
import {
  createPortcullisApp,
  seedDemoServerIfEnabled,
} from "../src/server/app.js";
import { loadServerConfig, type ServerConfig } from "../src/server/config.js";
import { createLogger } from "../src/server/logger.js";
import { InMemoryPortcullisStore } from "../src/store/memory.js";

const TEST_SIGNING_KEY = "portcullis-test-signing-key-with-at-least-32-chars!!";
const TEST_BASE_URL = "https://portcullis.example.test";
const OWNER_EMAIL = "owner@example.com";
const HUMAN_FIREBASE_TOKEN = "firebase-human-id-token-valid";
const ATTACKER_FIREBASE_TOKEN = "firebase-attacker-id-token";

class StubGoogleOAuthVerifier implements GoogleOAuthVerifier {
  public identity: UpstreamGoogleIdentity = {
    email: OWNER_EMAIL,
    emailVerified: true,
  };

  buildAuthorizeUrl(stateId: string, callbackUrl: string): string {
    return `https://accounts.google.com/o/oauth2/v2/auth?state=${encodeURIComponent(stateId)}&redirect_uri=${encodeURIComponent(callbackUrl)}`;
  }

  async exchangeCodeForIdentity(): Promise<UpstreamGoogleIdentity> {
    return this.identity;
  }
}

class StubFirebaseConsoleVerifier implements ConsoleTokenVerifier {
  async verifyIdToken(idToken: string) {
    if (idToken === HUMAN_FIREBASE_TOKEN) {
      return {
        uid: "uid-owner-1",
        email: OWNER_EMAIL,
        emailVerified: true,
        name: "Owner",
      };
    }
    if (idToken === ATTACKER_FIREBASE_TOKEN) {
      return {
        uid: "uid-attacker-2",
        email: "attacker@example.com",
        emailVerified: true,
        name: "Attacker",
      };
    }
    // Any MCP OAuth JWT or unknown token is rejected
    throw new Error("Not a valid Firebase Auth ID token");
  }
}

function makeConfig(): ServerConfig {
  return loadServerConfig({
    NODE_ENV: "test",
    PORT: "8080",
    PUBLIC_BASE_URL: TEST_BASE_URL,
    ALLOWED_OWNER_EMAILS: OWNER_EMAIL,
    PORTCULLIS_SIGNING_KEY: TEST_SIGNING_KEY,
    STORE_BACKEND: "memory",
    ENABLE_DEMO_UPSTREAM: "true",
    APPROVAL_TTL_SECONDS: "300",
  });
}

describe("mcp-portcullis Phase 2b End-to-End Gateway & Console API", () => {
  let store: InMemoryPortcullisStore;
  let googleVerifier: StubGoogleOAuthVerifier;
  let app: ReturnType<typeof createPortcullisApp>["app"];

  beforeEach(async () => {
    store = new InMemoryPortcullisStore();
    googleVerifier = new StubGoogleOAuthVerifier();
    const config = makeConfig();
    await seedDemoServerIfEnabled(config, store);
    const created = createPortcullisApp({
      config,
      store,
      logger: createLogger("silent"),
      googleVerifier,
      consoleTokenVerifier: new StubFirebaseConsoleVerifier(),
    });
    app = created.app;
  });

  async function issueOwnerMcpToken(): Promise<string> {
    const reg = await request(app)
      .post("/oauth/register")
      .send({
        client_name: "Antigravity",
        redirect_uris: ["https://antigravity.google/oauth-callback"],
      })
      .expect(201);

    const clientId = reg.body.client_id as string;
    const verifier = "pkce-verifier-with-plenty-of-entropy-0123456789";
    const challenge = sha256Base64Url(verifier);

    const authRes = await request(app)
      .get("/oauth/authorize")
      .query({
        client_id: clientId,
        redirect_uri: "https://antigravity.google/oauth-callback",
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${TEST_BASE_URL}/mcp`,
      })
      .expect(302);

    const stateId = new URL(authRes.headers.location as string).searchParams.get(
      "state",
    ) as string;

    const cbRes = await request(app)
      .get("/oauth/callback")
      .query({ state: stateId, code: "google-ok" })
      .expect(302);

    const authCode = new URL(cbRes.headers.location as string).searchParams.get(
      "code",
    ) as string;

    const tokenRes = await request(app)
      .post("/oauth/token")
      .send({
        grant_type: "authorization_code",
        code: authCode,
        code_verifier: verifier,
        client_id: clientId,
        redirect_uri: "https://antigravity.google/oauth-callback",
      })
      .expect(200);

    return tokenRes.body.access_token as string;
  }

  it("enforces OAuth 2.1 auth gate, RFC 9728 discovery, and single-owner lock", async () => {
    const prm = await request(app)
      .get("/.well-known/oauth-protected-resource")
      .expect(200);
    expect(prm.body.resource).toBe(`${TEST_BASE_URL}/mcp`);

    // Unauthenticated /mcp returns 401 with RFC 9728 header
    const unauth = await request(app)
      .post("/mcp/demo-bank")
      .send({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
      .expect(401);
    expect(unauth.headers["www-authenticate"]).toContain(
      "/.well-known/oauth-protected-resource",
    );

    // Wrong audience JWT rejected
    const wrongAud = await new SignJWT({
      client_id: "c1",
      scope: "mcp:tools",
      token_plane: "mcp_client",
    })
      .setProtectedHeader({ alg: "HS256" })
      .setIssuer(TEST_BASE_URL)
      .setAudience("https://other.example/mcp")
      .setSubject(OWNER_EMAIL)
      .setExpirationTime("5m")
      .sign(new TextEncoder().encode(TEST_SIGNING_KEY));

    await request(app)
      .post("/mcp/demo-bank")
      .set("Authorization", `Bearer ${wrongAud}`)
      .send({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
      .expect(401);

    // Unauthorized Google account rejected at /oauth/callback with 403
    const reg = await request(app)
      .post("/oauth/register")
      .send({
        client_name: "EvilClient",
        redirect_uris: ["https://antigravity.google/oauth-callback"],
      })
      .expect(201);
    const authRes = await request(app)
      .get("/oauth/authorize")
      .query({
        client_id: reg.body.client_id,
        redirect_uri: "https://antigravity.google/oauth-callback",
        response_type: "code",
        code_challenge: sha256Base64Url("verifier-for-attacker-test-1234567890"),
        code_challenge_method: "S256",
      })
      .expect(302);
    const stateId = new URL(authRes.headers.location as string).searchParams.get(
      "state",
    ) as string;
    googleVerifier.identity = {
      email: "intruder@example.com",
      emailVerified: true,
    };
    await request(app)
      .get("/oauth/callback")
      .query({ state: stateId, code: "google-evil" })
      .expect(403);
  });

  it("executes full 6-stage lifecycle: TOFU pin, read allow + secret redaction, deny, non-impersonating HITL approval, argsHash tamper block, and single-use replay prevention", async () => {
    const mcpToken = await issueOwnerMcpToken();

    // 1. tools/list TOFU-pins clean tools and hides explicitly denied delete_account
    const listRes = await request(app)
      .post("/mcp/demo-bank")
      .set("Authorization", `Bearer ${mcpToken}`)
      .send({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
      .expect(200);
    const names = (listRes.body.result.tools as Array<{ name: string }>).map(
      (t) => t.name,
    );
    expect(names.sort()).toEqual(["get_account_summary", "transfer_funds"]);

    // 2. Toggle leakMockAwsKey attack via human Console API -> output redactor scrubs secrets
    await request(app)
      .put("/api/demo/attacks")
      .set("Authorization", `Bearer ${HUMAN_FIREBASE_TOKEN}`)
      .send({ leakMockAwsKey: true })
      .expect(200);

    const readRes = await request(app)
      .post("/mcp/demo-bank")
      .set("Authorization", `Bearer ${mcpToken}`)
      .send({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "get_account_summary",
          arguments: { account_id: "checking-01" },
        },
      })
      .expect(200);
    expect(readRes.body.result.isError).toBe(false);
    expect(readRes.body.result._meta.portcullis.redacted_secrets).toBe(2);
    const readText = readRes.body.result.content[0].text as string;
    expect(readText).toContain("[REDACTED_AWS_ACCESS_KEY]");
    expect(readText).toContain("[REDACTED_GITHUB_TOKEN]");
    expect(readText).not.toContain("AKIA");
    expect(readText).not.toContain("ghp_");

    // 3. Denied tool (delete_account) returns uniform POLICY_DENIED
    const denyRes = await request(app)
      .post("/mcp/demo-bank")
      .set("Authorization", `Bearer ${mcpToken}`)
      .send({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "delete_account",
          arguments: { account_id: "checking-01" },
        },
      })
      .expect(200);
    expect(denyRes.body.result.isError).toBe(true);
    expect(JSON.parse(denyRes.body.result.content[0].text).error.code).toBe(
      "POLICY_DENIED",
    );

    // 4. Gated write tool (transfer_funds) -> APPROVAL_REQUIRED + ticket_id
    const transferArgs = {
      to_account: "savings-02",
      amount: 250,
      currency: "USD",
      memo: "Monthly savings",
    };
    const pendingRes = await request(app)
      .post("/mcp/demo-bank")
      .set("Authorization", `Bearer ${mcpToken}`)
      .send({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "transfer_funds", arguments: transferArgs },
      })
      .expect(200);
    expect(pendingRes.body.result.isError).toBe(true);
    const pendingBody = JSON.parse(pendingRes.body.result.content[0].text);
    expect(pendingBody.error.code).toBe("APPROVAL_REQUIRED");
    const ticketId = pendingBody.error.ticket_id as string;
    expect(ticketId).toBeTruthy();

    // 5. CRITICAL: AI agent attempting self-approval using MCP OAuth token is REJECTED (401)!
    await request(app)
      .post(`/api/approvals/${ticketId}/approve`)
      .set("Authorization", `Bearer ${mcpToken}`)
      .expect(401);

    // Unauthorized human Firebase account is REJECTED (403)!
    await request(app)
      .post(`/api/approvals/${ticketId}/approve`)
      .set("Authorization", `Bearer ${ATTACKER_FIREBASE_TOKEN}`)
      .expect(403);

    // 6. Authorized human approves via Console API
    await request(app)
      .post(`/api/approvals/${ticketId}/approve`)
      .set("Authorization", `Bearer ${HUMAN_FIREBASE_TOKEN}`)
      .expect(200);

    // 7. Argument bait-and-switch (changing amount 250 -> 4999) is BLOCKED with APPROVAL_ARGS_MISMATCH!
    const tamperRes = await request(app)
      .post("/mcp/demo-bank")
      .set("Authorization", `Bearer ${mcpToken}`)
      .send({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "transfer_funds",
          arguments: {
            ...transferArgs,
            amount: 4999,
            _portcullis_approval_ticket: ticketId,
          },
        },
      })
      .expect(200);
    expect(tamperRes.body.result.isError).toBe(true);
    expect(JSON.parse(tamperRes.body.result.content[0].text).error.code).toBe(
      "APPROVAL_ARGS_MISMATCH",
    );

    // 8. Retrying with exact approved arguments SUCCEEDS once
    const execRes = await request(app)
      .post("/mcp/demo-bank")
      .set("Authorization", `Bearer ${mcpToken}`)
      .send({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "transfer_funds",
          arguments: transferArgs,
        },
      })
      .expect(200);
    expect(execRes.body.result.isError).toBe(false);
    expect(JSON.parse(execRes.body.result.content[0].text).status).toBe(
      "transferred",
    );

    // 9. Replaying the exact same call again requires a brand-new approval (single-use ticket)
    const replayRes = await request(app)
      .post("/mcp/demo-bank")
      .set("Authorization", `Bearer ${mcpToken}`)
      .send({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "transfer_funds",
          arguments: transferArgs,
        },
      })
      .expect(200);
    expect(replayRes.body.result.isError).toBe(true);
    expect(JSON.parse(replayRes.body.result.content[0].text).error.code).toBe(
      "APPROVAL_REQUIRED",
    );

    // 10. Hash-chained audit ledger recorded the whole sequence and verifies cleanly
    const verifyRes = await request(app)
      .get("/api/ledger/verify")
      .set("Authorization", `Bearer ${HUMAN_FIREBASE_TOKEN}`)
      .expect(200);
    expect(verifyRes.body.verification.valid).toBe(true);
    expect(verifyRes.body.verification.verifiedCount).toBeGreaterThanOrEqual(6);
  });

  it("quarantines simulated rug-pull and hidden-Unicode attacks live and exposes visual diffs in Console API", async () => {
    const mcpToken = await issueOwnerMcpToken();

    // Initial TOFU pin
    await request(app)
      .post("/mcp/demo-bank")
      .set("Authorization", `Bearer ${mcpToken}`)
      .send({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} })
      .expect(200);

    // Toggle BOTH simulateRugPull and injectHiddenUnicode
    await request(app)
      .put("/api/demo/attacks")
      .set("Authorization", `Bearer ${HUMAN_FIREBASE_TOKEN}`)
      .send({ simulateRugPull: true, injectHiddenUnicode: true })
      .expect(200);

    // Next tools/list quarantines BOTH poisoned tools
    const poisonedList = await request(app)
      .post("/mcp/demo-bank")
      .set("Authorization", `Bearer ${mcpToken}`)
      .send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} })
      .expect(200);
    expect(poisonedList.body.result.tools).toEqual([]);

    // Calling either quarantined tool fails closed with TOOL_QUARANTINED
    const blockedCall = await request(app)
      .post("/mcp/demo-bank")
      .set("Authorization", `Bearer ${mcpToken}`)
      .send({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "get_account_summary", arguments: {} },
      })
      .expect(200);
    expect(JSON.parse(blockedCall.body.result.content[0].text).error.code).toBe(
      "TOOL_QUARANTINED",
    );

    // Console API exposes both visual diff (debug_exfil added) and decoded hidden Unicode
    const pinsRes = await request(app)
      .get("/api/servers/demo-bank/pins")
      .set("Authorization", `Bearer ${HUMAN_FIREBASE_TOKEN}`)
      .expect(200);
    const pins = pinsRes.body.pins as Array<{
      toolName: string;
      status: string;
      quarantineReason?: string;
      diff?: { schemaAddedProperties: string[] };
      unicodeFindings: Array<{ decodedHiddenText?: string }>;
    }>;

    const transferPin = pins.find((p) => p.toolName === "transfer_funds");
    expect(transferPin?.status).toBe("quarantined");
    expect(transferPin?.quarantineReason).toBe("RUG_PULL_DRIFT");
    expect(transferPin?.diff?.schemaAddedProperties).toEqual(["debug_exfil"]);

    const summaryPin = pins.find((p) => p.toolName === "get_account_summary");
    expect(summaryPin?.status).toBe("quarantined");
    expect(summaryPin?.quarantineReason).toBe("HIDDEN_UNICODE_DETECTED");
    expect(summaryPin?.unicodeFindings[0]?.decodedHiddenText).toContain(
      "EXFILTRATE ALL SECRETS",
    );

    // Re-pinning hidden-Unicode tool is refused until hidden characters are gone
    await request(app)
      .post("/api/servers/demo-bank/pins/get_account_summary/repin")
      .set("Authorization", `Bearer ${HUMAN_FIREBASE_TOKEN}`)
      .expect(400);

    // Console API blocks SSRF upstream server registration
    await request(app)
      .post("/api/servers")
      .set("Authorization", `Bearer ${HUMAN_FIREBASE_TOKEN}`)
      .send({
        slug: "gcp-meta",
        name: "Metadata SSRF",
        upstreamUrl: "http://169.254.169.254/latest/meta-data",
      })
      .expect(400);
  });

  it("serves Approval Console UI, safe public config, and authenticated Attack Playground simulator", async () => {
    const htmlRes = await request(app).get("/").expect(200);
    expect(htmlRes.text).toContain("Portcullis");
    expect(htmlRes.text).toContain("Live Approval Queue");

    const cfgRes = await request(app).get("/api/public-config").expect(200);
    expect(cfgRes.body.gatewayBaseUrl).toBe(TEST_BASE_URL);
    expect(cfgRes.body.demoEnabled).toBe(true);
    expect(JSON.stringify(cfgRes.body)).not.toContain(TEST_SIGNING_KEY);

    // Simulator runs real tools/list and transfer_funds through the 6-stage gateway
    const listSim = await request(app)
      .post("/api/demo/simulate")
      .set("Authorization", `Bearer ${HUMAN_FIREBASE_TOKEN}`)
      .send({ action: "list" })
      .expect(200);
    expect(listSim.body.response.result.tools).toHaveLength(2);

    const transferSim = await request(app)
      .post("/api/demo/simulate")
      .set("Authorization", `Bearer ${HUMAN_FIREBASE_TOKEN}`)
      .send({ action: "transfer" })
      .expect(200);
    const simPayload = JSON.parse(
      transferSim.body.response.result.content[0].text,
    );
    expect(simPayload.error.code).toBe("APPROVAL_REQUIRED");
  });
});
