# System Architecture

This document defines the architecture of **`mcp-portcullis`**, a fail-closed, serverless security gateway and live human-in-the-loop (HITL) approval console for remote Model Context Protocol (MCP) servers on **Google Cloud Run**, **Cloud Firestore**, and **Firebase Auth**.

---

## 1. Design Goals

1. **Zero-ops serverless governance:** Deploy as a single stateless HTTPS service on **Google Cloud Run** (compatible with both **Google Cloud Starter Tier** and standard GCP projects), backed by a named **Cloud Firestore Enterprise** database and **Firebase Auth (Google Sign-In)**.
2. **Client-agnostic out-of-band approvals:** Solve the stateless HTTP approval problem—work seamlessly across **Gemini App (Web & Mobile)**, **Google Antigravity**, Claude, Cursor, and CLI clients without relying on client-specific MCP elicitation UIs.
3. **Deterministic enforcement at the wire boundary:** Never use an LLM in the hot path to judge another LLM. Enforce tool-schema pinning, invisible-Unicode detection, argument constraints, rate limits, and response redaction deterministically in milliseconds.
4. **Non-impersonating separation of duties:** An AI client's OAuth token can *request* a gated tool call, but **only** a human signed into the separate Web/Mobile Approval Console (Firebase Auth) can approve or re-pin quarantined tools.
5. **Instant testability:** Ship an opt-in built-in **Attack Playground** demo upstream MCP server (`ENABLE_DEMO_UPSTREAM=true`) so deployers and evaluators can trigger live rug-pulls, hidden-Unicode poisoning, and HITL approvals in under a minute.

---

## 2. Component Topology

```mermaid
flowchart TB
    subgraph Clients["AI & MCP Clients"]
        Gemini["Gemini App\n(Web & Mobile)"]
        AGY["Google Antigravity\n(App & CLI)"]
        Other["Claude / Cursor / CLI\n(Streamable HTTP)"]
    end

    subgraph Human["Human Operator"]
        Browser["Web / Mobile Browser\n(Approval & Audit Console)"]
    end

    subgraph CloudRun["Google Cloud Run — mcp-portcullis (HTTPS)"]
        Edge["HTTP Edge & Security Middleware\n• Body Size Caps & Origin Checks\n• Structured Redacted Logging"]
        OAuth["OAuth 2.1 Server\n• /.well-known/oauth-protected-resource\n• /.well-known/oauth-authorization-server\n• /oauth/register, /authorize, /callback, /token"]
        Gateway["MCP Governance Proxy\n• /mcp/:serverSlug (Streamable HTTP)\n• TOFU Tool-Schema Pinning\n• Invisible-Unicode Scanner\n• Deterministic Policy & Circuit Breaker\n• Output Redactor & Untrusted Framing"]
        ConsoleAPI["Console API & Static Web UI\n• / (Live Approval Console)\n• /api/* (Firebase Auth verifyIdToken)\n• Ledger Export & Offline Verifier"]
        Demo["Built-In Attack Playground\n(Optional Demo Upstream MCP)\n• Safe Read / Gated Write Tools\n• Toggleable Rug-Pull & Unicode Attacks"]
    end

    subgraph GCP["Google Cloud Data & Identity"]
        FS[("Cloud Firestore Enterprise\n(mcp-portcullis-db)\n• upstream_servers/\n• tool_pins/\n• policies/\n• approval_tickets/ (TTL)\n• audit_ledger/ (Hash-Chained)\n• oauth_* & rate_limits/")]
        FBAuth["Firebase Auth\n(Google Sign-In)"]
    end

    subgraph Upstreams["External Remote MCP Servers"]
        Upstream["Any Remote Streamable HTTP\nMCP Server (HTTPS, SSRF-Checked)"]
    end

    Gemini & AGY & Other -- "HTTPS + OAuth 2.1 Bearer" --> Edge
    Browser -- "HTTPS + Firebase ID Token" --> Edge
    Edge --> OAuth
    Edge --> Gateway
    Edge --> ConsoleAPI
    Browser -. "Google Sign-In" .-> FBAuth
    ConsoleAPI -. "verifyIdToken" .-> FBAuth
    OAuth & Gateway & ConsoleAPI <--> FS
    Gateway -- "Approved Calls (HTTPS)" --> Upstream
    Gateway -. "Demo Mode" .-> Demo
```

---

## 3. Out-of-Band HITL Approval & OAuth 2.1 Sequence

This flow works on **100% of stateless HTTP MCP clients** (including clients that cannot render mid-call MCP elicitation forms):

```mermaid
sequenceDiagram
    participant AI as MCP Client (Gemini / Antigravity)
    participant GW as mcp-portcullis (Cloud Run)
    participant FS as Firestore (mcp-portcullis-db)
    participant UI as Human via Approval Console (Web/Mobile)
    participant UP as Upstream MCP Server

    Note over AI,GW: Phase A — Discovery & Cryptographic Tool Pinning
    AI->>GW: POST /mcp/demo (Bearer OAuth 2.1 JWT) — tools/list
    GW->>UP: Forward tools/list (SSRF-checked HTTPS)
    UP-->>GW: Raw tool definitions
    GW->>GW: Scan for invisible Unicode TAG/BiDi & compute SHA-256 pins
    GW->>FS: Compare against pinned hashes (tool_pins/)
    alt Tool changed silently (Rug-Pull) or contains hidden Unicode
        GW->>FS: Quarantine tool + append hash-chained audit entry
        GW-->>AI: Return sanitized list (quarantined tool hidden or marked blocked)
    else All pinned tools clean
        GW-->>AI: Return verified tool list
    end

    Note over AI,UP: Phase B — Gated Tool Call with Out-of-Band Human Approval
    AI->>GW: POST /mcp/demo — tools/call (e.g., transfer_funds / send_email)
    GW->>GW: Evaluate deterministic policy -> verdict: require_approval
    GW->>FS: Create pending ticket (approval_tickets/{ticketId}, 5m TTL)
    GW->>FS: Append hash-chained audit entry (status=pending)
    GW-->>AI: Structured APPROVAL_REQUIRED response + ticket_id + Console URL

    FS-->>UI: Realtime listener pushes pending ticket + raw-byte inspection
    UI->>GW: POST /api/approvals/{ticketId}/approve (Firebase Auth ID Token)
    GW->>FS: Mark ticket approved + issue single-use signed approval_receipt
    GW->>FS: Append hash-chained audit entry (status=approved, approver=email)

    AI->>GW: Retry tools/call with _portcullis_approval_ticket = ticketId (or auto-consumed)
    GW->>FS: Verify & atomically consume approved ticket (exact args hash match!)
    GW->>UP: Forward approved tools/call
    UP-->>GW: Upstream tool output
    GW->>GW: Redact secrets/PII & apply untrusted-content framing
    GW->>FS: Append hash-chained audit entry (status=executed)
    GW-->>AI: Sanitized tool response
```

### Why Binding the Approval Ticket to `argsHash` Matters
When the human clicks **Approve** on `ticketId`, the approval is bound cryptographically to `SHA-256(serverSlug + toolName + canonicalJson(arguments))`. If a prompt-injected agent alters even a single character of the arguments when retrying with `ticketId`, `mcp-portcullis` immediately rejects the call with `APPROVAL_ARGS_MISMATCH` and logs a tamper alert.

---

## 4. HTTP Surface Area

| Route Group | Purpose | Auth Mechanism |
|---|---|---|
| `GET /healthz` | Minimal liveness probe (`{ "status": "ok" }`) | Public |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 Protected Resource Metadata | Public (discovery) |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 Authorization Server Metadata | Public (discovery) |
| `POST /oauth/register`, `GET /oauth/authorize`, `GET /oauth/callback`, `POST /oauth/token` | OAuth 2.1 Authorization Server (PKCE `S256`, DCR, single-owner Google Sign-In) | OAuth 2.1 + `ALLOWED_OWNER_EMAILS` |
| `POST /mcp/:serverSlug` | Stateless Streamable HTTP MCP gateway for a registered upstream server | **Required:** OAuth 2.1 Bearer JWT (`aud` bound) |
| `GET /` & static assets | Live Web & Mobile Approval, Pinning Diff, Policy, and Audit Console | Public shell; all data loaded only after Firebase Auth Google Sign-In |
| `GET/POST/PUT/DELETE /api/*` | Console management API (servers, policies, pin diffs, approvals, audit export & verify, demo attack toggles) | **Required:** Firebase Auth ID Token (`verifyIdToken` + `ALLOWED_OWNER_EMAILS`) |
| `POST /demo-upstream/mcp` | Optional built-in Attack Playground MCP server (only mounted when `ENABLE_DEMO_UPSTREAM=true`; localhost/internal gateway use) | Internal loopback/shared secret |

---

## 5. Firestore Data Model (`mcp-portcullis-db`)

All collections are flat top-level collections with explicit `ownerId` fields (Firebase Auth UID) and strict `firestore.rules` (server-owned audit/OAuth collections set `allow write: if false;` for direct browser writes so all security state transitions go through verified backend routes):

| Collection | Document ID | Key Fields | Purpose |
|---|---|---|---|
| `upstream_servers` | `serverSlug` | `ownerId`, `slug`, `name`, `upstreamUrl`, `authHeaderName`, `enabled`, `createdAt` | Registered remote upstream MCP servers |
| `tool_pins` | `{serverSlug}__{toolName}` | `ownerId`, `serverSlug`, `toolName`, `schemaHash`, `status` (`pinned`/`quarantined`/`unapproved`), `approvedSnapshot`, `latestSnapshot`, `unicodeFindings`, `updatedAt` | TOFU hashes & visual diff snapshots on rug-pulls |
| `policies` | `{serverSlug}` | `ownerId`, `serverSlug`, `defaultAction` (`deny`), `rules` (ordered array of tool/arg rules), `rateLimits`, `updatedAt` | Deterministic per-server policy rules |
| `approval_tickets` | UUIDv4 (`ticketId`) | `ownerId`, `serverSlug`, `toolName`, `argsCanonical`, `argsHash`, `unicodeFlags`, `riskReason`, `requestedByEmail`, `clientId`, `status` (`pending`/`approved`/`denied`/`consumed`/`expired`), `decidedByEmail`, `createdAt`, `expiresAt` | Live HITL approval queue (readable by owner in real time via Firestore listener; written exclusively by backend) |
| `audit_ledger` | Sequential / monotonic ID | `seq`, `ownerId`, `timestamp`, `serverSlug`, `toolName`, `actorEmail`, `clientId`, `decision`, `reasonCode`, `argsHash`, `prevHash`, `entryHash` | Tamper-evident SHA-256 hash-chained audit ledger |
| `oauth_clients` / `oauth_pending_states` / `oauth_auth_codes` / `oauth_refresh_tokens` | ID / SHA-256 hash | Standard OAuth 2.1 state (backend-only; `allow read, write: if false;` in `firestore.rules`) | OAuth 2.1 DCR, PKCE, and refresh persistence |
| `rate_limits` | `{key}:{minuteBucket}` | `count`, `expiresAt` | Runaway-loop circuit breaker counters |

---

## 6. Google Cloud Deployment Model

- **Starter Tier Compatible:** Deploys directly via `gcloud alpha run deploy --source . --no-build --base-image=nodejs22 --run-upload --max=1 --no-cpu-boost` using named Firestore Enterprise database `mcp-portcullis-db` (`--free-tier-limited`) and Firebase Auth (Google Sign-In).
- **Standard GCP (`BYOP`) Ready:** Same codebase scales horizontally on Cloud Run (`min/max instances`), mounts signing & upstream secrets from **Google Cloud Secret Manager** (`--set-secrets`), and supports custom domains.
- **Testability:** All storage operations sit behind an `AppStore` interface with both `FirestoreStore` (production) and `InMemoryStore` (fast offline `vitest` & GitHub Actions CI).
