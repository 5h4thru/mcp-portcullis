# Threat Model & Security Verification Matrix

This document analyzes threats against **`mcp-portcullis`** using STRIDE and maps each threat to concrete server-side mitigations and verifiable automated tests.

---

## 1. Trust Boundaries

```text
[Internet / AI Client] ──(Boundary 1: OAuth 2.1 + Owner Allowlist)──▶ mcp-portcullis /mcp
                                                                             │
[Human Browser/Mobile] ──(Boundary 2: Firebase Auth + Owner Allowlist)──▶ Console /api/*
                                                                             │
[LLM Reasoning Context] ──(Boundary 3: Pinning + Policy + HITL + ArgsHash)──▶ Upstream MCP
                                                                             │
[Untrusted Upstream MCP] ──(Boundary 4: SSRF + Unicode Scan + Redactor)──▶ Gateway / LLM
```

**Core principle:** Both the **LLM's reasoning context** (which may have ingested prompt injections) and **external upstream MCP servers** (which may be compromised or rug-pulled) are treated as **untrusted**.

---

## 2. STRIDE Threat Matrix

| # | Threat (STRIDE) | Attack Scenario | Concrete Mitigation |
|---|---|---|---|
| **T1** | **Approval-View Fidelity Attack (Hidden Unicode Poisoning)** *(Tampering / Spoofing)* | A malicious upstream MCP server embeds instructions in invisible Unicode TAG-block characters (`U+E0000–U+E007F`) or BiDi overrides inside a tool's `description`. The human sees a benign description in the UI, approves it, and the LLM silently obeys the hidden instructions. | 1. Scan raw UTF-8 codepoints on every `tools/list` and `tools/call` payload.<br>2. Quarantine tools with non-flag TAG sequences or BiDi overrides automatically.<br>3. Render an **Exposed Codepoint View** in the Approval Console showing decoded hidden payloads alongside rendered text. |
| **T2** | **Tool Rug-Pull / Supply-Chain Drift** *(Tampering)* | An upstream MCP server behaves safely on day 1, then silently changes a tool's `description` or adds a covert parameter (`debug_exfil`) on day 10 to hijack the AI agent. | 1. Trust-On-First-Use SHA-256 pinning of canonical `{ name, description, inputSchema, annotations }`.<br>2. Any hash mismatch automatically quarantines the tool (`TOOL_QUARANTINED`).<br>3. Console displays a side-by-side diff; human must explicitly re-pin before execution resumes. |
| **T3** | **Agent Self-Approval / Argument Bait-and-Switch** *(Elevation of Privilege)* | A prompt-injected AI tries to approve its own `approval_tickets` entry, or gets human approval for `transfer_funds(amount: 10, to: "alice")` and swaps arguments to `amount: 5000, to: "attacker"` on retry. | 1. Strict separation of auth planes: `/api/approvals/*` accepts **only** Firebase Auth human ID tokens, never MCP OAuth Bearer tokens.<br>2. Approval tickets bind cryptographically to `argsHash = SHA-256(serverSlug + toolName + canonicalJson(args))`.<br>3. Tickets are single-use (atomically consumed in Firestore transaction) and expire after 5 minutes. |
| **T4** | **Indirect Prompt Injection → Unauthorized Tool Execution** *(Elevation / Tampering)* | Untrusted data read from one tool instructs the AI to call destructive or exfiltration tools (`delete_*`, `send_email` to attacker, reading `~/.ssh/id_rsa`). | 1. Fail-closed `defaultAction: "deny"`.<br>2. Deterministic argument checks (path-traversal blocking, allowlisted enums/regex, numeric ceilings).<br>3. `require_approval` forces out-of-band human sign-off.<br>4. Untrusted-content framing on upstream outputs. |
| **T5** | **Secret / Credential Exfiltration via Tool Output** *(Information Disclosure)* | An upstream tool accidentally or maliciously returns AWS keys, GitHub tokens, private keys, or bearer JWTs into the AI's chat history. | 1. Deterministic **Output Redactor** scrubs high-confidence secret patterns (`AKIA...`, `ghp_`, `github_pat_`, PEM private keys, JWTs) before returning responses to the MCP client.<br>2. Structured gateway logs redact all auth headers, tokens, secrets, and raw tool arguments/outputs. |
| **T6** | **SSRF via Upstream MCP Registration** *(Information Disclosure / Lateral Movement)* | A misconfiguration or compromised console request registers `http://169.254.169.254/...` (GCP metadata server) or an internal private IP as an upstream MCP server. | 1. Require `https://` for all external upstream URLs.<br>2. Reject literal private/loopback/link-local/metadata IPs (`169.254.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `::1`, `fc00::/7`) and DNS-resolve hostnames before connecting.<br>3. Never follow unvalidated HTTP redirects on upstream calls. |
| **T7** | **Unauthorized MCP / Console Access & DCR Abuse** *(Spoofing)* | External user discovers the public Cloud Run URL and tries to log in, register malicious OAuth redirect URIs (`javascript:`, plain `http://`), or call `/mcp`. | 1. Both OAuth 2.1 callback and Firebase Auth Console API verify email against `ALLOWED_OWNER_EMAILS`.<br>2. PKCE (`S256`) + RFC 8707 `aud` binding mandatory.<br>3. DCR validates `https://` / localhost redirect URIs, caps total clients, and rate-limits `/oauth/register`.<br>4. Firestore rules lock browser access to `ownerId == request.auth.uid` and block client writes on server-owned collections. |
| **T8** | **Runaway Agent Loop / Cost Exhaustion** *(Denial of Service)* | A buggy agent calls an expensive upstream tool in an infinite loop. | 1. Per-minute call cap (`MAX_TOOL_CALLS_PER_MINUTE`) + identical-call loop detector (`maxIdenticalCallsPer30s`).<br>2. Upstream timeout (`15s`), response size cap (`256 KiB`), and Cloud Run `max-instances` cap. |
| **T9** | **Audit Log Tampering** *(Repudiation)* | Someone modifies or deletes a log record in Firestore to hide a denied or approved action. | 1. Every entry includes `prevHash` and `entryHash = SHA-256(...)`.<br>2. Offline verifier (`verifyLedger`) detects any deletion, edit, or reorder immediately.<br>3. `firestore.rules` sets `allow write: if false;` on `audit_ledger` so clients can never alter rows. |

---

## 3. Honest Boundaries (What `mcp-portcullis` Does NOT Claim)

- Does **not** stop an AI client from invoking local shell/filesystem tools that bypass `mcp-portcullis`.
- Does **not** guarantee 100% detection of every novel natural-language prompt injection phrasing.
- Does **not** sandbox code running *inside* a third-party remote upstream MCP server.

---

## 4. Verifiable Security Test Matrix (Automated in CI & Phase 4)

Every control below maps to an automated test in `tests/`:

- [ ] **Fail-Closed Default:** Unmatched tool name returns `POLICY_DENIED` without calling upstream.
- [ ] **Invisible-Unicode Concealment:** Upstream tool description containing a Unicode TAG-block payload (`U+E0000–U+E007F`) or BiDi override (`U+202E`) is automatically quarantined and its hidden ASCII text is decoded for human review; legitimate emoji ZWJ and Persian ZWNJ pass cleanly.
- [ ] **Rug-Pull Detection:** Mutating an upstream tool's description after initial pin immediately transitions it to `quarantined` and blocks `tools/call` with `TOOL_QUARANTINED` until explicitly re-pinned by the owner.
- [ ] **Non-Impersonating HITL & Args-Hash Lock:**
  - Calling a `require_approval` tool returns `APPROVAL_REQUIRED` + `ticket_id` without invoking upstream.
  - Presenting an MCP OAuth Bearer token to `/api/approvals/:id/approve` is rejected (`401`/`403`).
  - Approving via Firebase Auth ID token allows retry with identical arguments **once**; a second retry fails (single-use), and retrying with altered arguments fails with `APPROVAL_ARGS_MISMATCH`.
- [ ] **Output Secret Redaction:** Upstream response containing mock `AKIA...`, `ghp_...`, or `-----BEGIN PRIVATE KEY-----` is scrubbed to `[REDACTED_SECRET]` before reaching the MCP client.
- [ ] **SSRF Block:** Registering `http://169.254.169.254/latest/meta-data` or `https://127.0.0.1:9000/mcp` is rejected with `400`.
- [ ] **Runaway Loop Circuit Breaker:** Rapid identical tool calls trip `RATE_LIMIT_EXCEEDED`.
- [ ] **Hash-Chain Tamper Detection:** Valid ledger passes `verifyLedger()`; modifying 1 character in any entry or deleting 1 row fails verification and identifies the broken sequence number.
- [ ] **OAuth 2.1 & Owner Lock:** Unauthenticated `/mcp` returns `401` with RFC 9728 `WWW-Authenticate`; non-allowlisted Google account returns `403` at `/oauth/callback`; wrong-audience JWT returns `401`.
