# Policy Engine, Security Algorithms & Protocol Contract

This document defines the language-agnostic protocol rules, deterministic policy schema, invisible-Unicode detector, TOFU tool-pinning algorithm, out-of-band HITL approval protocol, and hash-chained audit ledger specification for **`mcp-portcullis`**.

---

## 1. MCP Wire & OAuth 2.1 Contract

- **Endpoint:** `POST /mcp/:serverSlug` (Streamable HTTP, stateless JSON-RPC 2.0 per request).
- **Authentication:** Every request requires `Authorization: Bearer <jwt>` issued by `mcp-portcullis`'s OAuth 2.1 server with:
  - `iss === ${PUBLIC_BASE_URL}`
  - `aud === ${PUBLIC_BASE_URL}/mcp` (or `${PUBLIC_BASE_URL}/mcp/${serverSlug}`) per RFC 8707
  - `sub` ∈ `ALLOWED_OWNER_EMAILS`
- **401 Challenge:** Missing/invalid tokens return `401 Unauthorized` with:
  ```http
  WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource"
  ```
- **Supported Methods Mediated by the Gateway:**
  - `initialize` — passed/answered cleanly with gateway capabilities.
  - `tools/list` — fetched from upstream, scanned for invisible Unicode concealment, compared against pinned SHA-256 hashes, filtered by policy (denied/quarantined tools are excluded or explicitly flagged based on server policy).
  - `tools/call` — evaluated through the 6-stage deterministic gate before forwarding upstream.
  - Unsupported or unmediated methods fail closed (`-32601` Method not found).

---

## 2. Six-Stage Deterministic Gate (On Every `tools/call`)

Every incoming `tools/call` traverses six deterministic stages in strict order—failure at any stage immediately halts execution and writes an audit ledger entry:

1. **Identity & Scope Check:** Verify OAuth 2.1 JWT (`iss`, `aud`, `exp`, `sub` ∈ `ALLOWED_OWNER_EMAILS`).
2. **Pin Integrity & Concealment Check:**
   - Look up `tool_pins/{serverSlug}__{toolName}`.
   - If the tool has never been pinned, or its upstream snapshot hash changed (`status === "quarantined"`), or invisible-Unicode findings exist, **block immediately** (`TOOL_QUARANTINED` / `TOOL_UNPINNED`).
3. **Circuit Breaker / Rate Limit Check:**
   - Check per-minute call counter (`MAX_TOOL_CALLS_PER_MINUTE`) and repeated identical-call loop detector (e.g., >5 identical tool+args calls within 30s). If exceeded, block with `RATE_LIMIT_EXCEEDED`.
4. **Deterministic Policy Evaluation:**
   - Evaluate ordered `rules` for `serverSlug`; first matching rule wins; if no rule matches, apply `defaultAction` (`deny`, fail-closed).
   - Check argument constraints:
     - `denyPatterns` (regex checks, built-in path traversal `../` / `~/` / `/etc/` / `.ssh/` / `.env` guards, shell metacharacter guards where configured).
     - `allowValues` / `allowPatterns` (strict allowlists, e.g., allowed recipient domains or SQL `^SELECT\b`).
     - `maxArgBytes` (prevents oversized payload exfiltration).
   - Scan argument strings for invisible Unicode concealment; flag any finding.
5. **Out-of-Band HITL Approval Check (when policy verdict is `require_approval`):**
   - Compute `argsHash = SHA-256(serverSlug + "\0" + toolName + "\0" + canonicalJson(cleanArgs))`.
   - If an unused, unexpired, human-approved `approval_tickets` document exists matching `(ownerId, serverSlug, toolName, argsHash)`:
     - Atomically transition ticket `approved → consumed` in a Firestore transaction and proceed to Stage 6.
   - Otherwise:
     - Create a new `pending` ticket in `approval_tickets` (TTL `APPROVAL_TTL_SECONDS`, default 300s) and return MCP tool error `APPROVAL_REQUIRED` containing `{ ticket_id, approval_url, expires_at, summary }`.
6. **Upstream Forwarding & Output Sanitization:**
   - Validate upstream URL against SSRF rules (HTTPS only; block private/loopback/link-local/metadata IPs except the explicit internal demo upstream when enabled).
   - Forward the call with `UPSTREAM_TIMEOUT_MS` and `MAX_UPSTREAM_RESPONSE_BYTES`.
   - Run deterministic **Output Sanitizer** on the response:
     - Redact high-confidence secret literals (AWS keys `AKIA...`, GitHub tokens `ghp_`/`github_pat_`, GCP private keys `-----BEGIN PRIVATE KEY-----`, Bearer JWTs, OpenAI/Google API key shapes).
     - Neutralize/flag invisible Unicode characters in tool output.
     - Attach untrusted-content metadata framing so the LLM treats upstream tool outputs as external data.

---

## 3. Declarative Policy Schema

Policies are stored per upstream server (JSON/YAML) and validated strictly with Zod:

```json
{
  "version": "1",
  "serverSlug": "demo-bank",
  "defaultAction": "deny",
  "rateLimits": {
    "maxCallsPerMinute": 30,
    "maxIdenticalCallsPer30s": 5
  },
  "rules": [
    {
      "id": "allow-read-balance",
      "toolPattern": "get_*",
      "action": "allow",
      "argumentChecks": {
        "blockPathTraversal": true,
        "maxArgBytes": 4096
      }
    },
    {
      "id": "approve-transfers",
      "toolPattern": "transfer_funds",
      "action": "require_approval",
      "argumentChecks": {
        "denyRegex": {
          "memo": "(?i)(ignore previous|system prompt)"
        },
        "maxNumber": {
          "amount": 5000
        }
      },
      "reason": "Financial transfers require explicit human approval."
    },
    {
      "id": "deny-admin-delete",
      "toolPattern": "delete_*",
      "action": "deny",
      "reason": "Destructive delete tools are disabled."
    }
  ]
}
```

---

## 4. Cryptographic Tool Pinning & Invisible-Unicode Concealment Detection

### 4.1 Canonical Tool Hash (TOFU Pinning)
To prevent false positives from JSON key reordering while catching any byte-level manipulation:
```text
canonicalTool = canonicalJson({
  name: tool.name,
  description: tool.description ?? "",
  inputSchema: tool.inputSchema ?? {},
  annotations: tool.annotations ?? {}
})
schemaHash = "sha256:" + SHA256_HEX(UTF8(canonicalTool))
```
- When `tools/list` observes a tool for the first time, it is stored as `status: "unapproved"` (or auto-pinned only if explicitly opted-in for trusted dev servers; default is **review-before-pin** or **TOFU-pin-with-alert** — configurable per server, defaulting to **TOFU pin on initial registration, quarantine on any subsequent drift**).
- If `observedHash !== pinned.schemaHash`, `mcp-portcullis` immediately sets `status = "quarantined"`, saves `latestSnapshot` alongside `approvedSnapshot` for visual diffing in the Console, and refuses all calls to that tool until a human explicitly approves the new hash.

### 4.2 i18n-Honest Invisible-Unicode Detection
Inspired by real-world approval-view fidelity attacks (`mcp-turnstile`), the detector inspects UTF-8 codepoints in tool names, descriptions, schema descriptions, and call arguments:

| Codepoint Class | Range | Handling |
|---|---|---|
| **Unicode TAG Block** | `U+E0000`–`U+E007F` | **FLAG & BLOCK** except inside valid Unicode emoji subdivision flag sequences (`U+1F3F4` + tag sequence + `U+E007F`). Decodes hidden ASCII tag text so the human Console displays *what was hidden*! |
| **BiDi Overrides & Isolates** | `U+202A`–`U+202E`, `U+2066`–`U+2069`, `U+200E`, `U+200F` | **FLAG & BLOCK** (Trojan Source / visual spoofing in approval UIs). |
| **Variation Selectors Supplement** | `U+E0100`–`U+E01EF` | **FLAG** when used outside valid CJK/emoji contexts (steganography / Sneaky Bits). |
| **Zero-Width Characters** | `U+200B` (ZWSP), `U+FEFF` (BOM mid-string), `U+2060` (WJ) | **FLAG** anomalous runs or mid-identifier occurrences; **PRESERVE** legitimate emoji `U+200D` (ZWJ) and script-context `U+200C` (ZWNJ, e.g., Persian/Indic scripts). |

When concealment is detected, the Console renders **both** the *Human-Rendered View* and an *Exposed Codepoint View* highlighting the exact hidden payload.

---

## 5. Offline-Verifiable SHA-256 Hash-Chained Audit Ledger

Every ledger entry `i` (`seq = 1, 2, 3, ...`) computes:
```text
prevHash = (seq === 1) ? "GENESIS" : entry[seq - 1].entryHash
entryPayload = canonicalJson({
  seq,
  timestamp,
  serverSlug,
  toolName,
  actorEmail,
  clientId,
  decision,       // "allow" | "deny" | "pending_approval" | "approved" | "denied_by_human" | "quarantined" | "executed"
  reasonCode,
  argsHash,
  prevHash
})
entryHash = "sha256:" + SHA256_HEX(UTF8(entryPayload))
```

### Offline Verification (`verifyLedger(entries)`)
Any auditor or user can export the ledger as JSON from the Console and run `verifyLedger` (in-browser or via CLI) with zero trust in the running server:
1. Confirm `seq` is strictly contiguous (`1..N`).
2. Confirm `entry[0].prevHash === "GENESIS"` and `entry[i].prevHash === entry[i-1].entryHash`.
3. Recompute `SHA-256(canonicalJson(entryPayload))` for every row and verify exact match with `entryHash`.
4. Any deleted, modified, or reordered entry immediately breaks the chain and pinpoints the exact tampered sequence number.

---

## 6. Uniform Error & Refusal Codes

To avoid leaking policy internals or letting an agent probe hidden records, blocked MCP tool calls return structured MCP errors (`isError: true`) with uniform, minimal messages:

| Code | Meaning |
|---|---|
| `POLICY_DENIED` | Tool or arguments denied by deterministic policy (or fail-closed default). |
| `TOOL_QUARANTINED` | Upstream tool schema/description drifted from its pinned hash or contains hidden Unicode. |
| `APPROVAL_REQUIRED` | Human approval required; returns `ticket_id`, `approval_url`, and `expires_at`. |
| `APPROVAL_ARGS_MISMATCH` | Ticket was approved for different arguments than submitted. |
| `RATE_LIMIT_EXCEEDED` | Per-minute or repeated-loop circuit breaker tripped. |
| `UPSTREAM_ERROR` | Sanitized upstream connectivity or timeout failure. |
