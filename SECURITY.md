# Security Policy

## Core Security Invariants

`mcp-portcullis` is built as a **fail-closed governance boundary** for remote Model Context Protocol (MCP) servers. Every deployment upholds six invariants:

1. **Fail-Closed Default:** Tools without an explicit policy rule, failed policy evaluations, expired approvals, or unpinned/drifted upstream schemas are **denied**, never waved through.
2. **Non-Impersonating Human Approval:** An AI agent or MCP bearer token can request a sensitive tool call, creating a pending approval ticket, but can **never** approve its own ticket. Only a human authenticated to the out-of-band Web/Mobile Approval Console (via Firebase Auth Google Sign-In matching `ALLOWED_OWNER_EMAILS`) can mint a single-use approval verdict.
3. **Approval-View Fidelity:** Before displaying any upstream tool description or argument payload to a human approver, `mcp-portcullis` inspects raw UTF-8 codepoints for invisible Unicode TAG blocks (`U+E0000–U+E007F`), BiDi overrides, and deceptive zero-width sequences so an attacker cannot hide instructions from human eyes while delivering them to an LLM.
4. **Trust-On-First-Use (TOFU) Cryptographic Pinning:** Every upstream tool's canonical `{ name, description, inputSchema, annotations }` is SHA-256 pinned. Any silent mutation (rug-pull) automatically quarantines the tool until a human inspects the diff and explicitly re-approves it.
5. **Uniform Refusal & SSRF Defense:** Refusals return uniform policy codes without leaking internal allowlists or record existence; upstream MCP URLs must be HTTPS and reject private/link-local/metadata IP ranges (`169.254.169.254`, RFC 1918, loopback in production).
6. **Tamper-Evident Audit Ledger:** Every gateway decision is recorded in a SHA-256 hash-chained audit ledger that can be exported and independently verified offline.

## Honest Scope Boundaries

`mcp-portcullis` is defense-in-depth at the **remote MCP boundary**, not a universal AI sandbox:
- It **cannot** govern tools or local shell commands an agent executes outside the gateway.
- Deterministic output sanitization blunts known secret leaks and injection patterns, but does not mathematically eliminate all natural-language prompt injection.
- Upstream MCP servers remain trusted for what happens *behind* their own API once a call is approved.

## Reporting a Vulnerability

If you discover a security vulnerability:
- **Do not open a public GitHub issue.**
- Report it privately via GitHub's **Private Vulnerability Reporting** under this repository's **Security** tab with reproduction steps and impact.

## Production Hardening Checklist

- [ ] Set `ALLOWED_OWNER_EMAILS` strictly to authorized human reviewer account(s).
- [ ] Set `ENABLE_DEMO_UPSTREAM=false` in production deployments.
- [ ] Keep `DEFAULT_TOOL_ACTION=deny` (explicitly allowlist safe read-only tools).
- [ ] Mount `PORTCULLIS_SIGNING_KEY` and upstream credentials via Secret Manager on standard GCP deployments.
- [ ] Never commit `.env`, `.firebaserc`, or `firebase-applet-config.json` to Git.
