# mcp-portcullis

A fail-closed, serverless **security gateway and live human-in-the-loop (HITL) approval console** for remote **Model Context Protocol (MCP)** servers—built for **Google Cloud Run**, **Cloud Firestore**, and **Firebase Auth**.

Wrap any remote Streamable HTTP MCP server behind **OAuth 2.1**, **cryptographic tool-schema pinning**, **invisible-Unicode concealment detection**, **deterministic argument policies**, **out-of-band web/mobile approvals**, and an **offline-verifiable SHA-256 hash-chained audit ledger**. Works with the **Gemini app** (`gemini.google.com` & Mobile), **Google Antigravity**, Claude, Cursor, and any compliant Streamable HTTP MCP client.

![mcp-portcullis Attack Playground Walkthrough](docs/assets/demo.gif)

*51-second walkthrough: TOFU tool pinning, deterministic AWS/GitHub secret redaction, `argsHash`-locked out-of-band human approval, live rug-pull diff + decoded invisible-Unicode TAG-block quarantine, and SHA-256 hash-chain audit verification.*

## Features

- **Remote OAuth 2.1 Edge:** Protects any upstream MCP server behind HTTPS **Streamable HTTP** (`/mcp`) with RFC 9728 Protected Resource Metadata, PKCE (`S256`), Dynamic Client Registration, and a strict owner email allowlist.
- **Out-of-Band Web & Mobile Approval Console:** Works even with stateless HTTP clients that don't support interactive MCP elicitation forms. Sensitive tool calls create a pending ticket in Firestore and appear live in the Firebase-Auth-protected console for 1-click **Approve / Deny**.
- **Cryptographic Tool-Pinning & Rug-Pull Visual Diff:** SHA-256 pins every upstream tool's name, description, and JSON Schema on first approval. Silent upstream changes automatically quarantine the tool and display a side-by-side diff until re-approved.
- **Invisible-Unicode Concealment Detection:** Detects hidden Unicode TAG-block (`U+E0000–U+E007F`) and BiDi override payloads at the `tools/list` and tool-call boundaries (while preserving legitimate emoji ZWJ and international text) to eliminate the approval-view fidelity gap.
- **Deterministic Policy Engine & Circuit Breaker:** Zero-LLM-cost `allow / deny / require_approval` rules on tool names and arguments (regex, glob, path-traversal, and secret-literal checks), uniform refusal messages, response secret/PII redaction, and runaway-loop rate limiting.
- **Hash-Chained Audit Ledger:** Every allow, deny, approval, and quarantine event is linked in a SHA-256 hash chain exportable for independent offline verification.
- **Built-In Attack Playground:** Optional sandbox upstream server lets you test simulated rug-pulls, invisible-Unicode poisoning, and live HITL approvals immediately after deployment.

## Prerequisites

- **Node.js 22+**
- A **Google Cloud** project with **Cloud Run**, **Firestore**, and **Firebase Auth** (works on **Google Cloud Starter Tier** or a standard GCP project)
- **Google OAuth 2.0** client credentials for remote MCP OAuth 2.1 sign-in

## Installation & Configuration

1. **Clone the repository:**
   ```bash
   git clone https://github.com/5h4thru/mcp-portcullis.git
   cd mcp-portcullis
   ```

2. **Configure environment variables:**
   Copy the template for local development (never commit `.env`):
   ```bash
   cp .env.example .env
   ```
   Set `ALLOWED_OWNER_EMAILS` to your Google account email, generate a 32-byte random `PORTCULLIS_SIGNING_KEY`, and configure your Google OAuth credentials.

3. **Install, build, and test locally:**
   ```bash
   npm install
   npm run typecheck
   npm run build
   npm test
   ```

4. **Run the 15-vector attack benchmark:**
   ```bash
   npm run bench:attacks
   ```

5. **Verify an exported audit ledger offline:**
   ```bash
   # From inside the cloned repo
   npm run verify-ledger -- path/to/audit-ledger.json

   # Or via the CLI binary from any directory once built/linked
   npx mcp-portcullis verify-ledger path/to/audit-ledger.json
   ```

6. **Register upstream MCP servers & policies:**
   Add upstream remote HTTPS MCP servers and per-tool `allow / deny / require_approval` policies directly in the authenticated Web Console (persisted in Firestore) or seed them from a declarative policy manifest.

## Connecting Google AI & MCP Clients

Once deployed to Cloud Run (`https://<your-service>/mcp/<server-slug>`):

- **Gemini App (Web & Mobile):** Open `gemini.google.com` on desktop → **Settings → Connected Apps → Custom apps → Add**, enter your gateway HTTPS URL, and complete OAuth sign-in.
- **Google Antigravity (App & CLI):** Open **Plugins → Installed → MCP Servers → Add MCP Server (+) → + Custom**, enter your gateway HTTPS URL (OAuth: **Automatic**), and click **Authenticate**.
- **Approval Console:** Open `https://<your-service>/` in any desktop or mobile browser, sign in with Google, and approve/deny live tool requests, inspect rug-pull diffs, and verify your audit ledger.

## Security

See [`SECURITY.md`](SECURITY.md) for security invariants, scope boundaries, vulnerability reporting, and the production hardening checklist.

## License

MIT — see [`LICENSE`](LICENSE).
