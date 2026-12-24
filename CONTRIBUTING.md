# Contributing to `mcp-portcullis`

Thanks for helping harden the Model Context Protocol (MCP) ecosystem! Bug reports, new attack benchmark vectors, policy improvements, and documentation fixes are all welcome.

## Development Setup

1. **Prerequisites:** Node.js 22+ and Git.
2. **Fork & clone:**
   ```bash
   git clone https://github.com/<your-username>/mcp-portcullis.git
   cd mcp-portcullis
   npm install
   ```
3. **Run the full local check suite:**
   ```bash
   npm run typecheck
   npm run build
   npm test
   npm run bench:attacks
   ```

## Security & Hygiene Rules

- **Never commit secrets or local configs:** `.env`, `.firebaserc`, `firebase-applet-config.json`, API keys, tokens, or personal emails must never enter Git history.
- **Zero-vulnerability dependencies:** Avoid adding dependencies with known advisories (`npm audit` must stay clean).
- **Fail-closed by default:** Any new policy rule, scanner, or gateway branch must deny on unexpected input or parse errors.
- **Zero false positives for i18n:** Unicode concealment checks must keep legitimate emoji ZWJ sequences and international text passing cleanly.

## Great First Contributions

- **New attack benchmark vectors** in `src/cli/bench-attacks.ts` (e.g., novel Unicode smuggling, JSON-RPC edge cases, SSRF IPv6 encodings, or redaction patterns).
- **Redactor pattern coverage** in `src/core/redactor.ts` with corresponding unit tests in `tests/`.
- **Declarative policy manifest loader** & example policy templates for common MCP servers.
- **Documentation & deployment guides** for additional cloud providers or MCP clients.

## Pull Request Checklist

- [ ] `npm run typecheck` passes with 0 errors.
- [ ] `npm run build` succeeds.
- [ ] `npm test` passes (include unit tests for new logic).
- [ ] `npm run bench:attacks` passes (15/15 or higher if you added vectors).
- [ ] `npm audit` reports 0 vulnerabilities.
- [ ] Changes stay focused and follow existing TypeScript ESM conventions.

## Reporting Vulnerabilities

If you find a security issue, **please do not open a public issue.** Follow [`SECURITY.md`](SECURITY.md) to submit a private vulnerability report via GitHub Security Advisories.
