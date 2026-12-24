# Implementation Roadmap

This file tracks project milestones and links to internal design documents.

## Design Specifications

- [System Architecture](architecture.md) — Cloud Run, Firestore, Firebase Auth, OAuth 2.1, out-of-band HITL approval sequence, and Attack Playground topology.
- [Policy Engine & Protocol Contract](policy-and-protocol.md) — 6-stage deterministic gate, policy schema, TOFU tool pinning, i18n-honest invisible-Unicode detection, approval ticket binding, and SHA-256 hash-chained audit ledger.
- [Threat Model](threat-model.md) — STRIDE analysis, honest security boundaries, and automated security verification matrix.

## Phases

- [x] **Phase 1 — Architecture, Policy Spec & Threat Model:** Language-agnostic specifications, STRIDE threat model, and MIT open-source repository scaffolding.
- [x] **Phase 2 — Core Engine & Gateway (TypeScript / Node.js 22):**
  - [x] **2a (Deterministic Governance Core):** Invisible-Unicode scanner (i18n-safe), TOFU canonical tool-pinning & diff engine, deterministic policy engine + argument/SSRF guards + output secret redactor, runaway-loop circuit breaker, and SHA-256 hash-chained audit ledger + offline `verify` utility—fully unit-tested.
  - [x] **2b (Remote Gateway, OAuth 2.1 & Attack Playground):** Stateless Streamable HTTP `/mcp/:serverSlug` proxy, OAuth 2.1 single-owner server (RFC 9728 + PKCE + DCR), Firestore (`mcp-portcullis-db`) + InMemory stores, human-only Console REST API (`/api/*`), and the built-in Attack Playground demo upstream server.
- [x] **Phase 3 — Live Web & Mobile Approval Console + Security Rules:**
  - Interactive Console UI on Cloud Run with Firebase Auth (Google Sign-In) for live HITL approvals (Human-View vs. Exposed Codepoint View), rug-pull visual diffs, policy management, Attack Playground live simulator & toggles, and 1-click ledger verification/export.
  - Audited `firestore.rules` (scored 5/5) deployed to `mcp-portcullis-db`.
- [x] **Phase 4 — Cloud Run Deployment & End-to-End Verification:**
  - Deployed live on Google Cloud Starter Tier (`Cloud Run + Firestore + Firebase Auth`), authorized Cloud Run OAuth domains, added the 51-second live Attack Playground demo GIF to the README, and verified audit ledger export/verification end-to-end.
- [x] **Phase 5 — Open-Source Release Hardening (`v0.1.0`):**
  - GitHub Actions CI (`typecheck`, `build`, `test`), unified `mcp-portcullis` CLI `"bin"` entry (`verify-ledger`, `bench`), reproducible 15-vector `npm run bench:attacks` benchmark, `CONTRIBUTING.md`, and tagged `v0.1.0` release.
