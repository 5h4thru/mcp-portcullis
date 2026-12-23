#!/usr/bin/env node
import fs from "node:fs";
import { verifyLedger, type LedgerEntry } from "../core/ledger.js";

function main(): void {
  const filePath = process.argv[2];
  if (!filePath) {
    console.error("Usage: verify-ledger <path-to-exported-ledger.json>");
    process.exit(2);
  }

  let parsed: unknown;
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    parsed = JSON.parse(raw);
  } catch (err) {
    console.error(`Failed to read/parse ledger file: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }

  const entries = Array.isArray(parsed)
    ? (parsed as LedgerEntry[])
    : parsed && typeof parsed === "object" && Array.isArray((parsed as { entries?: unknown }).entries)
      ? ((parsed as { entries: LedgerEntry[] }).entries)
      : null;

  if (!entries) {
    console.error("Expected a JSON array of ledger entries or { entries: [...] }");
    process.exit(2);
  }

  const result = verifyLedger(entries);
  if (result.valid) {
    console.log(
      `VALID: Verified ${result.verifiedCount} hash-chained ledger entries. Head: ${result.headHash ?? "EMPTY"}`,
    );
    process.exit(0);
  }

  console.error(
    `INVALID: Chain broken at seq ${result.brokenAtSeq ?? "unknown"} (${result.reason})`,
  );
  process.exit(1);
}

main();
