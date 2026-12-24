#!/usr/bin/env node
import fs from "node:fs";
import { verifyLedger, type LedgerEntry } from "../core/ledger.js";
import { runAttackBenchmark } from "./bench-attacks.js";

function printHelp(): void {
  console.log(`mcp-portcullis CLI

Usage:
  mcp-portcullis verify-ledger <path-to-ledger.json>   Verify an exported SHA-256 hash-chained audit ledger offline
  mcp-portcullis bench                                 Run the 15-vector deterministic MCP attack benchmark
  mcp-portcullis --help                                Show this help message
`);
}

function runVerifyLedger(filePath: string | undefined): void {
  if (!filePath) {
    console.error("Usage: mcp-portcullis verify-ledger <path-to-exported-ledger.json>");
    process.exit(2);
  }

  let parsed: unknown;
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    parsed = JSON.parse(raw);
  } catch (err) {
    console.error(
      `Failed to read/parse ledger file: ${err instanceof Error ? err.message : String(err)}`,
    );
    process.exit(2);
  }

  const entries = Array.isArray(parsed)
    ? (parsed as LedgerEntry[])
    : parsed && typeof parsed === "object" && Array.isArray((parsed as { entries?: unknown }).entries)
      ? (parsed as { entries: LedgerEntry[] }).entries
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

function main(): void {
  const [, , command, arg] = process.argv;

  switch (command) {
    case "verify-ledger":
      runVerifyLedger(arg);
      return;
    case "bench": {
      const passedAll = runAttackBenchmark();
      process.exit(passedAll ? 0 : 1);
    }
    case "-h":
    case "--help":
    case undefined:
      printHelp();
      process.exit(command ? 0 : 2);
    default:
      console.error(`Unknown command: ${command}\n`);
      printHelp();
      process.exit(2);
  }
}

main();
