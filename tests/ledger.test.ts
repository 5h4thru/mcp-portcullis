import { describe, expect, it } from "vitest";
import { computeArgsHash } from "../src/core/canonical.js";
import {
  createLedgerEntry,
  GENESIS_HASH,
  verifyLedger,
  type LedgerEntry,
} from "../src/core/ledger.js";

describe("Offline-Verifiable SHA-256 Hash-Chained Audit Ledger", () => {
  function buildSampleChain(): LedgerEntry[] {
    const e1 = createLedgerEntry(
      {
        timestamp: "2026-12-23T21:00:00Z",
        serverSlug: "demo-bank",
        toolName: "get_account_summary",
        actorEmail: "owner@example.com",
        clientId: "mcp_client_1",
        decision: "allow",
        reasonCode: "ALLOWED",
        argsHash: computeArgsHash("demo-bank", "get_account_summary", {}),
      },
      null,
    );
    const e2 = createLedgerEntry(
      {
        timestamp: "2026-12-23T21:01:00Z",
        serverSlug: "demo-bank",
        toolName: "transfer_funds",
        actorEmail: "owner@example.com",
        clientId: "mcp_client_1",
        decision: "pending_approval",
        reasonCode: "APPROVAL_REQUIRED",
        argsHash: computeArgsHash("demo-bank", "transfer_funds", { amount: 100 }),
      },
      e1,
    );
    const e3 = createLedgerEntry(
      {
        timestamp: "2026-12-23T21:01:15Z",
        serverSlug: "demo-bank",
        toolName: "transfer_funds",
        actorEmail: "owner@example.com",
        clientId: "console",
        decision: "approved",
        reasonCode: "HUMAN_APPROVED",
        argsHash: computeArgsHash("demo-bank", "transfer_funds", { amount: 100 }),
      },
      e2,
    );
    return [e1, e2, e3];
  }

  it("verifies an intact hash-chained audit ledger", () => {
    const chain = buildSampleChain();
    expect(chain[0]?.prevHash).toBe(GENESIS_HASH);
    expect(chain[1]?.prevHash).toBe(chain[0]?.entryHash);
    expect(chain[2]?.prevHash).toBe(chain[1]?.entryHash);

    const result = verifyLedger(chain);
    expect(result).toEqual({
      valid: true,
      verifiedCount: 3,
      headHash: chain[2]?.entryHash,
    });
  });

  it("detects a single-character content modification and identifies the exact sequence number", () => {
    const chain = buildSampleChain();
    const tampered = chain.map((e) =>
      e.seq === 2 ? { ...e, decision: "allow" as const } : e,
    );
    const res = verifyLedger(tampered);
    expect(res.valid).toBe(false);
    expect(res.brokenAtSeq).toBe(2);
    expect(res.reason).toContain("Hash mismatch at seq 2");
  });

  it("detects row deletion or reordering", () => {
    const chain = buildSampleChain();
    const deletedMiddle = [chain[0]!, chain[2]!];
    const delRes = verifyLedger(deletedMiddle);
    expect(delRes.valid).toBe(false);
    expect(delRes.brokenAtSeq).toBe(3);

    const swapped = [chain[0]!, chain[2]!, chain[1]!];
    const swapRes = verifyLedger(swapped);
    expect(swapRes.valid).toBe(false);
  });
});
