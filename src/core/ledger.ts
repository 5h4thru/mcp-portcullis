import { canonicalJson, sha256Hex } from "./canonical.js";

export type LedgerDecision =
  | "allow"
  | "deny"
  | "pending_approval"
  | "approved"
  | "denied_by_human"
  | "quarantined"
  | "executed"
  | "rate_limited";

export interface LedgerEntryInput {
  timestamp: string;
  serverSlug: string;
  toolName: string;
  actorEmail: string;
  clientId: string;
  decision: LedgerDecision;
  reasonCode: string;
  argsHash: string;
}

export interface LedgerEntry extends LedgerEntryInput {
  seq: number;
  prevHash: string;
  entryHash: string;
}

export const GENESIS_HASH = "GENESIS";

function computeEntryHash(
  seq: number,
  input: LedgerEntryInput,
  prevHash: string,
): string {
  const payload = canonicalJson({
    seq,
    timestamp: input.timestamp,
    serverSlug: input.serverSlug,
    toolName: input.toolName,
    actorEmail: input.actorEmail,
    clientId: input.clientId,
    decision: input.decision,
    reasonCode: input.reasonCode,
    argsHash: input.argsHash,
    prevHash,
  });
  return `sha256:${sha256Hex(payload)}`;
}

export function createLedgerEntry(
  input: LedgerEntryInput,
  previousEntry: LedgerEntry | null,
): LedgerEntry {
  const seq = previousEntry ? previousEntry.seq + 1 : 1;
  const prevHash = previousEntry ? previousEntry.entryHash : GENESIS_HASH;
  const entryHash = computeEntryHash(seq, input, prevHash);

  return {
    seq,
    ...input,
    prevHash,
    entryHash,
  };
}

export interface LedgerVerificationResult {
  valid: boolean;
  verifiedCount: number;
  headHash: string | null;
  brokenAtSeq?: number;
  reason?: string;
}

/**
 * Independently verifies an exported audit ledger offline with zero trust in
 * the running gateway. Detects edits, deletions, insertions, or reordering.
 */
export function verifyLedger(entries: LedgerEntry[]): LedgerVerificationResult {
  if (entries.length === 0) {
    return { valid: true, verifiedCount: 0, headHash: null };
  }

  let expectedPrevHash = GENESIS_HASH;

  for (let idx = 0; idx < entries.length; idx++) {
    const entry = entries[idx]!;
    const expectedSeq = idx + 1;

    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        verifiedCount: idx,
        headHash: idx > 0 ? entries[idx - 1]!.entryHash : null,
        brokenAtSeq: entry.seq,
        reason: `Non-contiguous sequence: expected seq ${expectedSeq}, found ${entry.seq}`,
      };
    }

    if (entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        verifiedCount: idx,
        headHash: idx > 0 ? entries[idx - 1]!.entryHash : null,
        brokenAtSeq: entry.seq,
        reason: `Broken chain link at seq ${entry.seq}: prevHash mismatch`,
      };
    }

    const recomputed = computeEntryHash(entry.seq, entry, entry.prevHash);
    if (entry.entryHash !== recomputed) {
      return {
        valid: false,
        verifiedCount: idx,
        headHash: idx > 0 ? entries[idx - 1]!.entryHash : null,
        brokenAtSeq: entry.seq,
        reason: `Hash mismatch at seq ${entry.seq}: entry content was modified`,
      };
    }

    expectedPrevHash = entry.entryHash;
  }

  return {
    valid: true,
    verifiedCount: entries.length,
    headHash: entries[entries.length - 1]!.entryHash,
  };
}
