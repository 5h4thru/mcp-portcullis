import { Firestore, Timestamp } from "@google-cloud/firestore";
import {
  createLedgerEntry,
  type LedgerEntry,
  type LedgerEntryInput,
} from "../core/ledger.js";
import type { ToolPinRecord } from "../core/pinning.js";
import type { PolicyDocument } from "../core/policy.js";
import type {
  ApprovalTicketRecord,
  ApprovalTicketStatus,
  OAuthAuthCodeRecord,
  OAuthClientRecord,
  OAuthPendingState,
  OAuthRefreshTokenRecord,
  PortcullisStore,
  UpstreamServerRecord,
} from "./types.js";

function pinDocId(serverSlug: string, toolName: string): string {
  return `${serverSlug}__${toolName.replace(/\//g, "_")}`;
}

function ledgerDocId(seq: number): string {
  return String(seq).padStart(12, "0");
}

export interface FirestoreStoreOptions {
  projectId?: string;
  databaseId: string;
}

export class FirestorePortcullisStore implements PortcullisStore {
  private readonly db: Firestore;

  constructor(options: FirestoreStoreOptions) {
    this.db = new Firestore({
      ...(options.projectId ? { projectId: options.projectId } : {}),
      databaseId: options.databaseId,
      ignoreUndefinedProperties: true,
    });
  }

  async saveUpstreamServer(server: UpstreamServerRecord): Promise<void> {
    await this.db.collection("upstream_servers").doc(server.slug).set(server);
  }

  async getUpstreamServer(slug: string): Promise<UpstreamServerRecord | null> {
    const snap = await this.db.collection("upstream_servers").doc(slug).get();
    return snap.exists ? (snap.data() as UpstreamServerRecord) : null;
  }

  async listUpstreamServers(): Promise<UpstreamServerRecord[]> {
    const snap = await this.db
      .collection("upstream_servers")
      .orderBy("slug", "asc")
      .get();
    return snap.docs.map((d) => d.data() as UpstreamServerRecord);
  }

  async deleteUpstreamServer(slug: string): Promise<boolean> {
    const ref = this.db.collection("upstream_servers").doc(slug);
    const snap = await ref.get();
    if (!snap.exists) return false;
    await ref.delete();
    return true;
  }

  async saveToolPin(pin: ToolPinRecord): Promise<void> {
    await this.db
      .collection("tool_pins")
      .doc(pinDocId(pin.serverSlug, pin.toolName))
      .set(pin);
  }

  async getToolPin(
    serverSlug: string,
    toolName: string,
  ): Promise<ToolPinRecord | null> {
    const snap = await this.db
      .collection("tool_pins")
      .doc(pinDocId(serverSlug, toolName))
      .get();
    return snap.exists ? (snap.data() as ToolPinRecord) : null;
  }

  async listToolPins(serverSlug?: string): Promise<ToolPinRecord[]> {
    const col = this.db.collection("tool_pins");
    const snap = serverSlug
      ? await col.where("serverSlug", "==", serverSlug).get()
      : await col.get();
    return snap.docs
      .map((d) => d.data() as ToolPinRecord)
      .sort((a, b) =>
        `${a.serverSlug}:${a.toolName}`.localeCompare(
          `${b.serverSlug}:${b.toolName}`,
        ),
      );
  }

  async savePolicy(policy: PolicyDocument): Promise<void> {
    await this.db.collection("policies").doc(policy.serverSlug).set(policy);
  }

  async getPolicy(serverSlug: string): Promise<PolicyDocument | null> {
    const snap = await this.db.collection("policies").doc(serverSlug).get();
    return snap.exists ? (snap.data() as PolicyDocument) : null;
  }

  async createApprovalTicket(ticket: ApprovalTicketRecord): Promise<void> {
    await this.db
      .collection("approval_tickets")
      .doc(ticket.ticketId)
      .set({
        ...ticket,
        expiresAtTs: Timestamp.fromDate(new Date(ticket.expiresAt)),
      });
  }

  async getApprovalTicket(
    ticketId: string,
  ): Promise<ApprovalTicketRecord | null> {
    const snap = await this.db
      .collection("approval_tickets")
      .doc(ticketId)
      .get();
    if (!snap.exists) return null;
    const { expiresAtTs: _ignored, ...rest } = snap.data() as Record<
      string,
      unknown
    >;
    return rest as unknown as ApprovalTicketRecord;
  }

  async listApprovalTickets(options?: {
    status?: ApprovalTicketStatus;
    limit?: number;
  }): Promise<ApprovalTicketRecord[]> {
    const snap = await this.db
      .collection("approval_tickets")
      .orderBy("createdAt", "desc")
      .limit(options?.limit ?? 100)
      .get();

    const nowIso = new Date().toISOString();
    const records = snap.docs.map((doc) => {
      const { expiresAtTs: _ignored, ...rest } = doc.data() as Record<
        string,
        unknown
      >;
      const t = rest as unknown as ApprovalTicketRecord;
      if (t.status === "pending" && t.expiresAt <= nowIso) {
        return { ...t, status: "expired" as const };
      }
      return t;
    });

    return options?.status
      ? records.filter((t) => t.status === options.status)
      : records;
  }

  async decideApprovalTicket(params: {
    ticketId: string;
    decision: "approved" | "denied";
    decidedByEmail: string;
    nowIso: string;
  }): Promise<ApprovalTicketRecord | null> {
    const ref = this.db.collection("approval_tickets").doc(params.ticketId);
    return this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return null;
      const { expiresAtTs: _ignored, ...rest } = snap.data() as Record<
        string,
        unknown
      >;
      const existing = rest as unknown as ApprovalTicketRecord;
      if (existing.status !== "pending") return null;
      if (existing.expiresAt <= params.nowIso) {
        tx.update(ref, { status: "expired" });
        return null;
      }

      const updated: ApprovalTicketRecord = {
        ...existing,
        status: params.decision,
        decidedByEmail: params.decidedByEmail,
        decidedAt: params.nowIso,
      };
      tx.update(ref, {
        status: updated.status,
        decidedByEmail: updated.decidedByEmail,
        decidedAt: updated.decidedAt,
      });
      return updated;
    });
  }

  async consumeApprovedTicket(params: {
    serverSlug: string;
    toolName: string;
    argsHash: string;
    ticketId?: string;
    nowIso: string;
  }): Promise<
    | { status: "consumed"; ticket: ApprovalTicketRecord }
    | { status: "args_mismatch"; ticketId: string }
    | { status: "not_found" }
  > {
    if (params.ticketId) {
      const ref = this.db.collection("approval_tickets").doc(params.ticketId);
      return this.db.runTransaction(async (tx) => {
        const snap = await tx.get(ref);
        if (!snap.exists) return { status: "not_found" as const };
        const { expiresAtTs: _ignored, ...rest } = snap.data() as Record<
          string,
          unknown
        >;
        const ticket = rest as unknown as ApprovalTicketRecord;
        if (ticket.status !== "approved" || ticket.expiresAt <= params.nowIso) {
          return { status: "not_found" as const };
        }
        if (
          ticket.serverSlug !== params.serverSlug ||
          ticket.toolName !== params.toolName ||
          ticket.argsHash !== params.argsHash
        ) {
          return { status: "args_mismatch" as const, ticketId: ticket.ticketId };
        }
        tx.update(ref, { status: "consumed", consumedAt: params.nowIso });
        return {
          status: "consumed" as const,
          ticket: { ...ticket, status: "consumed" as const, consumedAt: params.nowIso },
        };
      });
    }

    // Find an approved ticket matching exact argsHash, then atomically consume it
    const candidatesSnap = await this.db
      .collection("approval_tickets")
      .where("status", "==", "approved")
      .where("argsHash", "==", params.argsHash)
      .limit(5)
      .get();

    const candidate = candidatesSnap.docs
      .map((d) => {
        const { expiresAtTs: _ignored, ...rest } = d.data() as Record<
          string,
          unknown
        >;
        return rest as unknown as ApprovalTicketRecord;
      })
      .filter(
        (t) =>
          t.serverSlug === params.serverSlug &&
          t.toolName === params.toolName &&
          t.expiresAt > params.nowIso,
      )
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];

    if (!candidate) {
      return { status: "not_found" };
    }

    return this.consumeApprovedTicket({
      ...params,
      ticketId: candidate.ticketId,
    });
  }

  async appendLedgerEntry(input: LedgerEntryInput): Promise<LedgerEntry> {
    const metaRef = this.db.collection("audit_ledger_meta").doc("head");
    return this.db.runTransaction(async (tx) => {
      const metaSnap = await tx.get(metaRef);
      const prevEntry = metaSnap.exists
        ? (metaSnap.data() as LedgerEntry)
        : null;
      const entry = createLedgerEntry(input, prevEntry);
      const entryRef = this.db
        .collection("audit_ledger")
        .doc(ledgerDocId(entry.seq));
      tx.set(entryRef, entry);
      tx.set(metaRef, entry);
      return entry;
    });
  }

  async listLedgerEntries(limit = 500): Promise<LedgerEntry[]> {
    const snap = await this.db
      .collection("audit_ledger")
      .orderBy("seq", "asc")
      .limit(limit)
      .get();
    return snap.docs.map((d) => d.data() as LedgerEntry);
  }

  async saveOAuthClient(client: OAuthClientRecord): Promise<void> {
    await this.db.collection("oauth_clients").doc(client.clientId).set(client);
  }

  async getOAuthClient(clientId: string): Promise<OAuthClientRecord | null> {
    const snap = await this.db.collection("oauth_clients").doc(clientId).get();
    return snap.exists ? (snap.data() as OAuthClientRecord) : null;
  }

  async countOAuthClients(): Promise<number> {
    const agg = await this.db.collection("oauth_clients").count().get();
    return agg.data().count;
  }

  async savePendingOAuthState(state: OAuthPendingState): Promise<void> {
    await this.db
      .collection("oauth_pending_states")
      .doc(state.stateId)
      .set({
        ...state,
        expiresAtTs: Timestamp.fromDate(new Date(state.expiresAt)),
      });
  }

  async consumePendingOAuthState(
    stateId: string,
  ): Promise<OAuthPendingState | null> {
    const ref = this.db.collection("oauth_pending_states").doc(stateId);
    return this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return null;
      tx.delete(ref);
      const data = snap.data() as OAuthPendingState;
      return data.expiresAt > new Date().toISOString() ? data : null;
    });
  }

  async saveOAuthAuthCode(record: OAuthAuthCodeRecord): Promise<void> {
    await this.db
      .collection("oauth_auth_codes")
      .doc(record.codeHash)
      .set({
        ...record,
        expiresAtTs: Timestamp.fromDate(new Date(record.expiresAt)),
      });
  }

  async consumeOAuthAuthCode(
    codeHash: string,
  ): Promise<OAuthAuthCodeRecord | null> {
    const ref = this.db.collection("oauth_auth_codes").doc(codeHash);
    return this.db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return null;
      tx.delete(ref);
      const data = snap.data() as OAuthAuthCodeRecord;
      return data.expiresAt > new Date().toISOString() ? data : null;
    });
  }

  async saveOAuthRefreshToken(record: OAuthRefreshTokenRecord): Promise<void> {
    await this.db
      .collection("oauth_refresh_tokens")
      .doc(record.tokenHash)
      .set(record);
  }

  async getOAuthRefreshToken(
    tokenHash: string,
  ): Promise<OAuthRefreshTokenRecord | null> {
    const snap = await this.db
      .collection("oauth_refresh_tokens")
      .doc(tokenHash)
      .get();
    return snap.exists ? (snap.data() as OAuthRefreshTokenRecord) : null;
  }

  async touchOAuthRefreshToken(
    tokenHash: string,
    lastUsedAt: string,
  ): Promise<void> {
    await this.db
      .collection("oauth_refresh_tokens")
      .doc(tokenHash)
      .update({ lastUsedAt });
  }

  async revokeOAuthRefreshToken(tokenHash: string): Promise<void> {
    await this.db
      .collection("oauth_refresh_tokens")
      .doc(tokenHash)
      .update({ revoked: true });
  }
}
