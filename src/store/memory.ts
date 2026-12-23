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

function pinKey(serverSlug: string, toolName: string): string {
  return `${serverSlug}__${toolName}`;
}

export class InMemoryPortcullisStore implements PortcullisStore {
  private readonly servers = new Map<string, UpstreamServerRecord>();
  private readonly pins = new Map<string, ToolPinRecord>();
  private readonly policies = new Map<string, PolicyDocument>();
  private readonly tickets = new Map<string, ApprovalTicketRecord>();
  private readonly ledger: LedgerEntry[] = [];
  private readonly oauthClients = new Map<string, OAuthClientRecord>();
  private readonly pendingStates = new Map<string, OAuthPendingState>();
  private readonly authCodes = new Map<string, OAuthAuthCodeRecord>();
  private readonly refreshTokens = new Map<string, OAuthRefreshTokenRecord>();

  async saveUpstreamServer(server: UpstreamServerRecord): Promise<void> {
    this.servers.set(server.slug, { ...server });
  }

  async getUpstreamServer(slug: string): Promise<UpstreamServerRecord | null> {
    const found = this.servers.get(slug);
    return found ? { ...found } : null;
  }

  async listUpstreamServers(): Promise<UpstreamServerRecord[]> {
    return Array.from(this.servers.values())
      .map((s) => ({ ...s }))
      .sort((a, b) => a.slug.localeCompare(b.slug));
  }

  async deleteUpstreamServer(slug: string): Promise<boolean> {
    return this.servers.delete(slug);
  }

  async saveToolPin(pin: ToolPinRecord): Promise<void> {
    this.pins.set(pinKey(pin.serverSlug, pin.toolName), structuredClone(pin));
  }

  async getToolPin(
    serverSlug: string,
    toolName: string,
  ): Promise<ToolPinRecord | null> {
    const found = this.pins.get(pinKey(serverSlug, toolName));
    return found ? structuredClone(found) : null;
  }

  async listToolPins(serverSlug?: string): Promise<ToolPinRecord[]> {
    return Array.from(this.pins.values())
      .filter((p) => (serverSlug ? p.serverSlug === serverSlug : true))
      .map((p) => structuredClone(p))
      .sort((a, b) =>
        `${a.serverSlug}:${a.toolName}`.localeCompare(
          `${b.serverSlug}:${b.toolName}`,
        ),
      );
  }

  async savePolicy(policy: PolicyDocument): Promise<void> {
    this.policies.set(policy.serverSlug, structuredClone(policy));
  }

  async getPolicy(serverSlug: string): Promise<PolicyDocument | null> {
    const found = this.policies.get(serverSlug);
    return found ? structuredClone(found) : null;
  }

  async createApprovalTicket(ticket: ApprovalTicketRecord): Promise<void> {
    this.tickets.set(ticket.ticketId, structuredClone(ticket));
  }

  async getApprovalTicket(
    ticketId: string,
  ): Promise<ApprovalTicketRecord | null> {
    const found = this.tickets.get(ticketId);
    return found ? structuredClone(found) : null;
  }

  async listApprovalTickets(options?: {
    status?: ApprovalTicketStatus;
    limit?: number;
  }): Promise<ApprovalTicketRecord[]> {
    const nowIso = new Date().toISOString();
    const all = Array.from(this.tickets.values()).map((t) => {
      if (t.status === "pending" && t.expiresAt <= nowIso) {
        const expired: ApprovalTicketRecord = { ...t, status: "expired" };
        this.tickets.set(t.ticketId, expired);
        return expired;
      }
      return t;
    });

    return all
      .filter((t) => (options?.status ? t.status === options.status : true))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, options?.limit ?? 100)
      .map((t) => structuredClone(t));
  }

  async decideApprovalTicket(params: {
    ticketId: string;
    decision: "approved" | "denied";
    decidedByEmail: string;
    nowIso: string;
  }): Promise<ApprovalTicketRecord | null> {
    const existing = this.tickets.get(params.ticketId);
    if (!existing) return null;
    if (existing.status !== "pending") return null;
    if (existing.expiresAt <= params.nowIso) {
      this.tickets.set(existing.ticketId, { ...existing, status: "expired" });
      return null;
    }

    const updated: ApprovalTicketRecord = {
      ...existing,
      status: params.decision,
      decidedByEmail: params.decidedByEmail,
      decidedAt: params.nowIso,
    };
    this.tickets.set(updated.ticketId, updated);
    return structuredClone(updated);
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
      const ticket = this.tickets.get(params.ticketId);
      if (!ticket || ticket.status !== "approved" || ticket.expiresAt <= params.nowIso) {
        return { status: "not_found" };
      }
      if (
        ticket.serverSlug !== params.serverSlug ||
        ticket.toolName !== params.toolName ||
        ticket.argsHash !== params.argsHash
      ) {
        return { status: "args_mismatch", ticketId: ticket.ticketId };
      }
      const consumed: ApprovalTicketRecord = {
        ...ticket,
        status: "consumed",
        consumedAt: params.nowIso,
      };
      this.tickets.set(consumed.ticketId, consumed);
      return { status: "consumed", ticket: structuredClone(consumed) };
    }

    // Automatic lookup by exact (serverSlug, toolName, argsHash)
    const matching = Array.from(this.tickets.values())
      .filter(
        (t) =>
          t.status === "approved" &&
          t.expiresAt > params.nowIso &&
          t.serverSlug === params.serverSlug &&
          t.toolName === params.toolName &&
          t.argsHash === params.argsHash,
      )
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];

    if (!matching) {
      return { status: "not_found" };
    }

    const consumed: ApprovalTicketRecord = {
      ...matching,
      status: "consumed",
      consumedAt: params.nowIso,
    };
    this.tickets.set(consumed.ticketId, consumed);
    return { status: "consumed", ticket: structuredClone(consumed) };
  }

  async appendLedgerEntry(input: LedgerEntryInput): Promise<LedgerEntry> {
    const prev =
      this.ledger.length > 0 ? this.ledger[this.ledger.length - 1]! : null;
    const entry = createLedgerEntry(input, prev);
    this.ledger.push(entry);
    return { ...entry };
  }

  async listLedgerEntries(limit?: number): Promise<LedgerEntry[]> {
    const slice =
      limit && this.ledger.length > limit
        ? this.ledger.slice(this.ledger.length - limit)
        : this.ledger;
    return slice.map((e) => ({ ...e }));
  }

  async saveOAuthClient(client: OAuthClientRecord): Promise<void> {
    this.oauthClients.set(client.clientId, { ...client });
  }

  async getOAuthClient(clientId: string): Promise<OAuthClientRecord | null> {
    const found = this.oauthClients.get(clientId);
    return found ? { ...found } : null;
  }

  async countOAuthClients(): Promise<number> {
    return this.oauthClients.size;
  }

  async savePendingOAuthState(state: OAuthPendingState): Promise<void> {
    this.pendingStates.set(state.stateId, { ...state });
  }

  async consumePendingOAuthState(
    stateId: string,
  ): Promise<OAuthPendingState | null> {
    const found = this.pendingStates.get(stateId) ?? null;
    if (!found) return null;
    this.pendingStates.delete(stateId);
    if (found.expiresAt <= new Date().toISOString()) return null;
    return { ...found };
  }

  async saveOAuthAuthCode(record: OAuthAuthCodeRecord): Promise<void> {
    this.authCodes.set(record.codeHash, { ...record });
  }

  async consumeOAuthAuthCode(
    codeHash: string,
  ): Promise<OAuthAuthCodeRecord | null> {
    const found = this.authCodes.get(codeHash) ?? null;
    if (!found) return null;
    this.authCodes.delete(codeHash);
    if (found.expiresAt <= new Date().toISOString()) return null;
    return { ...found };
  }

  async saveOAuthRefreshToken(record: OAuthRefreshTokenRecord): Promise<void> {
    this.refreshTokens.set(record.tokenHash, { ...record });
  }

  async getOAuthRefreshToken(
    tokenHash: string,
  ): Promise<OAuthRefreshTokenRecord | null> {
    const found = this.refreshTokens.get(tokenHash);
    return found ? { ...found } : null;
  }

  async touchOAuthRefreshToken(
    tokenHash: string,
    lastUsedAt: string,
  ): Promise<void> {
    const found = this.refreshTokens.get(tokenHash);
    if (found) {
      this.refreshTokens.set(tokenHash, { ...found, lastUsedAt });
    }
  }

  async revokeOAuthRefreshToken(tokenHash: string): Promise<void> {
    const found = this.refreshTokens.get(tokenHash);
    if (found) {
      this.refreshTokens.set(tokenHash, { ...found, revoked: true });
    }
  }
}
