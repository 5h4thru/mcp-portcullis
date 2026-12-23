import type { LedgerEntry, LedgerEntryInput } from "../core/ledger.js";
import type { ToolPinRecord } from "../core/pinning.js";
import type { PolicyDocument } from "../core/policy.js";
import type { UnicodeFinding } from "../core/unicode.js";

export interface UpstreamServerRecord {
  slug: string;
  name: string;
  kind: "http" | "demo";
  upstreamUrl: string;
  authHeaderName?: string;
  authHeaderValue?: string;
  enabled: boolean;
  ownerEmail: string;
  createdAt: string;
  updatedAt: string;
}

export type ApprovalTicketStatus =
  | "pending"
  | "approved"
  | "denied"
  | "consumed"
  | "expired";

export interface ApprovalTicketRecord {
  ticketId: string;
  serverSlug: string;
  toolName: string;
  argsCanonical: string;
  argsExposedView: string;
  argsHash: string;
  unicodeFindings: UnicodeFinding[];
  riskReason: string;
  requestedByEmail: string;
  clientId: string;
  status: ApprovalTicketStatus;
  decidedByEmail?: string;
  decidedAt?: string;
  consumedAt?: string;
  createdAt: string;
  expiresAt: string;
}

export interface OAuthClientRecord {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  createdAt: string;
}

export interface OAuthPendingState {
  stateId: string;
  clientId: string;
  redirectUri: string;
  scope: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  clientState?: string;
  resource: string;
  expiresAt: string;
}

export interface OAuthAuthCodeRecord {
  codeHash: string;
  clientId: string;
  userEmail: string;
  scope: string;
  codeChallenge: string;
  resource: string;
  redirectUri: string;
  expiresAt: string;
}

export interface OAuthRefreshTokenRecord {
  tokenHash: string;
  clientId: string;
  userEmail: string;
  scope: string;
  resource: string;
  revoked: boolean;
  createdAt: string;
  lastUsedAt: string;
}

export interface PortcullisStore {
  // Upstream servers
  saveUpstreamServer(server: UpstreamServerRecord): Promise<void>;
  getUpstreamServer(slug: string): Promise<UpstreamServerRecord | null>;
  listUpstreamServers(): Promise<UpstreamServerRecord[]>;
  deleteUpstreamServer(slug: string): Promise<boolean>;

  // Tool pins
  saveToolPin(pin: ToolPinRecord): Promise<void>;
  getToolPin(serverSlug: string, toolName: string): Promise<ToolPinRecord | null>;
  listToolPins(serverSlug?: string): Promise<ToolPinRecord[]>;

  // Policies
  savePolicy(policy: PolicyDocument): Promise<void>;
  getPolicy(serverSlug: string): Promise<PolicyDocument | null>;

  // HITL approval tickets
  createApprovalTicket(ticket: ApprovalTicketRecord): Promise<void>;
  getApprovalTicket(ticketId: string): Promise<ApprovalTicketRecord | null>;
  listApprovalTickets(options?: {
    status?: ApprovalTicketStatus;
    limit?: number;
  }): Promise<ApprovalTicketRecord[]>;
  decideApprovalTicket(params: {
    ticketId: string;
    decision: "approved" | "denied";
    decidedByEmail: string;
    nowIso: string;
  }): Promise<ApprovalTicketRecord | null>;
  consumeApprovedTicket(params: {
    serverSlug: string;
    toolName: string;
    argsHash: string;
    ticketId?: string;
    nowIso: string;
  }): Promise<
    | { status: "consumed"; ticket: ApprovalTicketRecord }
    | { status: "args_mismatch"; ticketId: string }
    | { status: "not_found" }
  >;

  // Hash-chained audit ledger
  appendLedgerEntry(input: LedgerEntryInput): Promise<LedgerEntry>;
  listLedgerEntries(limit?: number): Promise<LedgerEntry[]>;

  // OAuth 2.1 state
  saveOAuthClient(client: OAuthClientRecord): Promise<void>;
  getOAuthClient(clientId: string): Promise<OAuthClientRecord | null>;
  countOAuthClients(): Promise<number>;
  savePendingOAuthState(state: OAuthPendingState): Promise<void>;
  consumePendingOAuthState(stateId: string): Promise<OAuthPendingState | null>;
  saveOAuthAuthCode(record: OAuthAuthCodeRecord): Promise<void>;
  consumeOAuthAuthCode(codeHash: string): Promise<OAuthAuthCodeRecord | null>;
  saveOAuthRefreshToken(record: OAuthRefreshTokenRecord): Promise<void>;
  getOAuthRefreshToken(tokenHash: string): Promise<OAuthRefreshTokenRecord | null>;
  touchOAuthRefreshToken(tokenHash: string, lastUsedAt: string): Promise<void>;
  revokeOAuthRefreshToken(tokenHash: string): Promise<void>;
}
