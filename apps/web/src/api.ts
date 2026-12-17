const BASE = "/api/v1";
/** Where consoles before cookie sessions kept the access key. Read once, then removed. */
const LEGACY_KEY_STORAGE = "f0_api_key";

export type { DashboardStats } from "@f0/deception-shared";
import { z } from "zod";
import {
  campaignRowsSchema, type Placement,
  type TokenCheck, type TokenCheckRecord, type WatchEvent,
  agentGroupDetailSchema,
  agentGroupListSchema,
  agentGroupSchema,
  agentSummarySchema,
  memberRefusalSchema,
  type agentGroupInputSchema,
  type agentGroupSaveSchema,
  type AgentGroupDetail,
  type MemberRefusal,
  tokenListQuerySchema,
  type AgentApproval,
  type AgentGroup,
  type AgentSummary,
  type EnrollApproval,
  type TokenListRow,
  agentInfoSchema,
  breadcrumbAbandonSchema,
  breadcrumbAgentCountsSchema,
  breadcrumbListSchema,
  breadcrumbRevealSchema,
  breadcrumbSchema,
  cloudDecoyStatusSchema,
  coverageSchema,
  credentialRevealSchema,
  incidentGroupPageSchema,
  incidentListPageSchema,
  knownNetworkSchema,
  suppressionChangeSchema,
  suppressionSchema,
  tokenListPageSchema,
  type AccessKeyCreateInput,
  type AccessKeyRow,
  type AgentInfo,
  type AlertChannelFilter,
  type AuditPage,
  type AuditQuery,
  type Breadcrumb,
  type BreadcrumbAbandon,
  type BreadcrumbAgentCounts,
  type BreadcrumbPlant,
  type BreadcrumbReveal,
  type CloudDecoyStatus,
  type Coverage,
  type IncidentBreadcrumb,
  incidentBreadcrumbSchema,
  type CapturedEntry,
  type ChannelHealth,
  type CredentialReveal,
  type DashboardStats,
  type DeliveryStatus,
  type HostWriteStatus,
  type Incident as IncidentShape,
  type IncidentGroupPage,
  type IncidentWorkflowUpdate,
  type IncidentSeverity,
  type KnownNetwork,
  type Suppression,
  type SuppressionChange,
  type TokenListPage,
  meResponseSchema,
  serverStatusSchema,
  authConfigResponseSchema,
  userListResponseSchema,
  endUserSessionsResponseSchema,
  userIdParamsSchema,
  type AuthConfigResponse,
  type UserRow,
  type ServerStatus,
} from "@f0/deception-shared";

/**
 * The access key a console from before cookie sessions left in
 * localStorage, removed from storage whatever happens next: the caller
 * exchanges it for a session once and the browser never holds it again.
 */
export function takeLegacyKey(): string | null {
  let key: string | null = null;
  try {
    key = localStorage.getItem(LEGACY_KEY_STORAGE);
  } catch {
    // Storage disabled or blocked: nothing this page could read.
  } finally {
    try {
      localStorage.removeItem(LEGACY_KEY_STORAGE);
    } catch {
      // Storage refused the removal: there is nothing more the page can do.
    }
  }
  return key;
}

/** Thrown on HTTP 401 so the app can show the login gate. */
export class UnauthorizedError extends Error {
  constructor() {
    super("401: authentication required");
    this.name = "UnauthorizedError";
  }
}

/**
 * Thrown when a reveal is refused with 401 step_up_required: the session
 * last confirmed its key more than 5 minutes ago. The session is still
 * signed in, so the page asks for the key (lib/step-up.ts) rather than
 * showing the sign-in screen.
 */
export class StepUpRequiredError extends Error {
  constructor(message = "Confirm your access key to continue.") {
    super(message);
    this.name = "StepUpRequiredError";
  }
}

/**
 * Thrown when the API answers 403 forbidden: the signed-in role lacks the
 * permission the route declares. Its message is what the console shows.
 */
export class ForbiddenError extends Error {
  /** The permission the route needs, as the API named it. */
  readonly permission: string | null;
  constructor(permission: string | null) {
    super("Your role does not allow this");
    this.name = "ForbiddenError";
    this.permission = permission;
  }
}

/**
 * Any other refusal or failure the API answered. The message is what the
 * console shows (`<status>: <the API's message>`); `status` and `code`
 * (the body's `error` field) let a caller tell its cases apart.
 */
export class ApiError extends Error {
  readonly status: number;
  /** The `error` field of the body: `nothing_captured`, `Not Found`, …; null when absent. */
  readonly code: string | null;
  /** The body's `reason` (a `path_refused`'s rule: `denied`, `too_long`, …); null when absent. */
  readonly reason: string | null;
  /** The body's `message` alone, without the status; the raw body when it had none. */
  readonly detail: string;
  /** The body as a JSON object (a refusal's other fields: `sensorsVersion`, `members`); empty when it was not one. */
  readonly body: Readonly<Record<string, unknown>>;
  constructor(
    status: number,
    message: string,
    code: string | null,
    reason: string | null = null,
    body: Readonly<Record<string, unknown>> = {},
  ) {
    super(`${status}: ${message}`);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.reason = reason;
    this.detail = message;
    this.body = body;
  }
}

/**
 * A sensor save refused with 409 sensors_changed: someone saved this
 * agent's sensors after the edit was loaded, and nothing of this save was
 * written. `current` is the version the API holds now.
 */
export class SensorsChangedError extends ApiError {
  readonly current: number;
  constructor(message: string, current: number, body: Readonly<Record<string, unknown>>) {
    super(409, message, "sensors_changed", null, body);
    this.name = "SensorsChangedError";
    this.current = current;
  }
}

/**
 * A group change refused on its members (409 member_refused): a profile
 * save or a member add any member would break a rule by, and nothing was
 * changed on any member. `members` are the refused members the API named
 * (at most 20; its message counts them all), each with its reason.
 */
/**
 * A refused member as the console reads it: the shared shape with any error
 * code, so a member refused for a reason a newer API adds is still listed
 * (the console shows the API's words, never the code).
 */
const shownMemberRefusalSchema = memberRefusalSchema.extend({ error: z.string() });
export type ShownMemberRefusal = z.infer<typeof shownMemberRefusalSchema>;

export class MemberRefusedError extends ApiError {
  readonly members: readonly ShownMemberRefusal[];
  constructor(message: string, members: readonly ShownMemberRefusal[], body: Readonly<Record<string, unknown>>) {
    super(409, message, "member_refused", null, body);
    this.name = "MemberRefusedError";
    this.members = members;
  }
}

/**
 * `err` as the group routes' refusals are told apart: 409 member_refused as
 * MemberRefusedError (with each named member it can read, whatever its
 * error code: one of another shape is left out, the message still counts
 * it), 409 sensors_changed
 * with the group's current `version` as SensorsChangedError; anything else
 * as it came.
 */
function groupRefusal(err: unknown): unknown {
  if (!(err instanceof ApiError) || err.status !== 409) return err;
  if (err.code === "member_refused") {
    const listed = err.body["members"];
    const members = (Array.isArray(listed) ? listed : []).flatMap((m: unknown) => {
      const one = shownMemberRefusalSchema.safeParse(m);
      return one.success ? [one.data] : [];
    });
    return new MemberRefusedError(err.detail, members, err.body);
  }
  const current = err.body["version"];
  if (err.code === "sensors_changed" && typeof current === "number" && Number.isSafeInteger(current) && current >= 1) {
    return new SensorsChangedError(err.detail, current, err.body);
  }
  return err;
}

/**
 * A new group as POST /agent-groups takes it (the shared schema's input);
 * its sensors as the editor sends an agent's (SensorSave), checked by the API.
 */
export type AgentGroupCreate = Omit<z.input<typeof agentGroupInputSchema>, "sensors"> & { sensors?: readonly SensorSave[] };
/** A group save as PUT /agent-groups/:id takes it: the fields that change, and the version it was edited from. */
export type AgentGroupSaveInput = Omit<z.input<typeof agentGroupSaveSchema>, "sensors"> & { sensors?: readonly SensorSave[] };

/**
 * A failure in words for the page: the API's own message (`detail`, without
 * the "400: " of `message`) for a refusal, the error's message otherwise.
 */
export function errorText(err: unknown): string {
  if (err instanceof ApiError) return err.detail;
  return err instanceof Error ? err.message : String(err);
}

let unauthorizedHandler: (() => void) | null = null;

/** Registered once by the app: called whenever the API answers 401. */
export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn;
}

export interface TokenArtifact {
  kind: "url" | "hostname" | "file_download";
  label: string;
  value: string;
  /** Present in create responses for file_download artifacts. */
  file?: { filename: string; contentType: string };
}

export interface TokenRow {
  id: string;
  type: string;
  memo: string | null;
  status: string;
  config: Record<string, unknown>;
  createdAt: string;
  hitCount?: number;
  /**
   * A cloud token's decoy (aws_keys, azure_config): its state and key id,
   * never a secret; null for another type, absent from an older API.
   */
  cloud?: CloudDecoyStatus | null;
  /** Sorted, each once; absent from an older API. */
  tags?: string[];
  /** Who answers for the token; null when none. */
  owner?: string | null;
  /** Where and how it was planted (never written into its files); null when none. */
  placement?: string | null;
  /** When it is due for review, UTC ISO; null when none. */
  reviewAt?: string | null;
  /** An active token whose review date has come. */
  reviewDue?: boolean;
}

/** The organising fields a token create or edit takes; `""` or null clears owner and placement. */
export interface TokenMetaFields {
  campaign?: Placement;
  tags?: string[];
  owner?: string | null;
  placement?: string | null;
  reviewAt?: string | null;
}

export interface TokenFileRow {
  idx: number;
  filename: string;
  contentType: string;
}

/** GET /tokens/:id — list row plus display artifacts and stored files. */
export interface TokenDetail extends TokenRow {
  checks?: TokenCheckRecord[];
  artifacts?: TokenArtifact[];
  files?: TokenFileRow[];
}

export interface GeoInfo {
  country?: string;
  countryName?: string;
  city?: string;
  asn?: number;
  org?: string;
}

export interface Incident {
  id: string;
  tokenId: string;
  tokenType?: string;
  severity: IncidentSeverity;
  acknowledged: boolean;
  event: {
    kind: string;
    sourceIp?: string;
    http?: { method: string; host: string; path: string; userAgent?: string };
    dns?: { queryName: string; queryType: string };
    detail?: Record<string, unknown>;
    /**
     * What was captured, never the values (POST /incidents/:id/reveal
     * returns those). Read it with `capturedEntries`, which drops
     * malformed entries.
     */
    captured?: unknown;
  };
  seenAt: string;
  /** When the API stored it; differs from seenAt for queued/replayed events. */
  receivedAt: string;
  /** Suppressed by the throttle on throttled channels (counted in a digest). */
  throttled?: boolean;
  /** Present on GET /incidents/:id only. */
  alerts?: IncidentAlert[];
  // Populated at ingest (GeoIP enrichment); null when disabled/unmatched.
  sourceIp?: string | null;
  geo?: GeoInfo | null;
  notes?: string | null;
  /** The agent that reported it; null or absent for the gateway's and a console key's events. */
  agentId?: IncidentShape["agentId"];
  /** GET /incidents/:id only: the reporting agent while it is enrolled, else null. */
  agent?: IncidentShape["agent"];
  /**
   * The breadcrumb the captured credential came from, as found at ingest;
   * null or absent when none. Read it with `incidentBreadcrumbOf`, which
   * drops a malformed one.
   */
  breadcrumb?: unknown;
  /** The incident group it joined; null while ungrouped; absent from an older API. */
  groupId?: IncidentShape["groupId"];
  /** The suppression that held back its alert, with its reason; null when none. */
  suppression?: IncidentShape["suppression"];
  /** What is known about its source address (labels only); null when nothing. */
  sourceLabels?: IncidentShape["sourceLabels"];
  /** Its ATT&CK techniques; absent from an older API. Read it with `techniquesOf` (lib/coverage), which drops a malformed one. */
  attack?: IncidentShape["attack"];
}

/** An incident's breadcrumb link, checked against the shared schema; null when there is none or it does not fit. */
export function incidentBreadcrumbOf(incident: Pick<Incident, "breadcrumb">): IncidentBreadcrumb | null {
  if (incident.breadcrumb == null) return null;
  const parsed = incidentBreadcrumbSchema.safeParse(incident.breadcrumb);
  return parsed.success ? parsed.data : null;
}

export type { CapturedEntry };

export interface IncidentAlert {
  channelId: string;
  channelLabel: string;
  channelKind: string;
  kind: "incident" | "digest" | "system";
  status: DeliveryStatus;
  attempts: number;
  sentAt: string | null;
  lastError: string | null;
  nextAttemptAt: string | null;
}

/** What the agent last reported about a sensor (see agentInfoSchema). */
type SensorRunReport = Pick<AgentInfo["sensors"][number], "state" | "stateError" | "stateAt" | "panics">;

export interface SensorRow extends SensorRunReport {
  id: string;
  agentId?: string;
  /** The group the sensor comes from (read-only in the agent's editor); null for the agent's own; absent from an older API. */
  groupId?: string | null;
  kind: string;
  enabled: boolean;
  config: Record<string, unknown>;
  /** The configured decoy files the agent is not being given, and why (absent from an older API). */
  undelivered?: AgentInfo["sensors"][number]["undelivered"];
}

export interface AgentRow {
  id: string;
  hostname: string;
  platform: string;
  version: string;
  memo?: string | null;
  status: string;
  lastSeenAt: string | null;
  /** Until when an enrollment under this hostname may replace the agent's key; null when closed. */
  reenrollUntil: string | null;
  /**
   * The agent's host writer as its last heartbeat reported it; null: it has
   * not reported one (a release before host-write records); absent from an
   * older API. Its `error` is the agent's text.
   */
  hostWrites?: HostWriteStatus | null;
  /** The address of its last heartbeat (may be shared, NAT); null when none parsed; absent from an older API. */
  lastSourceIp?: string | null;
  /** `pending`: it waits for an operator's approval and is given nothing; absent from an older API. */
  approval?: AgentApproval;
  /** The group whose sensors it runs; null when none; absent from an older API. */
  groupId?: string | null;
  /** The version its sensors are at: a save names the one it was edited from; absent from an older API. */
  sensorsVersion?: number;
  /** The enrolment token of its latest enrolment: a managed token's id, or `bootstrap`; null from before. */
  enrolledVia?: string | null;
  /** Since when it waits for approval; null while approved. */
  pendingSince?: string | null;
  sensors: SensorRow[];
}

/** A sensor as a save sends it: `id` names a stored sensor of the agent's own to keep. */
export interface SensorSave {
  id?: string;
  kind: string;
  enabled: boolean;
  config: object;
}

/** The token list's filters a picker reads with (one page of them: readTokenPicker). */
export type TokenListQueryInput = Omit<z.input<typeof tokenListQuerySchema>, "limit" | "cursor">;

export type { AgentGroup, AgentGroupDetail, AgentSummary, EnrollApproval, MemberRefusal, TokenListRow };

export type { Breadcrumb, BreadcrumbAbandon, BreadcrumbPlant, BreadcrumbReveal, HostWriteStatus, IncidentBreadcrumb };

export interface AlertChannel {
  id: string;
  kind: string;
  label: string;
  enabled: boolean;
  failureCount: number;
  createdAt: string;
  config: Record<string, unknown>;
  filter: AlertChannelFilter | null;
  /** false = every incident is delivered, no throttling. */
  throttle: boolean;
  health: ChannelHealth;
  /** Turned off by the pre-outbox circuit breaker; needs a re-enable. */
  legacyBreakerDisabled: boolean;
  /**
   * Present when a stored secret of this channel does not open (the master
   * key is wrong or missing): that field reads null, and the channel cannot
   * send until the key is right.
   */
  storedSecretError?: string;
}

export interface ChannelDelivery {
  incidentId: string | null;
  id: string;
  alertId: string;
  kind: "incident" | "digest" | "system";
  severity: IncidentSeverity;
  status: DeliveryStatus;
  attempts: number;
  lastError: string | null;
  createdAt: string;
  sentAt: string | null;
  nextAttemptAt: string | null;
}

/** Fields of a channel the console can change; `filter: null` clears it. */
export interface ChannelPatch {
  enabled?: boolean;
  label?: string;
  config?: Record<string, unknown>;
  filter?: AlertChannelFilter | null;
  throttle?: boolean;
}

export type AuthKeyRow = AccessKeyRow;

/** POST /auth/keys: the row's fields plus the key itself, returned this once. */
export type CreatedAuthKey = Pick<AccessKeyRow, "id" | "label" | "role" | "expiresAt"> & { key: string };

export type { ServerStatus };
export type Capabilities = ServerStatus["capabilities"];

export interface ReleaseKeyRow {
  id: string;
  label: string;
  publicKey: string;
  createdAt: string;
}

export interface EnrollmentTokenRow {
  id: string;
  label: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  uses: number;
  createdAt: string;
  /** Whether the agents it enrolls wait for approval (`required`) or not (`auto`); absent from an older API. */
  approval?: EnrollApproval;
}

export interface DeploymentRow {
  id: string;
  tokenId: string;
  kind: "file" | "shortcut";
  targetDir: string;
  filename: string;
  url: string | null;
  status: "pending" | "done" | "failed" | "retiring" | "retired" | "retire_refused";
  /** A failure's text, as the agent sent it (`path refused (<reason>): …`). */
  error: string | null;
  /** A success's note, as the agent sent it (`already_present: …`); absent from an older API. */
  note?: string | null;
  createdAt: string;
  completedAt: string | null;
}

export interface CodeSignCertRow {
  id: string;
  label: string;
  subject: string;
  issuer: string;
  notAfter: string;
  createdAt: string;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  return (await (await response(path, init)).json()) as T;
}

/** `request`, with the answer's headers (a capped list's x-total-count). */
async function response(path: string, init?: RequestInit): Promise<Response> {
  // No Authorization header: the session cookie (HttpOnly, Path=/api)
  // authenticates every same-origin request.
  const res = await fetch(`${BASE}${path}`, {
    ...init,
    // Only when a body is present — an empty body with a JSON
    // content-type is a 400 (FST_ERR_CTP_EMPTY_JSON_BODY).
    headers: init?.body ? { "content-type": "application/json" } : {},
  });
  if (res.status === 401) {
    // A reveal refused for a step-up keeps the session: only that refusal
    // is told apart, every other 401 ends at the sign-in screen.
    const refusal = await stepUpRefusal(res);
    if (refusal !== null) throw refusal;
    unauthorizedHandler?.();
    throw new UnauthorizedError();
  }
  if (!res.ok) {
    const body = await res.text();
    // Fastify error bodies are JSON with a message field — surface that,
    // not the raw blob (e.g. channel test failures).
    let message = body;
    let parsed: { message?: unknown; error?: unknown; permission?: unknown; reason?: unknown } = {};
    try {
      parsed = JSON.parse(body) as typeof parsed;
      if (typeof parsed.message === "string" && parsed.message) message = parsed.message;
    } catch {
      /* not JSON — use the raw body */
    }
    if (res.status === 403 && parsed.error === "forbidden") {
      throw new ForbiddenError(typeof parsed.permission === "string" ? parsed.permission : null);
    }
    if (res.status === 403 && parsed.error === "cross_site") {
      throw new Error(
        "Request refused: it did not come from this console. Reload the page and try again.",
      );
    }
    throw new ApiError(
      res.status,
      message,
      typeof parsed.error === "string" ? parsed.error : null,
      typeof parsed.reason === "string" ? parsed.reason : null,
      typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {},
    );
  }
  return res;
}

/** The StepUpRequiredError a 401 answer carries, or null when it is another 401. */
async function stepUpRefusal(res: Response): Promise<StepUpRequiredError | null> {
  let body: { error?: unknown; message?: unknown };
  try {
    body = (await res.json()) as typeof body;
  } catch {
    return null;
  }
  if (body === null || typeof body !== "object" || body.error !== "step_up_required") return null;
  return typeof body.message === "string" && body.message !== ""
    ? new StepUpRequiredError(body.message)
    : new StepUpRequiredError();
}

/**
 * `value` read with `schema`: keys the schema does not name are dropped. A
 * value that does not fit throws, without quoting it.
 */
function parsedAnswer<T>(schema: { safeParse(v: unknown): { success: true; data: T } | { success: false } }, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new Error("The server's answer was not understood.");
  return parsed.data;
}

export async function getAuthConfig(): Promise<AuthConfigResponse> {
  // Public options cannot establish or invalidate a session.
  const res = await fetch(`${BASE}/auth/config`, { credentials: "omit", signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error("Sign-in options unavailable.");
  return parsedAnswer(authConfigResponseSchema, await res.json());
}

export async function listUsers(): Promise<UserRow[]> {
  return parsedAnswer(userListResponseSchema, await request("/auth/users")).users;
}

function userPath(id: string): string {
  return "/auth/users/" + userIdParamsSchema.parse({ id }).id;
}

export async function disableUser(id: string): Promise<void> {
  await response(userPath(id) + "/disable", { method: "POST" });
}

export async function enableUser(id: string): Promise<void> {
  await response(userPath(id) + "/enable", { method: "POST" });
}

export async function endUserSessions(id: string): Promise<number> {
  return parsedAnswer(endUserSessionsResponseSchema,
    await request(userPath(id) + "/sessions/end", { method: "POST" })).ended;
}

export function oidcLoginUrl(returnTo: string): string {
  return `${BASE}/auth/oidc/login?returnTo=${encodeURIComponent(returnTo)}`;
}

export function oidcStepUpUrl(returnTo: string): string {
  return `${BASE}/auth/oidc/step-up?returnTo=${encodeURIComponent(returnTo)}`;
}

/**
 * Exchange an access key for a session: the API sets the HttpOnly session
 * cookie and answers 204. The key is sent once, in the body, and kept
 * nowhere. Throws when the sign-in fails, with a message that tells a
 * wrong key from too many attempts, from a server that could not be
 * reached and from one that failed.
 */
export async function login(key: string): Promise<void> {
  let res: Response;
  try {
    res = await fetch(`${BASE}/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ key }),
    });
  } catch {
    throw new Error("The server could not be reached. Check the connection and try again.");
  }
  if (res.ok) return;
  if (res.status === 401 || res.status === 400) throw new Error("Invalid key");
  if (res.status === 429) {
    throw new Error("Too many sign-in attempts from this address. Wait a minute and try again.");
  }
  // 502, 503 and 504 come from whatever stands in front of the API: it
  // could not get an answer. Any other 5xx is the API answering that it failed.
  if (res.status === 502 || res.status === 503 || res.status === 504) {
    throw new Error(`The server could not be reached (HTTP ${res.status}). Try again later.`);
  }
  if (res.status >= 500) throw new Error(`The server failed (HTTP ${res.status}). Try again later.`);
  throw new Error(`Sign-in refused (HTTP ${res.status})`);
}

/**
 * Confirm this session's access key again, so it may reveal a secret for
 * the next 5 minutes. The key is sent once, in the body, and kept nowhere.
 * Throws with words for a key that is not the session's and for too many
 * attempts; a session that has ended goes to the sign-in screen
 * (UnauthorizedError).
 */
export async function stepUp(key: string): Promise<void> {
  let res: Response;
  try {
    res = await fetch(`${BASE}/auth/step-up`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ key }),
    });
  } catch {
    throw new Error("The server could not be reached. Check the connection and try again.");
  }
  if (res.ok) return;
  let code: unknown = null;
  try {
    code = ((await res.json()) as { error?: unknown } | null)?.error ?? null;
  } catch {
    // Not JSON: told apart by its status alone.
  }
  if (res.status === 401 && code === "step_up_failed") {
    throw new Error("That is not the key this session was signed in with.");
  }
  if (res.status === 401) {
    unauthorizedHandler?.();
    throw new UnauthorizedError();
  }
  if (res.status === 429) throw new Error("Too many attempts. Wait a minute and try again.");
  if (res.status === 400) throw new Error("Enter the access key this session was signed in with.");
  if (res.status === 403 && code === "cross_site") {
    throw new Error("Request refused: it did not come from this console. Reload the page and try again.");
  }
  if (res.status === 502 || res.status === 503 || res.status === 504) {
    throw new Error(`The server could not be reached (HTTP ${res.status}). Try again later.`);
  }
  throw new Error(`The key could not be confirmed (HTTP ${res.status}).`);
}

/** End the session: the API deletes it and clears the cookie. */
export async function logout(): Promise<void> {
  const res = await fetch(`${BASE}/auth/logout`, { method: "POST" });
  if (!res.ok) throw new Error(`${res.status}: sign-out failed`);
}

/**
 * File download through the session cookie, saved via an object URL so a
 * failure surfaces as an error rather than a saved error page.
 */
export async function downloadFile(path: string, filename: string): Promise<void> {
  const res = await fetch(`${BASE}${path}`);
  if (!res.ok) throw new Error(`${res.status}: ${await res.text()}`);
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

/** The file name of an attachment as the API names it, when it is a plain one. */
function attachmentName(disposition: string | null): string | null {
  const m = disposition !== null ? /filename="([A-Za-z0-9._-]{1,64})"/.exec(disposition) : null;
  return m?.[1] ?? null;
}

/**
 * A cloud decoy's Terraform module (`module`, main.tf) or its armed key's
 * credentials file (`credentials`): each carries a secret, so the API asks
 * for tokens:write and credentials:reveal, audits it, and marks it
 * no-store. Fetched with `cache: "no-store"` and saved through an object
 * URL that is revoked at once: nothing of it is shown, kept in a
 * component's state, put in an address or logged. Answers the name it was
 * saved under. Throws ApiError (409 `not_armed`, `token_inactive`,
 * `gateway_origin_not_https`; 429; 500 `audit_unavailable`) or
 * ForbiddenError, as every request does, and StepUpRequiredError when the
 * session must confirm its key first (run it through withStepUp).
 */
export async function downloadCloudFile(tokenId: string, which: "module" | "credentials"): Promise<string> {
  const res = await response(`/tokens/${encodeURIComponent(tokenId)}/cloud/${which}`, { cache: "no-store" });
  const name = attachmentName(res.headers.get("content-disposition")) ?? (which === "module" ? "main.tf" : "credentials");
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
  return name;
}

/** `params` as a query string: a list repeats its name; empty values are left out. */
function queryString(params: Record<string, string | readonly string[] | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined) continue;
    for (const one of typeof v === "string" ? [v] : v) if (one !== "") q.append(k, one);
  }
  const text = q.toString();
  return text ? `?${text}` : "";
}

/** A page of the incident list, its `nextCursor` null on the last page (as the other lists' pages). */
export interface IncidentPage {
  incidents: Incident[];
  nextCursor: string | null;
}

const knownNetworkListSchema = knownNetworkSchema.array();
const suppressionListSchema = suppressionSchema.array();
const agentSummaryListSchema = agentSummarySchema.array();
/** A group write's answer: the group as it now is (and, for a save, the members whose sensors changed). */
const groupAnswerSchema = z.object({ group: agentGroupSchema });
const groupSaveAnswerSchema = groupAnswerSchema.extend({ changedMembers: z.array(z.string()) });

/** A retirement's answer (DELETE, reject): how many breadcrumbs it orphaned; null when that is missing or not a count. */
function retiredAnswer(r: unknown): { breadcrumbsOrphaned: number | null } {
  const n = typeof r === "object" && r !== null ? (r as { breadcrumbsOrphaned?: unknown }).breadcrumbsOrphaned : undefined;
  return { breadcrumbsOrphaned: typeof n === "number" && Number.isSafeInteger(n) && n >= 0 ? n : null };
}

export const api = {
  campaigns: async () => parsedAnswer(campaignRowsSchema, await request<unknown>("/campaigns")),
  retireCampaign: (tag: string) => request("/campaigns/retire", {method:"POST", body:JSON.stringify({tag})}),
  queueCampaign: (agent: string, token_id: string, target_dir: string) => request("/agents/"+agent+"/deploy", {method:"POST",body:JSON.stringify({token_id,target_dir,campaign:true})}),
  contract: () => request<unknown>("/openapi.json"),
  executiveReport: () => request<unknown>("/reports/executive"),
  getMe: async () => parsedAnswer(meResponseSchema, await request("/auth/me")),
  stepUp,
  /**
   * One page of the filtered token list (`type`, `status`, `tag` repeated,
   * `owner`, `q`, `review`, `limit`, `cursor`), with the count under the
   * filters. Throws ApiError 400 `bad_cursor` for a cursor the API did not give.
   * `signal` cancels it (a picker's search typed further).
   */
  listTokensPage: async (
    query: Record<string, string | readonly string[] | undefined>,
    signal?: AbortSignal,
  ): Promise<TokenListPage> =>
    parsedAnswer(tokenListPageSchema, await request<unknown>(`/tokens${queryString(query)}`, signal ? { signal } : undefined)),
  /** Change a token's tags, owner, placement, review date or memo (tokens:write). */
  patchTokenMeta: (id: string, patch: TokenMetaFields & { memo?: string | null }) =>
    request<unknown>(`/tokens/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(patch) }),
  /**
   * Add and remove tags on many tokens at once (tokens:write). Throws
   * ApiError 400 `too_many_tags` (its message names the tokens; nothing was
   * changed) when a token would pass 16.
   */
  bulkTagTokens: (ids: string[], add: string[], remove: string[]) =>
    request<{ ok: boolean; updated: number }>("/tokens/bulk-tags", {
      method: "POST",
      body: JSON.stringify({ ids, add, remove }),
    }),
  getStats: () => request<DashboardStats>("/stats"),
  /** Which ATT&CK techniques, hosts and networks have a decoy, and the tokens due for review: every list capped, with its total. */
  getCoverage: async (): Promise<Coverage> => parsedAnswer(coverageSchema, await request<unknown>("/coverage")),
  createToken: (type: string, memo?: string, config: object = {}, meta: TokenMetaFields = {}) =>
    request<TokenRow & { artifacts?: TokenArtifact[]; files?: TokenFileRow[] }>("/tokens", {
      method: "POST",
      body: JSON.stringify({ type, memo, config, ...meta }),
    }),
  checkToken: (id: string, check: TokenCheck) =>
    request<unknown>(`/tokens/${encodeURIComponent(id)}/checks`, { method: "POST", body: JSON.stringify(check) }),
  importWatch: (event: WatchEvent) =>
    request<{id: string; duplicate?: boolean}>("/incidents", { method: "POST", body: JSON.stringify({ tokenId: event.tokenHint, event }) }),
  getToken: (id: string) => request<TokenDetail>(`/tokens/${id}`),
  deleteToken: (id: string, hard = false) =>
    request(`/tokens/${id}${hard ? "?hard=true" : ""}`, { method: "DELETE" }),
  setTokenStatus: (id: string, status: "active" | "paused" | "revoked") =>
    request(`/tokens/${id}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  patchToken: (id: string, memo: string | null) =>
    request(`/tokens/${id}`, { method: "PATCH", body: JSON.stringify({ memo }) }),
  bulkTokenAction: (ids: string[], action: "revoke" | "delete") =>
    request<{ ok: boolean; updated: number }>("/tokens/bulk", {
      method: "POST",
      body: JSON.stringify({ ids, action }),
    }),
  recloneToken: (id: string) => request(`/tokens/${id}/reclone`, { method: "POST" }),
  /**
   * Arm a cloud decoy with the key its module made (tokens:write). The body
   * is sent once and kept nowhere; the answer is the decoy's status, never a
   * secret. Throws ApiError: 400 `invalid_key` (its message names each field
   * and its shape, never the value), 409 `key_in_use`, `token_inactive`.
   */
  armCloudToken: async (id: string, body: Record<string, string>): Promise<CloudDecoyStatus> =>
    parsedAnswer(
      cloudDecoyStatusSchema,
      await request<unknown>(`/tokens/${encodeURIComponent(id)}/cloud/arm`, { method: "POST", body: JSON.stringify(body) }),
    ),
  uploadTokenImage: (id: string, image: { data: string; contentType: string; filename?: string }) =>
    request(`/tokens/${id}/image`, { method: "POST", body: JSON.stringify(image) }),
  listIncidents: (params: Record<string, string | undefined> = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter((kv): kv is [string, string] => !!kv[1]),
    ).toString();
    return request<Incident[]>(`/incidents${qs ? `?${qs}` : ""}`);
  },
  /**
   * One page of the incident list (`paged=true`, the filters, `limit`,
   * `cursor`): newest first, `nextCursor` for the page after it. Throws
   * ApiError 400 `bad_cursor` for a cursor the API did not give.
   */
  listIncidentsPage: async (query: Record<string, string>): Promise<IncidentPage> => {
    const answer = await request<unknown>(`/incidents${queryString(query)}`);
    // Every row checked against the shared schema (incidentListPageSchema);
    // the rows kept are the ones sent, since a parse drops the keys a schema
    // does not name (a gateway event's `eventId` and `captured`, which the
    // console reads).
    const page = parsedAnswer(incidentListPageSchema, answer);
    const sent = (answer as { incidents: Incident[] }).incidents;
    return { incidents: sent, nextCursor: page.nextCursor ?? null };
  },
  bulkAckIncidents: (ids: string[]) =>
    request<{ ok: boolean; updated: number }>("/incidents/bulk-ack", {
      method: "POST",
      body: JSON.stringify({ ids }),
    }),
  ackIncident: (id: string) =>
    request(`/incidents/${id}/ack`, { method: "PATCH" }),
  setIncidentNotes: (id: string, notes: string | null) =>
    request(`/incidents/${id}/notes`, {
      method: "PATCH",
      body: JSON.stringify({ notes }),
    }),
  getIncident: (id: string) => request<Incident>(`/incidents/${id}`),
  /** One page of incident groups, latest hit first (`limit` at most 200, `cursor`, and the incident list's filters). */
  listIncidentGroups: async (query: Record<string, string | undefined>): Promise<IncidentGroupPage> =>
    parsedAnswer(incidentGroupPageSchema, await request<unknown>(`/incident-groups${queryString(query)}`)),
  /** Acknowledge a group's incidents received up to `through` (the time the page showed). */
  ackIncidentGroup: (id: string, through: string) =>
    request<{ ok: boolean; acknowledged: number; unacknowledgedCount: number }>(
      `/incident-groups/${encodeURIComponent(id)}/ack`,
      { method: "POST", body: JSON.stringify({ through }) },
    ),
  /** Acknowledge up to 200 groups' incidents received up to `through`. */
  bulkAckIncidentGroups: (ids: string[], through: string) =>
    request<{ ok: boolean; acknowledged: number }>("/incident-groups/bulk-ack", {
      method: "POST",
      body: JSON.stringify({ ids, through }),
    }),
  updateIncidentWorkflow: (id: string, update: IncidentWorkflowUpdate) =>
    request<{ ok: boolean }>(`/incident-groups/${encodeURIComponent(id)}/workflow`, {
      method: "PATCH",
      body: JSON.stringify(update),
    }),
  setIncidentGroupNotes: (id: string, notes: string | null) =>
    request<{ ok: boolean }>(`/incident-groups/${encodeURIComponent(id)}/notes`, {
      method: "PATCH",
      body: JSON.stringify({ notes }),
    }),
  listKnownNetworks: async (): Promise<KnownNetwork[]> =>
    parsedAnswer(knownNetworkListSchema, await request<unknown>("/known-networks")),
  /** Name a network (channels:write). Throws ApiError 409 `cidr_exists`, `too_many_networks`; 400 with the parser's words. */
  createKnownNetwork: async (input: { cidr: string; label: string; note?: string | null }): Promise<KnownNetwork> =>
    parsedAnswer(knownNetworkSchema, await request<unknown>("/known-networks", { method: "POST", body: JSON.stringify(input) })),
  updateKnownNetwork: async (
    id: string,
    patch: { cidr?: string; label?: string; note?: string | null },
  ): Promise<KnownNetwork> =>
    parsedAnswer(
      knownNetworkSchema,
      await request<unknown>(`/known-networks/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(patch) }),
    ),
  deleteKnownNetwork: (id: string) =>
    request<{ ok: boolean }>(`/known-networks/${encodeURIComponent(id)}`, { method: "DELETE" }),
  /** The live suppressions (soonest to end first), then the others, newest first. */
  listSuppressions: async (): Promise<Suppression[]> =>
    parsedAnswer(suppressionListSchema, await request<unknown>("/suppressions")),
  /**
   * Create a suppression (channels:write); `announced` says whether a system
   * alert told the channels. Throws ApiError with the API's words:
   * `cidr_too_broad`, `window_invalid`, `window_too_long`, `start_too_late`,
   * 409 `too_many_suppressions`.
   */
  createSuppression: async (input: {
    cidr: string;
    tokenTags: string[];
    tokenTypes: string[];
    startsAt?: string;
    endsAt: string;
    reason: string;
  }): Promise<SuppressionChange> =>
    parsedAnswer(suppressionChangeSchema, await request<unknown>("/suppressions", { method: "POST", body: JSON.stringify(input) })),
  /** Edit a scheduled or active suppression; 409 `suppression_ended`, `suppression_started`, `suppression_unreadable`. */
  updateSuppression: async (
    id: string,
    patch: { cidr?: string; tokenTags?: string[]; tokenTypes?: string[]; startsAt?: string; endsAt?: string; reason?: string },
  ): Promise<SuppressionChange> =>
    parsedAnswer(
      suppressionChangeSchema,
      await request<unknown>(`/suppressions/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(patch) }),
    ),
  /** End a suppression now; 409 `suppression_ended` when it already has. */
  endSuppression: async (id: string): Promise<SuppressionChange> =>
    parsedAnswer(
      suppressionChangeSchema,
      await request<unknown>(`/suppressions/${encodeURIComponent(id)}/end`, { method: "POST" }),
    ),
  /**
   * The incident's captured values (audited). Throws ApiError: 410 when
   * every value has expired, 404 when nothing was captured (or no such
   * incident), 500 `secret_unreadable`, 429 past 30 a minute; ForbiddenError
   * without `credentials:reveal`; StepUpRequiredError when the session must
   * confirm its key first (run it through withStepUp). The caller holds the
   * values in component state only.
   */
  revealIncident: async (id: string): Promise<CredentialReveal> => {
    const parsed = credentialRevealSchema.safeParse(
      await request<unknown>(`/incidents/${id}/reveal`, { method: "POST" }),
    );
    if (!parsed.success) throw new Error("The server's answer to Reveal was not understood.");
    return parsed.data;
  },
  tokenIncidents: (tokenId: string) =>
    request<Incident[]>(`/tokens/${tokenId}/incidents`),
  listChannels: () => request<AlertChannel[]>("/alert-channels"),
  listReleases: () =>
    request<{ files: { filename: string; size: number; url: string }[]; manifest: string | null }>(
      "/agent-releases",
    ),
  buildReleases: (version: string) =>
    request<{ ok: boolean; version: string; files: { filename: string; size: number }[] }>(
      "/agent-releases/build",
      { method: "POST", body: JSON.stringify({ version }) },
    ),
  deleteRelease: (file: string) =>
    request(`/agent-releases/${encodeURIComponent(file)}`, { method: "DELETE" }),
  /** Every agent with its sensors and their configs: the Agents page. */
  listAgents: () => request<AgentRow[]>("/agents"),
  /**
   * One agent, as a row of listAgents, read through the shared shape (an unlisted field is
   * dropped; an answer of another shape throws); ApiError 404 `not_found` when there is none.
   */
  getAgent: async (id: string): Promise<AgentInfo> =>
    parsedAnswer(agentInfoSchema, await request<unknown>(`/agents/${encodeURIComponent(id)}`)),
  /** Every agent with its sensors counted, never a sensor or a configuration: for the pages that poll the fleet. */
  listAgentSummaries: async (): Promise<AgentSummary[]> =>
    parsedAnswer(agentSummaryListSchema, await request<unknown>("/agents?view=summary")),
  /** Every agent group, by name: their names, for the agents that run a group's sensors. */
  listAgentGroups: async (): Promise<AgentGroup[]> =>
    parsedAnswer(agentGroupListSchema, await request<unknown>("/agent-groups")).groups,
  /** One group: its profile, its members, and the members whose sensors would present two operating systems. */
  getAgentGroup: async (id: string): Promise<AgentGroupDetail> =>
    parsedAnswer(agentGroupDetailSchema, await request<unknown>(`/agent-groups/${encodeURIComponent(id)}`)),
  /** A new group (agents:write). Throws ApiError `group_name_taken`, `too_many_groups`, or a profile refusal, in the API's words. */
  createAgentGroup: async (input: AgentGroupCreate): Promise<AgentGroup> =>
    parsedAnswer(groupAnswerSchema, await request<unknown>("/agent-groups", { method: "POST", body: JSON.stringify(input) }))
      .group,
  /**
   * Save a group's name, description or profile (agents:write) from the
   * `version` it was loaded at. Answers the group and the members whose
   * sensors changed. Throws SensorsChangedError (someone saved since),
   * MemberRefusedError (a member would break a rule; nothing changed on
   * any), and ApiError for any other refusal, in the API's words.
   */
  saveAgentGroup: async (id: string, save: AgentGroupSaveInput): Promise<{ group: AgentGroup; changedMembers: string[] }> => {
    try {
      return parsedAnswer(
        groupSaveAnswerSchema,
        await request<unknown>(`/agent-groups/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(save) }),
      );
    } catch (err) {
      throw groupRefusal(err);
    }
  },
  /** Delete a group (agents:write). Throws ApiError 409 `group_not_empty` while it has members. */
  deleteAgentGroup: (id: string) => request<{ ok: boolean }>(`/agent-groups/${encodeURIComponent(id)}`, { method: "DELETE" }),
  /**
   * Add agents to a group (agents:write): each is given the group's sensors.
   * Answers the ones added (one already a member is skipped). Throws
   * MemberRefusedError when any would break a rule (none is added), and
   * ApiError `agent_in_group`, `agent_not_found`, `profile_token_invalid`.
   */
  addGroupMembers: async (id: string, agentIds: readonly string[]): Promise<{ added: string[] }> => {
    try {
      const r = await request<unknown>(`/agent-groups/${encodeURIComponent(id)}/members`, {
        method: "POST",
        body: JSON.stringify({ agentIds }),
      });
      const added = typeof r === "object" && r !== null ? (r as { added?: unknown }).added : undefined;
      return { added: Array.isArray(added) ? added.filter((a): a is string => typeof a === "string") : [] };
    } catch (err) {
      throw groupRefusal(err);
    }
  },
  /** Take an agent out of a group (agents:write): its group sensors stop on that host; its own stay. */
  removeGroupMember: (id: string, agentId: string) =>
    request<{ ok: boolean }>(`/agent-groups/${encodeURIComponent(id)}/members/${encodeURIComponent(agentId)}`, {
      method: "DELETE",
    }),
  /**
   * Approve an agent waiting for approval (agents:write): its next heartbeat
   * is given its sensors, deployments and breadcrumb files. A console
   * session confirms its key first (run it through withStepUp). Throws
   * ApiError 409 `agent_not_pending`, 403 `breadcrumbs_delivered` (it needs
   * credentials:reveal too), 404.
   */
  approveAgent: (id: string) =>
    request<{ ok: boolean; approval: AgentApproval }>(`/agents/${encodeURIComponent(id)}/approve`, { method: "POST" }),
  /**
   * Reject an agent waiting for approval (agents:write): it is retired as
   * Retire does it, and the answer says how many breadcrumbs that orphaned.
   * Throws ApiError 409 `agent_not_pending`, 404.
   */
  rejectAgent: async (id: string): Promise<{ breadcrumbsOrphaned: number | null }> =>
    retiredAnswer(await request<unknown>(`/agents/${encodeURIComponent(id)}/reject`, { method: "POST" })),
  /** The bootstrap token and whether the agents it enrolls wait for approval (F0_ENROLL_APPROVAL); absent from an older API. */
  getAgentBootstrap: () => request<{ enrollmentToken: string | null; approval?: EnrollApproval }>("/agent-bootstrap"),
  listEnrollmentTokens: () => request<EnrollmentTokenRow[]>("/enrollment-tokens"),
  /** A managed enrolment token; `approval` says whether the agents it enrolls wait for approval. */
  createEnrollmentToken: (label: string, expiresInHours: number | undefined, approval: EnrollApproval) =>
    request<{ id: string; label: string; token: string; expiresAt: string | null; approval?: EnrollApproval }>(
      "/enrollment-tokens",
      {
        method: "POST",
        body: JSON.stringify(
          expiresInHours ? { label, expires_in_hours: expiresInHours, approval } : { label, approval },
        ),
      },
    ),
  /** Switch whether the agents a token enrolls from now on wait for approval (agents:write); the ones it enrolled keep theirs. */
  setEnrollmentTokenApproval: (id: string, approval: EnrollApproval) =>
    request<{ ok: boolean; approval: EnrollApproval }>(`/enrollment-tokens/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify({ approval }),
    }),
  deleteEnrollmentToken: (id: string) =>
    request(`/enrollment-tokens/${id}`, { method: "DELETE" }),
  /**
   * Let one enrollment under this agent's hostname, within the hour, replace
   * its key. A console session must confirm its key first (run it through
   * withStepUp): the next enrollment receives the agent's breadcrumbs.
   */
  allowReenroll: (agentId: string) =>
    request<{ reenrollUntil: string }>(`/agents/${agentId}/reenroll`, { method: "POST" }),
  patchAgent: (id: string, memo: string | null) =>
    request(`/agents/${id}`, { method: "PATCH", body: JSON.stringify({ memo }) }),
  /**
   * Retire an agent (agents:write). The answer says how many of its
   * breadcrumbs were orphaned (their files stay on its host); a count that
   * is missing or not a count reads as null.
   */
  deleteAgent: async (id: string): Promise<{ breadcrumbsOrphaned: number | null }> =>
    retiredAnswer(await request<unknown>(`/agents/${encodeURIComponent(id)}`, { method: "DELETE" })),
  deployToAgent: (agentId: string, tokenId: string, targetDir: string) =>
    request<{ id: string }>(`/agents/${agentId}/deploy`, {
      method: "POST",
      body: JSON.stringify({ token_id: tokenId, target_dir: targetDir }),
    }),
  listAgentDeployments: (agentId: string) =>
    request<DeploymentRow[]>(`/agents/${agentId}/deployments`),
  /**
   * Every agent's breadcrumbs (or one agent's, some states), newest first,
   * at most 500; `total` is how many match (null from an API that does not
   * say), so a cut list can say so. Never a password.
   */
  listBreadcrumbs: async (filter: { agent?: string; states?: readonly string[] } = {}): Promise<{
    rows: Breadcrumb[];
    total: number | null;
  }> => {
    const query = new URLSearchParams();
    if (filter.agent !== undefined) query.set("agent", filter.agent);
    if (filter.states !== undefined && filter.states.length > 0) query.set("state", filter.states.join(","));
    const qs = query.toString();
    const res = await response(`/breadcrumbs${qs ? `?${qs}` : ""}`);
    const total = res.headers.get("x-total-count");
    return {
      rows: parsedAnswer(breadcrumbListSchema, await res.json()),
      total: total !== null && /^\d{1,9}$/.test(total) ? Number(total) : null,
    };
  },
  /**
   * How many breadcrumbs each agent has in `states`, the whole fleet in one
   * request: one row per agent that has any.
   */
  breadcrumbCounts: async (states: readonly string[]): Promise<BreadcrumbAgentCounts> => {
    const query = new URLSearchParams();
    if (states.length > 0) query.set("state", states.join(","));
    const qs = query.toString();
    return parsedAnswer(breadcrumbAgentCountsSchema, await request<unknown>(`/breadcrumbs/counts${qs ? `?${qs}` : ""}`));
  },
  /**
   * The breadcrumbs `agentId` planted, never a password: those not in a
   * final state first, then the final ones, each newest first, at most 500;
   * `total` is how many the agent has (`x-total-count`), null when the API
   * did not say.
   */
  listAgentBreadcrumbs: async (agentId: string): Promise<{ rows: Breadcrumb[]; total: number | null }> => {
    const res = await response(`/agents/${encodeURIComponent(agentId)}/breadcrumbs`);
    const total = res.headers.get("x-total-count");
    return {
      rows: parsedAnswer(breadcrumbListSchema, await res.json()),
      total: total !== null && /^\d{1,9}$/.test(total) ? Number(total) : null,
    };
  },
  /**
   * Plant a breadcrumb (agents:write). The API generates its password and
   * answers the row without it. Throws ApiError naming the refusal in `code`
   * (`path_refused` with `reason`, `target_invalid`, `username_in_use`, …).
   */
  plantBreadcrumb: async (agentId: string, body: BreadcrumbPlant): Promise<Breadcrumb> =>
    parsedAnswer(
      breadcrumbSchema,
      await request<unknown>(`/agents/${encodeURIComponent(agentId)}/breadcrumbs`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
    ),
  /** Ask the planting agent to remove the file (on its next heartbeat): the row turns `retiring`. */
  retireBreadcrumb: async (id: string): Promise<Breadcrumb> =>
    parsedAnswer(
      breadcrumbSchema,
      await request<unknown>(`/breadcrumbs/${encodeURIComponent(id)}/retire`, { method: "POST" }),
    ),
  /**
   * Give up a retirement that was refused or never confirmed (agents:write;
   * from `retire_refused` or `retiring`): the breadcrumb turns `abandoned`,
   * final; its file stays on the host, or may. `note` says so in the API's
   * words, with the refusal's code (`unconfirmed` from `retiring`), never
   * the agent's text: that stays in the breadcrumb's `stateError`.
   */
  abandonBreadcrumb: async (id: string): Promise<BreadcrumbAbandon> =>
    parsedAnswer(
      breadcrumbAbandonSchema,
      await request<unknown>(`/breadcrumbs/${encodeURIComponent(id)}/abandon`, { method: "POST" }),
    ),
  /**
   * A breadcrumb's password (credentials:reveal, audited, limited with the
   * incident reveals). The caller holds it in component state only, as
   * revealIncident's callers do.
   */
  revealBreadcrumb: async (id: string): Promise<BreadcrumbReveal> =>
    parsedAnswer(
      breadcrumbRevealSchema,
      await request<unknown>(`/breadcrumbs/${encodeURIComponent(id)}/reveal`, { method: "POST" }),
    ),
  listReleaseKeys: () => request<ReleaseKeyRow[]>("/release-keys"),
  createReleaseKey: (label: string) =>
    request<ReleaseKeyRow>("/release-keys", {
      method: "POST",
      body: JSON.stringify({ label }),
    }),
  deleteReleaseKey: (id: string) => request(`/release-keys/${id}`, { method: "DELETE" }),
  signReleases: (keyId: string, version?: string) =>
    request<{ ok: boolean; version: string; files: string[] }>("/agent-releases/sign", {
      method: "POST",
      body: JSON.stringify(version ? { keyId, version } : { keyId }),
    }),
  listCodeSignCerts: () => request<CodeSignCertRow[]>("/codesign-certs"),
  generateCodeSignCert: (label: string, commonName: string, passphrase: string) =>
    request<CodeSignCertRow>("/codesign-certs", {
      method: "POST",
      body: JSON.stringify({ label, generate: true, commonName, passphrase }),
    }),
  uploadCodeSignCert: (label: string, pfx: string, passphrase: string) =>
    request<CodeSignCertRow>("/codesign-certs", {
      method: "POST",
      body: JSON.stringify({ label, pfx, passphrase }),
    }),
  deleteCodeSignCert: (id: string) => request(`/codesign-certs/${id}`, { method: "DELETE" }),
  codeSignRelease: (certId: string) =>
    request<{ ok: boolean; signed: string[]; skipped: string[] }>("/agent-releases/codesign", {
      method: "POST",
      body: JSON.stringify({ certId }),
    }),
  /**
   * Replace an agent's own sensors (its group's are not sent and stay):
   * each kept one names its `id`, and the save names the `sensorsVersion`
   * the edit was loaded at (left out only for an older API that gave none).
   * Answers the version the save left. Throws SensorsChangedError when
   * someone saved since (nothing of this save is written), and ApiError for
   * any other refusal (`port_clash`, `port_invalid`, `sensor_group_owned`,
   * `sensor_unknown`, …) in the API's words.
   */
  setAgentSensors: async (
    id: string,
    sensors: readonly SensorSave[],
    sensorsVersion: number | undefined,
  ): Promise<{ sensorsVersion: number | null }> => {
    try {
      const r = await request<unknown>(`/agents/${encodeURIComponent(id)}/sensors`, {
        method: "PUT",
        body: JSON.stringify(sensorsVersion === undefined ? { sensors } : { sensors, sensorsVersion }),
      });
      const v = typeof r === "object" && r !== null ? (r as { sensorsVersion?: unknown }).sensorsVersion : undefined;
      return { sensorsVersion: typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null };
    } catch (err) {
      const current = err instanceof ApiError ? err.body["sensorsVersion"] : undefined;
      if (
        err instanceof ApiError &&
        err.status === 409 &&
        err.code === "sensors_changed" &&
        typeof current === "number" &&
        Number.isSafeInteger(current) &&
        current >= 0
      ) {
        throw new SensorsChangedError(err.detail, current, err.body);
      }
      throw err;
    }
  },
  createChannel: (
    kind: string,
    label: string,
    config: object,
    filter: AlertChannelFilter | null,
    throttle: boolean,
  ) =>
    request<{ id: string }>("/alert-channels", {
      method: "POST",
      body: JSON.stringify({ kind, label, config, filter, throttle }),
    }),
  /**
   * Update a channel. Secret fields left blank in `config` keep their stored
   * value — the client never receives them, only a mask.
   */
  updateChannel: (id: string, patch: ChannelPatch) =>
    request(`/alert-channels/${id}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  listDeliveries: (channelId: string) =>
    request<ChannelDelivery[]>(`/alert-channels/${channelId}/deliveries?limit=100`),
  retryDelivery: (id: string) =>
    request(`/alert-deliveries/${id}/retry`, { method: "POST" }),
  testChannel: (id: string) =>
    request(`/alert-channels/${id}/test`, { method: "POST" }),
  deleteChannel: (id: string) =>
    request(`/alert-channels/${id}`, { method: "DELETE" }),
  getStatus: async () => parsedAnswer(serverStatusSchema, await request("/status")),
  listAuthKeys: () => request<AuthKeyRow[]>("/auth/keys"),
  createAuthKey: (input: AccessKeyCreateInput) =>
    request<CreatedAuthKey>("/auth/keys", { method: "POST", body: JSON.stringify(input) }),
  deleteAuthKey: (id: string) => request(`/auth/keys/${id}`, { method: "DELETE" }),
  /** One page of the audit log, newest first; `nextBefore` asks for the next. */
  listAudit: (query: Partial<AuditQuery> = {}) => {
    const qs = new URLSearchParams(
      Object.entries(query)
        .filter((kv) => kv[1] !== undefined && kv[1] !== "")
        .map(([k, v]) => [k, String(v)]),
    ).toString();
    return request<AuditPage>(`/audit${qs ? `?${qs}` : ""}`);
  },
};
