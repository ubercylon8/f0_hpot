/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHash } from "node:crypto";
import { isIP } from "node:net";
import {
  cloudBodyStateSchema,
  cloudEventDetailSchema,
  SOURCE_IP_MAX_LENGTH,
  type CloudBodyState,
  type CloudEventDetail,
  type CloudOutcome,
  type CloudProvider,
  type CloudSecretVerdict,
} from "@f0/deception-shared";

/*
 * What ingest writes into a cloud token's event once the API has judged it
 * (routes/tokens.ts, POST /api/v1/incidents). Pure functions of the event:
 * no database, no secret. The secret is compared inside cloud/store.ts,
 * and `detail.cloud_secret` leaves the event in
 * vault.ts (splitCaptured), for every event whatever its token.
 *
 * Every field below is the API's: whatever a sender put under the same
 * names is replaced, so a stored event never claims a `key_used`, a
 * matched secret, a key match or a forwarder the API did not decide.
 */

type Rec = Record<string, unknown>;

const isPlainObject = (v: unknown): v is Rec => typeof v === "object" && v !== null && !Array.isArray(v);

/** The secret a cloud event presents: its detail's own `cloud_secret`, as sent (unchecked, any type). */
export function presentedSecret(event: Rec): unknown {
  const detail = event["detail"];
  if (!isPlainObject(detail) || !Object.hasOwn(detail, "cloud_secret")) return undefined;
  return detail["cloud_secret"];
}

/**
 * The caller's address a cloud event states, when it is one: an IP literal
 * (node:net isIP) of at most SOURCE_IP_MAX_LENGTH characters. Anything else
 * (a service name such as `AWS Internal` or `sts.amazonaws.com`, a host
 * name, a list, text with spaces) is null: the event's own text is never
 * taken as an address. Nor is an IPv6 literal with a zone id (`fe80::1%eth0`):
 * isIP accepts any text after the `%` (`fe80::1%evil.example.com`), so text
 * holding a `%` is refused before it is asked.
 */
export function statedAddress(text: string | null | undefined): string | null {
  if (typeof text !== "string" || text.length === 0 || text.length > SOURCE_IP_MAX_LENGTH) return null;
  if (text.includes("%")) return null;
  return isIP(text) === 0 ? null : text;
}

/**
 * `detail.cloud` as it may be stored on a token of `provider`: the shared
 * shape (strict at every level), of this provider, with this provider's
 * block only and only when the body was read. `keyMatches` and `forwarder`
 * are dropped: the API sets them. Null when what was sent is not that.
 */
function storedCloud(raw: unknown, provider: CloudProvider): CloudEventDetail | null {
  const parsed = cloudEventDetailSchema.safeParse(raw);
  if (!parsed.success || parsed.data.provider !== provider) return null;
  const out: CloudEventDetail = { provider, body: parsed.data.body };
  if (parsed.data.body === "read") {
    if (provider === "aws" && parsed.data.aws !== undefined) out.aws = parsed.data.aws;
    if (provider === "azure" && parsed.data.azure !== undefined) out.azure = parsed.data.azure;
  }
  return out;
}

/** The body state a cloud detail names, when it names one; else `incomplete` (nothing of the body is known). */
function bodyStateOf(raw: unknown): CloudBodyState {
  const state = isPlainObject(raw) ? cloudBodyStateSchema.safeParse(raw["body"]) : undefined;
  return state?.success ? state.data : "incomplete";
}

/**
 * The provider's own identity of one verified event, as a SHA-256 hex
 * digest, or null when the event carries none the gateway forwards.
 *
 * - Azure: one sign-in, named by the four dimensions the alert splits on,
 *   AppId, CreatedDateTime, IPAddress and ResultType; all four must be
 *   there. The alert posts each sign-in twice by design (overlapping runs).
 * - AWS: one API call, named by CloudTrail's `eventID` (`eventId`, which
 *   the gateway forwards only whole). EventBridge retries a delivery.
 *
 * The provider is part of what is hashed, so the two never share one.
 * Without one (no body read, a field missing) the event is recorded, never
 * dropped.
 */
export function cloudEventIdentity(cloud: CloudEventDetail): string | null {
  if (cloud.body !== "read") return null;
  if (cloud.provider === "aws") {
    const eventId = cloud.aws?.eventId;
    if (typeof eventId !== "string" || eventId.length === 0) return null;
    return createHash("sha256").update(JSON.stringify(["aws", eventId]), "utf8").digest("hex");
  }
  if (cloud.azure === undefined) return null;
  const { appId, createdDateTime, ipAddress, resultType } = cloud.azure;
  const parts = [appId, createdDateTime, ipAddress, resultType];
  if (parts.some((p) => typeof p !== "string" || p.length === 0)) return null;
  return createHash("sha256").update(JSON.stringify(["azure", ...parts]), "utf8").digest("hex");
}

/** The API's judgement of an event on a cloud token, posted by the gateway or a console caller. */
export interface CloudJudgement {
  provider: CloudProvider;
  outcome: CloudOutcome;
  verdict: CloudSecretVerdict;
  /** What a `key_used` event states of itself (tokens-core statedBy); absent for a probe. */
  stated?: { sourceIp: string | null; time: string | null; keyId: string | null } | undefined;
  /** The armed key's id (AWS access key id, Azure client id), or null when the decoy is not armed. */
  armedKeyId: string | null;
}

/**
 * The event as stored once judged, on a copy:
 *
 * - `detail.event` is the outcome, `detail.secret` the verdict.
 * - `detail.cloud` is the stored shape of the token's provider, or removed.
 * - On a `key_used`:
 *   - `detail.cloud.keyMatches`: whether the key id the event names is the
 *     armed key's; null when either is missing. `false` does not say the
 *     call was not made as the decoy: a call with temporary credentials
 *     (sts:GetSessionToken) names a temporary key id while the identity the
 *     cloud matched is the decoy's.
 *   - `detail.cloud.forwarder`: the gateway's view of the sender (the
 *     cloud's delivery address), taken from `sourceIp`.
 *   - `sourceIp` is the caller the event states when it is an address
 *     (statedAddress), and removed otherwise: the source is then unknown.
 *     `sourcePort` (the forwarder's) is removed in both cases.
 *
 * Returns the event, the caller's address for a `key_used` (null: unknown;
 * undefined for a probe, whose source is read from the event as for any
 * other), and the event's identity for the duplicate check (key_used only).
 */
export function judgedCloudEvent(
  event: Rec,
  judgement: CloudJudgement,
): { event: Rec; callerIp: string | null | undefined; eventKey: string | null } {
  const out: Rec = { ...event };
  const sent = isPlainObject(out["detail"]) ? out["detail"] : {};
  const detail: Rec = { ...sent, event: judgement.outcome, secret: judgement.verdict };
  let cloud = storedCloud(sent["cloud"], judgement.provider);
  let callerIp: string | null | undefined;
  let eventKey: string | null = null;
  if (judgement.outcome === "key_used") {
    // A key_used always says how it came; what the gateway sends is always
    // the stored shape, so the fallback is for a detail no gateway writes.
    cloud ??= { provider: judgement.provider, body: bodyStateOf(sent["cloud"]) };
    const keyId = judgement.stated?.keyId || null;
    cloud.keyMatches = keyId !== null && judgement.armedKeyId !== null ? keyId === judgement.armedKeyId : null;
    const forwarder = out["sourceIp"];
    if (typeof forwarder === "string" && forwarder.length > 0 && forwarder.length <= SOURCE_IP_MAX_LENGTH) {
      cloud.forwarder = forwarder;
    }
    callerIp = statedAddress(judgement.stated?.sourceIp);
    if (callerIp === null) delete out["sourceIp"];
    else out["sourceIp"] = callerIp;
    delete out["sourcePort"];
    eventKey = cloudEventIdentity(cloud);
  }
  if (cloud === null) delete detail["cloud"];
  else detail["cloud"] = cloud;
  out["detail"] = detail;
  return { event: out, callerIp, eventKey };
}

/**
 * An agent's event on a cloud token, as stored: the agent path (its own
 * severity, no trigger rule, AGENTS.md invariant 12) checks no cloud secret,
 * so `detail.secret` is `not_checked`, a `detail.event` of `key_used` is
 * recorded as `probe` (the agent's own event names, such as
 * `watched_file_accessed`, stay), and `detail.cloud` is the stored shape of
 * the token's provider without the API's fields, or removed. An event with
 * no detail is left as it is: it claims nothing.
 */
export function agentCloudEvent(event: Rec, provider: CloudProvider): Rec {
  const sent = event["detail"];
  if (!isPlainObject(sent)) return event;
  const detail: Rec = { ...sent, secret: "not_checked" satisfies CloudSecretVerdict };
  if (detail["event"] === ("key_used" satisfies CloudOutcome)) detail["event"] = "probe" satisfies CloudOutcome;
  if (Object.hasOwn(detail, "cloud")) {
    const cloud = storedCloud(detail["cloud"], provider);
    if (cloud === null) delete detail["cloud"];
    else detail["cloud"] = cloud;
  }
  return { ...event, detail };
}
