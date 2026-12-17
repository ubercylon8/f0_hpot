/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type http from "node:http";
import { isIPv4, isIPv6 } from "node:net";
import {
  CLOUD_BODY_LIMIT,
  CLOUD_EVENT_ID_PATTERN,
  CLOUD_FIELD_CAPS,
  CLOUD_SECRET_MAX,
  type AwsCloudFields,
  type AzureCloudFields,
  type CloudBodyState,
  type CloudEventDetail,
  type CloudProvider,
} from "@f0/deception-shared";
import { isTokenId } from "./candidates.js";

/*
 * The bounded reader serves the MCP simulator and two cloud paths,
 * `/<id>/aws` (an EventBridge API destination) and `/<id>/azure/<secret>`
 * (an Azure Monitor action group webhook). Everywhere else the general rule
 * stands: no body is read.
 *
 * The body is attacker-controlled like everything else here, so every step
 * is bounded: at most CLOUD_BODY_LIMIT bytes held, at most
 * CLOUD_BODY_DEADLINE_MS to arrive, at most MAX_CLOUD_BODIES_IN_FLIGHT read
 * at once. It is parsed only after it is whole (V8's JSON.parse is not
 * recursive, so depth costs no stack), and only a fixed list of fields for cloud events is
 * taken from it, each a string cut to its cap, read from own data properties
 * only. The MCP simulator forwards only a stage.
 *
 * The presented secret is taken out of the request before anything is
 * forwarded: the path this module returns has no secret segment, the
 * header is left out of the event's headers (event-caps.ts), and the one
 * field that carries it is `detail.cloud_secret`, which the API drops after
 * comparing it.
 */

/** How long a cloud body may take to arrive, from the first byte read. Past it: 408, `incomplete`. */
export const CLOUD_BODY_DEADLINE_MS = 10_000;

/**
 * Cloud bodies read at once, across the process. One more is answered 503,
 * `incomplete`, unread. With CLOUD_BODY_LIMIT (256 KiB) each, the bodies
 * held at once take at most 16 MiB.
 */
export const MAX_CLOUD_BODIES_IN_FLIGHT = 64;

/**
 * Cloud bodies read at once from one source (an IPv4 address, an IPv6 /48:
 * cloudSourceKey). One more is answered 503 like the global cap, so a
 * single sender holding stalled bodies cannot take the slots a provider's
 * events need.
 */
export const MAX_CLOUD_BODIES_PER_SOURCE = 4;

/** At most this many `allOf` entries, and this many dimensions in all, are looked at in an Azure alert. */
const AZURE_MAX_CONDITIONS = 16;
const AZURE_MAX_DIMENSIONS = 32;

export interface CloudPath {
  provider: CloudProvider;
  tokenId: string;
  /** The Azure path's last segment, cut to CLOUD_SECRET_MAX; null when there is none. */
  pathSecret: string | null;
  /** `/<id>/<provider>`: what the event's `http.path` becomes (no secret, no query). */
  path: string;
}

/**
 * Any path whose second segment is `aws` or `azure`, whatever follows (an
 * absolute-form request line is read from its path): the path cut to its
 * first two segments, `/<first>/<provider>`; else null. The listener
 * forwards this in place of the request's path, so nothing after a cloud
 * path's provider segment (a secret in a shape the provider never sends,
 * a query) is ever forwarded. Empty segments are skipped, as everywhere.
 */
export function cloudPathPrefix(rawUrl: string): { provider: CloudProvider; path: string } | null {
  let pathPart = rawUrl;
  if (!pathPart.startsWith("/")) {
    const m = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i.exec(pathPart);
    if (m === null) return null;
    pathPart = pathPart.slice(m[0].length);
  }
  const q = pathPart.search(/[?#]/);
  const segments = (q < 0 ? pathPart : pathPart.slice(0, q)).split("/").filter((s) => s !== "");
  const [first, provider] = segments;
  if (first === undefined || (provider !== "aws" && provider !== "azure")) return null;
  return { provider, path: `/${first}/${provider}` };
}

/**
 * `/<id>/aws`, `/<id>/azure`, `/<id>/azure/<segment>` (query ignored): the
 * provider and token id; else null. Empty segments are skipped, as the
 * artifact responder skips them, so every request it answers as a cloud
 * path with a secret segment has that segment taken out here.
 */
export function cloudPath(rawUrl: string): CloudPath | null {
  if (!rawUrl.startsWith("/")) return null;
  const q = rawUrl.indexOf("?");
  const segments = (q < 0 ? rawUrl : rawUrl.slice(0, q)).split("/").filter((s) => s !== "");
  if (segments.length < 2 || segments.length > 3) return null;
  const [tokenId, provider, secret] = segments as [string, string, string | undefined];
  if (provider !== "aws" && provider !== "azure") return null;
  if (provider === "aws" && secret !== undefined) return null;
  if (!isTokenId(tokenId)) return null;
  return {
    provider,
    tokenId,
    pathSecret: secret === undefined ? null : secret.slice(0, CLOUD_SECRET_MAX),
    path: `/${tokenId}/${provider}`,
  };
}

/**
 * What the reader made of a body. `refusal` is the status to answer instead
 * of the artifact's: 413 (`too_large`), 408 (`incomplete`, the deadline
 * passed) or 503 (`incomplete`, too many bodies in flight, nothing read).
 */
export interface CloudBodyRead {
  state: CloudBodyState;
  json?: unknown;
  refusal?: 408 | 413 | 503;
}

let inFlight = 0;
/** Bodies being read now, per source key. An entry is removed when it reaches 0, so it holds at most MAX_CLOUD_BODIES_IN_FLIGHT entries. */
const perSource = new Map<string, number>();

/** Bodies being read now (for tests and the in-flight cap). */
export function cloudBodiesInFlight(): number {
  return inFlight;
}

/** Sources with a body being read now (for tests). */
export function cloudBodySources(): number {
  return perSource.size;
}

/** Eight 16-bit groups of a valid IPv6 address (no zone), or null. */
function ipv6Groups(addr: string): number[] | null {
  if (!isIPv6(addr)) return null;
  let text = addr;
  const tail: number[] = [];
  const lastColon = text.lastIndexOf(":");
  const last = text.slice(lastColon + 1);
  if (last.includes(".")) {
    // An embedded IPv4 tail (`::ffff:192.0.2.1`, `64:ff9b::192.0.2.1`): two groups.
    if (!isIPv4(last)) return null;
    const [a, b, c, d] = last.split(".").map(Number) as [number, number, number, number];
    tail.push((a << 8) | b, (c << 8) | d);
    text = text.slice(0, lastColon + 1);
    if (!text.endsWith("::")) text = text.slice(0, -1);
  }
  const parse = (part: string): number[] => (part === "" ? [] : part.split(":").map((g) => parseInt(g, 16)));
  const gap = text.indexOf("::");
  let groups: number[];
  if (gap < 0) {
    groups = [...parse(text), ...tail];
  } else {
    const head = parse(text.slice(0, gap));
    const rest = parse(text.slice(gap + 2));
    const zeros = 8 - head.length - rest.length - tail.length;
    if (zeros < 0) return null;
    groups = [...head, ...new Array<number>(zeros).fill(0), ...rest, ...tail];
  }
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? groups : null;
}

/**
 * The key the per-source cap counts under, from the client address the
 * listener resolved (client-ip.ts, trusted proxies included): an IPv4
 * address as it is (also when written IPv4-mapped or IPv4-compatible, in
 * dotted or hex form), an IPv6 address by its
 * /48, anything else as given, cut to 64 characters. A /48, not a /64: one
 * routed /48 (a tunnel broker gives one away) holds 65 536 /64s, and 16 of
 * them would hold all MAX_CLOUD_BODIES_IN_FLIGHT slots at 4 each. The alert
 * throttle's sources stay /64s (apps/api alerts/pipeline.ts): this cap is
 * the only place an IPv6 sender is a /48.
 */
export function cloudSourceKey(address: string): string {
  const a = address.trim().toLowerCase();
  if (isIPv4(a)) return a;
  const groups = ipv6Groups(a.split("%")[0] ?? "");
  if (groups === null) return a.slice(0, 64);
  // An IPv4 address written as IPv6, in any spelling: IPv4-mapped
  // (::ffff:0:0/96) or IPv4-compatible (::/96, but for 0.0.0.0/8, which
  // holds ::1 and is no IPv4 source). Its key is the IPv4 address.
  const [g0, g1, g2, g3, g4, g5, g6 = 0, g7 = 0] = groups;
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && (g5 === 0xffff || (g5 === 0 && g6 >= 0x100))) {
    return `${g6 >> 8}.${g6 & 0xff}.${g7 >> 8}.${g7 & 0xff}`;
  }
  return `${groups.slice(0, 3).map((g) => g.toString(16)).join(":")}::/48`;
}

type Collected = { kind: "whole"; bytes: Buffer } | { kind: "too_large" } | { kind: "incomplete"; timedOut: boolean };

/**
 * Reads the body as it comes, counting bytes. Past CLOUD_BODY_LIMIT the
 * chunk that crossed it is not kept, every chunk is let go, and the stream
 * is paused: nothing more is read into memory. The caller answers and the
 * connection is closed.
 */
function collect(req: http.IncomingMessage): Promise<Collected> {
  return new Promise((resolve) => {
    let chunks: Buffer[] = [];
    let held = 0;
    let done = false;
    const finish = (result: Collected): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onGone);
      req.off("close", onGone);
      if (result.kind !== "whole") {
        chunks = [];
        req.pause();
      }
      resolve(result);
    };
    const onData = (chunk: unknown): void => {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
      if (held + bytes.length > CLOUD_BODY_LIMIT) {
        finish({ kind: "too_large" });
        return;
      }
      chunks.push(bytes);
      held += bytes.length;
    };
    const onEnd = (): void => finish({ kind: "whole", bytes: Buffer.concat(chunks, held) });
    // Closed or reset before its end: whatever arrived is not a body.
    const onGone = (): void => finish({ kind: "incomplete", timedOut: false });
    const timer = setTimeout(() => finish({ kind: "incomplete", timedOut: true }), CLOUD_BODY_DEADLINE_MS);
    timer.unref?.();
    req.on("data", onData);
    req.once("end", onEnd);
    req.once("error", onGone);
    req.once("close", onGone);
  });
}

/**
 * A cloud path's body. Only a POST is read; any other method is `none`. A
 * declared length over the cap is `too_large` before a byte is read; with
 * MAX_CLOUD_BODIES_IN_FLIGHT already being read, or
 * MAX_CLOUD_BODIES_PER_SOURCE from `sourceKey` (cloudSourceKey), `incomplete`
 * unread.
 */
export async function readCloudBody(req: http.IncomingMessage, sourceKey?: string, service: "cloud" | "mcp" = "cloud"): Promise<CloudBodyRead> {
  if (req.method !== "POST") return { state: "none" };
  const declared = req.headers["content-length"];
  if (declared !== undefined) {
    // Node has already refused a malformed or conflicting length; anything
    // that is not a number within the cap is refused here all the same.
    const n = Number(declared);
    if (!(n <= CLOUD_BODY_LIMIT)) return { state: "too_large", refusal: 413 };
  }
  // Give cloud deliveries priority. MCP admission counts even slots already
  // occupied by cloud requests, and never takes the remaining 56 slots.
  const limit = service === "mcp" ? 8 : MAX_CLOUD_BODIES_IN_FLIGHT;
  const sourceLimit = service === "mcp" ? 2 : MAX_CLOUD_BODIES_PER_SOURCE;
  if (inFlight >= limit) return { state: "incomplete", refusal: 503 };
  const fromSource = sourceKey === undefined ? 0 : (perSource.get(sourceKey) ?? 0);
  if (fromSource >= sourceLimit) return { state: "incomplete", refusal: 503 };
  inFlight += 1;
  if (sourceKey !== undefined) perSource.set(sourceKey, fromSource + 1);
  let got: Collected;
  try {
    got = await collect(req);
  } finally {
    inFlight -= 1;
    if (sourceKey !== undefined) {
      const left = (perSource.get(sourceKey) ?? 1) - 1;
      if (left <= 0) perSource.delete(sourceKey);
      else perSource.set(sourceKey, left);
    }
  }
  if (got.kind === "too_large") return { state: "too_large", refusal: 413 };
  if (got.kind === "incomplete") return got.timedOut ? { state: "incomplete", refusal: 408 } : { state: "incomplete" };
  return parseCloudBody(got.bytes);
}

/**
 * A whole body, parsed: `none` when empty, `too_large` over the cap,
 * `not_json` unless it is a JSON object, else `read` with the value. A
 * parse error's message quotes the input, so it is never kept.
 */
export function parseCloudBody(bytes: Buffer): { state: CloudBodyState; json?: unknown } {
  if (bytes.length === 0) return { state: "none" };
  if (bytes.length > CLOUD_BODY_LIMIT) return { state: "too_large" };
  let json: unknown;
  try {
    json = JSON.parse(bytes.toString("utf8"));
  } catch {
    return { state: "not_json" };
  }
  if (!isPlainRecord(json)) return { state: "not_json" };
  return { state: "read", json };
}

function isPlainRecord(v: unknown): v is object {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** An own data property's value; never an inherited one, never a getter run. */
function own(o: unknown, key: string): unknown {
  if (typeof o !== "object" || o === null) return undefined;
  return Object.getOwnPropertyDescriptor(o, key)?.value;
}

function text(v: unknown, cap: number): string | undefined {
  return typeof v === "string" ? v.slice(0, cap) : undefined;
}

/** The list at `o[key]`, own, as at most `max` own entries. */
function list(o: unknown, key: string, max: number): unknown[] {
  const v = own(o, key);
  if (!Array.isArray(v)) return [];
  const out: unknown[] = [];
  for (let i = 0; i < v.length && i < max; i++) out.push(own(v, String(i)));
  return out;
}

const { short, name, text: long, userAgent } = CLOUD_FIELD_CAPS;

/**
 * The AWS fields, from an EventBridge "AWS API Call via CloudTrail" event:
 * its `detail` (the CloudTrail record) only, and `detail.userIdentity`'s
 * `accessKeyId`. Each a string, cut to its cap; anything else is left out.
 * `detail.eventID` (as `eventId`, which the API records a verified event
 * once by) is taken only whole, when it has CLOUD_EVENT_ID_PATTERN's shape:
 * a cut id could name another event.
 */
export function extractAws(json: unknown): AwsCloudFields {
  const out: AwsCloudFields = {};
  const detail = own(json, "detail");
  if (!isPlainRecord(detail)) return out;
  const put = (field: Exclude<keyof AwsCloudFields, "accessKeyId" | "eventId">, cap: number): void => {
    const v = text(own(detail, field), cap);
    if (v !== undefined) out[field] = v;
  };
  put("eventName", name);
  put("eventSource", name);
  put("sourceIPAddress", short);
  put("userAgent", userAgent);
  put("awsRegion", short);
  put("eventTime", short);
  put("errorCode", name);
  const eventId = own(detail, "eventID");
  if (typeof eventId === "string" && CLOUD_EVENT_ID_PATTERN.test(eventId)) out.eventId = eventId;
  const identity = own(detail, "userIdentity");
  if (isPlainRecord(identity)) {
    const keyId = text(own(identity, "accessKeyId"), short);
    if (keyId !== undefined) out.accessKeyId = keyId;
  }
  return out;
}

type AzureDimensionField = "appId" | "ipAddress" | "resultType" | "resourceDisplayName" | "createdDateTime";

/** Dimension names (lowercased) and the field each fills. A Map: no inherited key can answer. */
const AZURE_DIMENSIONS = new Map<string, { field: AzureDimensionField; cap: number }>([
  ["appid", { field: "appId", cap: short }],
  ["ipaddress", { field: "ipAddress", cap: short }],
  ["resulttype", { field: "resultType", cap: short }],
  ["resourcedisplayname", { field: "resourceDisplayName", cap: name }],
  ["createddatetime", { field: "createdDateTime", cap: short }],
]);
const LONGEST_DIMENSION_NAME = Math.max(...[...AZURE_DIMENSIONS.keys()].map((k) => k.length));

/**
 * The Azure fields, from a common alert schema notification: the sign-in's,
 * from `data.alertContext.condition.allOf[*].dimensions` by name
 * (case-insensitive; the first usable value wins), and the alert's, from
 * `data.essentials`. Each a string cut to its cap; a number `ResultType` is
 * taken as its decimal text.
 */
export function extractAzure(json: unknown): AzureCloudFields {
  const out: AzureCloudFields = {};
  const data = own(json, "data");
  if (!isPlainRecord(data)) return out;

  const essentials = own(data, "essentials");
  if (isPlainRecord(essentials)) {
    const put = (field: "alertId" | "alertRule" | "severity" | "signalType" | "monitorCondition" | "firedDateTime", cap: number): void => {
      const v = text(own(essentials, field), cap);
      if (v !== undefined) out[field] = v;
    };
    put("alertId", long);
    put("alertRule", long);
    put("severity", short);
    put("signalType", short);
    put("monitorCondition", short);
    put("firedDateTime", short);
  }

  const condition = own(own(data, "alertContext"), "condition");
  let budget = AZURE_MAX_DIMENSIONS;
  for (const entry of list(condition, "allOf", AZURE_MAX_CONDITIONS)) {
    if (budget <= 0) break;
    const dimensions = list(entry, "dimensions", budget);
    budget -= dimensions.length;
    for (const dimension of dimensions) {
      const dimName = own(dimension, "name");
      if (typeof dimName !== "string" || dimName.length > LONGEST_DIMENSION_NAME) continue;
      const target = AZURE_DIMENSIONS.get(dimName.toLowerCase());
      if (target === undefined || out[target.field] !== undefined) continue;
      const raw = own(dimension, "value");
      const value =
        target.field === "resultType" && typeof raw === "number" && Number.isFinite(raw) ? String(raw) : raw;
      const v = text(value, target.cap);
      if (v !== undefined) out[target.field] = v;
    }
  }
  return out;
}

/**
 * The event's `detail` for a cloud path: `cloud` (provider, body state and,
 * for a body read, the provider's fields) and the presented secret as
 * `cloud_secret`, cut to CLOUD_SECRET_MAX and left out when empty. Built
 * field by field: nothing of the body is copied whole.
 */
export function cloudDetail(
  provider: CloudProvider,
  body: { state: CloudBodyState; json?: unknown },
  presented: string | null | undefined,
): Record<string, unknown> {
  const cloud: CloudEventDetail = { provider, body: body.state };
  if (body.state === "read") {
    if (provider === "aws") cloud.aws = extractAws(body.json);
    else cloud.azure = extractAzure(body.json);
  }
  const detail: Record<string, unknown> = { cloud };
  const secret = (presented ?? "").slice(0, CLOUD_SECRET_MAX);
  if (secret !== "") detail["cloud_secret"] = secret;
  return detail;
}
