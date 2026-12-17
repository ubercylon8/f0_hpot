/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { afterEach, describe, it, expect, vi } from "vitest";
import type http from "node:http";
import net from "node:net";
import { Readable } from "node:stream";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import {
  CLOUD_BODY_LIMIT,
  CLOUD_FIELD_CAPS,
  CLOUD_SECRET_HEADER,
  CLOUD_SECRET_MAX,
  awsCloudFieldsSchema,
  azureCloudFieldsSchema,
  cloudEventDetailSchema,
  reportedEventSchema,
  type CloudProvider,
  type TriggerEvent,
} from "@f0/deception-shared";
import { startHttpServer } from "./http.js";
import { artifactResponder } from "./artifacts.js";
import { parseTrustedProxies } from "./client-ip.js";
import {
  CLOUD_BODY_DEADLINE_MS,
  MAX_CLOUD_BODIES_IN_FLIGHT,
  MAX_CLOUD_BODIES_PER_SOURCE,
  cloudBodiesInFlight,
  cloudBodySources,
  cloudSourceKey,
  cloudDetail,
  cloudPath,
  extractAws,
  extractAzure,
  parseCloudBody,
  readCloudBody,
} from "./cloud-body.js";

/*
 * The cloud body reader. Each test that needs the wire runs a real
 * `startHttpServer` on 127.0.0.1 with the real artifact responder, and talks
 * to it over raw sockets so that what is sent, and when, is exact.
 */

const BASE = "tokens.example.test";
const ID = "k7m3p9q2r4s6";

// The provider fixtures (packages/shared/test-vectors/cloud-events), read as
// JSON modules: the gateway's sources import no file module, tests included.
const loadJson = createRequire(import.meta.url);
const AWS_FIXTURE = loadJson("../../../packages/shared/test-vectors/cloud-events/aws-cloudtrail-api-call.json") as Record<string, unknown>;
const AZURE_FIXTURE = loadJson("../../../packages/shared/test-vectors/cloud-events/azure-log-alert-v2.json") as Record<string, unknown>;
const aws = () => structuredClone(AWS_FIXTURE) as Record<string, any>;
const azure = () => structuredClone(AZURE_FIXTURE) as Record<string, any>;

/** A presented secret, made at run time (no literal a scanner reads as a credential). */
const makeProof = () => "p" + randomBytes(24).toString("hex");

interface Running {
  port: number;
  events: TriggerEvent[];
  close(): Promise<void>;
}

/**
 * `trusted: true` makes 127.0.0.1 a trusted proxy, so a test can speak for
 * several client addresses through X-Forwarded-For (the listener's own
 * resolution, client-ip.ts).
 */
async function start(opts: { onEvent?: (e: TriggerEvent) => void; trusted?: boolean } = {}): Promise<Running> {
  const onEvent = opts.onEvent;
  const events: TriggerEvent[] = [];
  const trustedProxies = parseTrustedProxies(opts.trusted ? "127.0.0.1" : undefined);
  const server = startHttpServer({
    port: 0,
    baseDomains: [BASE],
    trustedProxies,
    onEvent: (e) => {
      onEvent?.(e);
      events.push(e);
    },
    // No API is reached on the paths these tests use (aws, azure, pixel.gif).
    respond: artifactResponder({ gatewayOrigin: `http://${BASE}`, apiBaseUrl: "http://127.0.0.1:9", trustedProxies }),
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as net.AddressInfo).port;
  return {
    port,
    events,
    close: () =>
      new Promise<void>((r) => {
        server.close(() => r());
        server.closeAllConnections();
      }),
  };
}

interface Answer {
  status: number | null;
  head: string;
  body: string;
}

/** Parses what a server wrote: the status, the head and a body of Content-Length bytes, once complete. */
function parseAnswer(buf: Buffer): (Answer & { complete: boolean }) | null {
  const end = buf.indexOf("\r\n\r\n");
  if (end < 0) return null;
  const head = buf.subarray(0, end).toString("latin1");
  const code = Number(/^HTTP\/1\.1 (\d{3})/.exec(head)?.[1] ?? NaN);
  const status = Number.isNaN(code) ? null : code;
  const body = buf.subarray(end + 4);
  if (/\r\ntransfer-encoding: *chunked/i.test(head)) {
    // Chunk sizes, then data, until the last (empty) chunk.
    const parts: Buffer[] = [];
    let at = 0;
    for (;;) {
      const eol = body.indexOf("\r\n", at);
      if (eol < 0) return { status, head, body: "", complete: false };
      const n = parseInt(body.subarray(at, eol).toString("latin1"), 16);
      if (n === 0) return { status, head, body: Buffer.concat(parts).toString("utf8"), complete: true };
      if (body.length < eol + 2 + n + 2) return { status, head, body: "", complete: false };
      parts.push(body.subarray(eol + 2, eol + 2 + n));
      at = eol + 2 + n + 2;
    }
  }
  const length = Number(/\r\ncontent-length: *(\d+)/i.exec(head)?.[1] ?? 0);
  return {
    status,
    head,
    body: body.subarray(0, length).toString("utf8"),
    complete: body.length >= length,
  };
}

interface Exchange {
  socket: net.Socket;
  /** True once the server closed its side (FIN or reset) while this side was still open. */
  peerClosed(): boolean;
  /** Resolves on the first complete answer, or on close with whatever arrived (status null if none). */
  answer: Promise<Answer>;
}

/** Opens a raw connection and writes `first`; the caller may write more on `socket`. */
function open(port: number, first: string | Buffer, opts: { hold?: boolean } = {}): Exchange {
  const socket = net.connect(port, "127.0.0.1");
  let peerClosed = false;
  socket.on("error", () => {
    // A reset after a refusal is expected; the answer is what counts.
    peerClosed = true;
  });
  socket.on("end", () => (peerClosed = true));
  socket.write(first);
  const answer = new Promise<Answer>((resolve) => {
    const chunks: Buffer[] = [];
    const settle = () => {
      const a = parseAnswer(Buffer.concat(chunks));
      resolve(a === null ? { status: null, head: "", body: "" } : { status: a.status, head: a.head, body: a.body });
    };
    socket.on("data", (c: Buffer) => {
      chunks.push(c);
      const a = parseAnswer(Buffer.concat(chunks));
      if (a?.complete) {
        resolve({ status: a.status, head: a.head, body: a.body });
        // With `hold`, this side stays open, to see whether the server closes.
        if (!opts.hold) socket.destroy();
      }
    });
    socket.on("close", settle);
  });
  return { socket, answer, peerClosed: () => peerClosed };
}

function head(method: string, path: string, headers: Record<string, string | number>): string {
  const lines = [`${method} ${path} HTTP/1.1`, `Host: ${BASE}`];
  for (const [k, v] of Object.entries(headers)) lines.push(`${k}: ${v}`);
  return lines.join("\r\n") + "\r\n\r\n";
}

/** One complete request with a Content-Length body; resolves with the answer. */
function post(port: number, path: string, body: string | Buffer, headers: Record<string, string> = {}): Promise<Answer> {
  const bytes = typeof body === "string" ? Buffer.from(body) : body;
  const ex = open(port, Buffer.concat([Buffer.from(head("POST", path, { ...headers, "Content-Length": bytes.length })), bytes]));
  return ex.answer;
}

/** Polls on the event loop (no timer), for use under fake timers; gives up after five real seconds. */
async function until(cond: () => boolean): Promise<void> {
  const deadline = Date.now() + 5_000;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("condition not met in 5 s");
    await new Promise((r) => setImmediate(r));
  }
}

async function settled(): Promise<void> {
  await vi.waitFor(() => expect(cloudBodiesInFlight()).toBe(0));
  expect(cloudBodySources()).toBe(0);
}

/** A stalled cloud POST (100 bytes declared, one sent) from `source`, through the trusted proxy. */
function stall(port: number, source: string, path = `/${ID}/aws`, hold = false): Exchange {
  return open(port, head("POST", path, { "Content-Length": 100, "X-Forwarded-For": source }) + "{", { hold });
}

function detailOf(e: TriggerEvent | undefined): Record<string, unknown> {
  expect(e?.detail).toBeDefined();
  return e!.detail as Record<string, unknown>;
}

/** The event is what the API accepts, and its `detail.cloud` what ingest reads. */
function expectValid(e: TriggerEvent | undefined, label = ""): void {
  const r = reportedEventSchema.safeParse(e);
  expect(r.success, `${label} reportedEventSchema: ${r.success ? "" : r.error.message}`).toBe(true);
  const d = (e?.detail ?? {}) as Record<string, unknown>;
  const c = cloudEventDetailSchema.safeParse(d["cloud"]);
  expect(c.success, `${label} cloudEventDetailSchema: ${c.success ? "" : c.error.message}`).toBe(true);
  for (const k of Object.keys(d)) expect(["cloud", "cloud_secret"], `${label} detail key ${k}`).toContain(k);
  if (Object.hasOwn(d, "cloud_secret")) {
    expect(typeof d["cloud_secret"]).toBe("string");
    expect((d["cloud_secret"] as string).length).toBeGreaterThan(0);
    expect((d["cloud_secret"] as string).length).toBeLessThanOrEqual(CLOUD_SECRET_MAX);
  }
}

afterEach(() => {
  vi.useRealTimers();
});

describe("cloudPath", () => {
  it("accepts the three shapes and nothing else", () => {
    expect(cloudPath(`/${ID}/aws`)).toEqual({ provider: "aws", tokenId: ID, pathSecret: null, path: `/${ID}/aws` });
    expect(cloudPath(`/${ID}/aws?x=1`)).toEqual({ provider: "aws", tokenId: ID, pathSecret: null, path: `/${ID}/aws` });
    expect(cloudPath(`/${ID}/azure`)).toEqual({ provider: "azure", tokenId: ID, pathSecret: null, path: `/${ID}/azure` });
    expect(cloudPath(`/${ID}/azure/s3cr3t?a=b`)).toEqual({
      provider: "azure",
      tokenId: ID,
      pathSecret: "s3cr3t",
      path: `/${ID}/azure`,
    });
    // Empty segments are skipped, as the artifact responder skips them.
    expect(cloudPath(`//${ID}//azure//s3cr3t`)?.pathSecret).toBe("s3cr3t");
    expect(cloudPath(`/${ID}/azure/`)?.pathSecret).toBeNull();
    for (const p of [
      "/",
      `/${ID}`,
      `/${ID}/aws/x`,
      `/${ID}/azure/a/b`,
      `/${ID}/AWS`,
      `/${ID}/awsx`,
      `/${ID}/pixel.gif`,
      `/${ID.toUpperCase()}/aws`,
      "/../aws",
      "/%2e%2e/aws",
      `/${"a".repeat(65)}/aws`,
      `http://${BASE}/${ID}/aws`,
    ]) {
      expect(cloudPath(p), p).toBeNull();
    }
  });

  it("cuts a path segment to the secret's cap", () => {
    expect(cloudPath(`/${ID}/azure/${"s".repeat(1000)}`)?.pathSecret).toHaveLength(CLOUD_SECRET_MAX);
  });
});

describe("extraction", () => {
  it("takes the nine AWS fields from the envelope's detail only", () => {
    expect(extractAws(aws())).toEqual({
      eventName: "GetCallerIdentity",
      eventSource: "sts.amazonaws.com",
      sourceIPAddress: "203.0.113.10",
      userAgent: "aws-cli/1.10.0 Python/2.7.3 Linux/3.13.0-76-generic botocore/1.3.22",
      awsRegion: "us-east-1",
      eventTime: "2023-07-19T21:17:28Z",
      accessKeyId: "AKIAIOSFODNN7EXAMPLE",
      eventId: "e755e09c-42f9-4c5c-9064-EXAMPLE228c7",
    });
    const withError = aws();
    withError["detail"].errorCode = "AccessDenied";
    expect(extractAws(withError).errorCode).toBe("AccessDenied");
    // A bare CloudTrail record (no envelope) states nothing.
    expect(extractAws(aws()["detail"])).toEqual({});
    for (const v of [null, 1, "x", [], [aws()], { detail: [] }, { detail: "x" }]) expect(extractAws(v)).toEqual({});
  });

  it("takes eventID only as an id: a string of the shape CLOUD_EVENT_ID_PATTERN names, never cut", () => {
    const withId = (v: unknown) => {
      const a = aws();
      a["detail"].eventID = v;
      return extractAws(a);
    };
    expect(withId("6a7e8feb-b491-4cf7-a9f1-bf3703467718").eventId).toBe("6a7e8feb-b491-4cf7-a9f1-bf3703467718");
    expect(withId("A".repeat(64)).eventId).toBe("A".repeat(64));
    // Too long is left out, not cut: a cut id could name another event. So is any other shape or type.
    for (const v of ["A".repeat(65), "", "id with space", "id\nx", "a.b", "é", 7, null, ["x"], { id: "x" }, true]) {
      const f = withId(v);
      expect(f, String(v)).not.toHaveProperty("eventId");
      expect(awsCloudFieldsSchema.safeParse(f).success).toBe(true);
      // The other fields are still taken.
      expect(f.eventName).toBe("GetCallerIdentity");
    }
    // Other spellings are not the field.
    for (const k of ["eventId", "EventID", "eventid"]) {
      const a = aws();
      delete a["detail"].eventID;
      a["detail"][k] = "6a7e8feb-b491-4cf7-a9f1-bf3703467718";
      expect(extractAws(a), k).not.toHaveProperty("eventId");
    }
  });

  it("takes the Azure dimensions by name, case-insensitive, first wins, and the essentials", () => {
    expect(extractAzure(azure())).toEqual({
      appId: "00000000-0000-0000-0000-000000000000",
      ipAddress: "198.51.100.7",
      resultType: "0",
      resourceDisplayName: "Microsoft Graph",
      createdDateTime: "2025-04-15T17:58:41.512Z",
      alertId:
        "/subscriptions/aaaa0a0a-bb1b-cc2c-dd3d-eeeeee4e4e4e/providers/Microsoft.AlertsManagement/alerts/eeeeeeee-4444-5555-6666-ffffffffffff",
      alertRule: "test-logAlertRule-v2",
      severity: "Sev4",
      signalType: "Log",
      monitorCondition: "Fired",
      firedDateTime: "2025-04-15T18:08:03.626Z",
    });
    const b = azure();
    const dims = b["data"].alertContext.condition.allOf[0].dimensions as { name: unknown; value: unknown }[];
    dims.unshift({ name: "ipaddress", value: "192.0.2.1" }, { name: "RESULTTYPE", value: 50126 }, { name: 7, value: "x" });
    dims.push({ name: "IPAddress", value: "192.0.2.99" });
    const f = extractAzure(b);
    expect(f.ipAddress).toBe("192.0.2.1");
    expect(f.resultType).toBe("50126");
    // A number is taken for resultType only.
    const n = azure();
    n["data"].alertContext.condition.allOf[0].dimensions = [{ name: "AppId", value: 5 }];
    expect(extractAzure(n).appId).toBeUndefined();
    for (const v of [null, 1, "x", [], { data: [] }, { data: { essentials: "x", alertContext: [] } }]) expect(extractAzure(v)).toEqual({});
  });

  it("walks at most 16 allOf entries and 32 dimensions", () => {
    const filler = (k: number) => Array.from({ length: k }, (_, i) => ({ name: `D${i}`, value: "v" }));
    const late = azure();
    late["data"].alertContext.condition.allOf = [
      ...Array.from({ length: 16 }, () => ({ dimensions: [] })),
      { dimensions: [{ name: "AppId", value: "seen" }] },
    ];
    expect(extractAzure(late).appId).toBeUndefined();
    const inSixteenth = azure();
    inSixteenth["data"].alertContext.condition.allOf = [
      ...Array.from({ length: 15 }, () => ({ dimensions: [] })),
      { dimensions: [{ name: "AppId", value: "seen" }] },
    ];
    expect(extractAzure(inSixteenth).appId).toBe("seen");
    const dimsLate = azure();
    dimsLate["data"].alertContext.condition.allOf = [{ dimensions: [...filler(32), { name: "AppId", value: "seen" }] }];
    expect(extractAzure(dimsLate).appId).toBeUndefined();
    const dims32 = azure();
    dims32["data"].alertContext.condition.allOf = [{ dimensions: [...filler(31), { name: "AppId", value: "seen" }] }];
    expect(extractAzure(dims32).appId).toBe("seen");
    // The 32 count across entries, not per entry.
    const spread = azure();
    spread["data"].alertContext.condition.allOf = [{ dimensions: filler(20) }, { dimensions: [...filler(12), { name: "AppId", value: "seen" }] }];
    expect(extractAzure(spread).appId).toBeUndefined();
  });

  it("cuts every field to its cap", () => {
    const long = (n: number) => "x".repeat(n + 500);
    const a = aws();
    for (const k of ["eventName", "eventSource", "sourceIPAddress", "userAgent", "awsRegion", "eventTime", "errorCode"]) a["detail"][k] = long(1024);
    a["detail"].userIdentity.accessKeyId = long(64);
    a["detail"].eventID = long(64);
    const fa = extractAws(a);
    expect(awsCloudFieldsSchema.safeParse(fa).success).toBe(true);
    expect(fa).not.toHaveProperty("eventId");
    expect(fa.eventName).toHaveLength(CLOUD_FIELD_CAPS.name);
    expect(fa.userAgent).toHaveLength(CLOUD_FIELD_CAPS.userAgent);
    expect(fa.accessKeyId).toHaveLength(CLOUD_FIELD_CAPS.short);
    const z = azure();
    for (const k of Object.keys(z["data"].essentials)) if (typeof z["data"].essentials[k] === "string") z["data"].essentials[k] = long(256);
    for (const d of z["data"].alertContext.condition.allOf[0].dimensions) d.value = long(256);
    const fz = extractAzure(z);
    expect(azureCloudFieldsSchema.safeParse(fz).success).toBe(true);
    expect(fz.alertId).toHaveLength(CLOUD_FIELD_CAPS.text);
    expect(fz.resourceDisplayName).toHaveLength(CLOUD_FIELD_CAPS.name);
    expect(fz.ipAddress).toHaveLength(CLOUD_FIELD_CAPS.short);
  });
});

describe("the cloud paths over HTTP", () => {
  it("an AWS fixture becomes detail.cloud with the nine fields and the header's secret", async () => {
    const s = await start();
    try {
      const proof = makeProof();
      const b = aws();
      b["detail"].errorCode = "AccessDenied";
      const a = await post(s.port, `/${ID}/aws`, JSON.stringify(b), { [CLOUD_SECRET_HEADER]: proof, "content-type": "application/json" });
      expect(a.status).toBe(200);
      expect(a.body).toBe('{"accepted":true}');
      await vi.waitFor(() => expect(s.events).toHaveLength(1));
      const e = s.events[0]!;
      expectValid(e);
      expect(e.http?.path).toBe(`/${ID}/aws`);
      expect(e.http?.method).toBe("POST");
      expect(detailOf(e)).toEqual({
        cloud: {
          provider: "aws",
          body: "read",
          aws: {
            eventName: "GetCallerIdentity",
            eventSource: "sts.amazonaws.com",
            sourceIPAddress: "203.0.113.10",
            userAgent: "aws-cli/1.10.0 Python/2.7.3 Linux/3.13.0-76-generic botocore/1.3.22",
            awsRegion: "us-east-1",
            eventTime: "2023-07-19T21:17:28Z",
            errorCode: "AccessDenied",
            accessKeyId: "AKIAIOSFODNN7EXAMPLE",
            eventId: "e755e09c-42f9-4c5c-9064-EXAMPLE228c7",
          },
        },
        cloud_secret: proof,
      });
      // A header over the cap is cut to it; an empty one is no secret.
      await post(s.port, `/${ID}/aws`, "{}", { [CLOUD_SECRET_HEADER]: "h".repeat(CLOUD_SECRET_MAX + 9) });
      await post(s.port, `/${ID}/aws`, "{}", { [CLOUD_SECRET_HEADER]: "" });
      await vi.waitFor(() => expect(s.events).toHaveLength(3));
      expect(detailOf(s.events[1])["cloud_secret"]).toBe("h".repeat(CLOUD_SECRET_MAX));
      expect(detailOf(s.events[2])).toEqual({ cloud: { provider: "aws", body: "read", aws: {} } });
    } finally {
      await s.close();
    }
    await settled();
  });

  it("an Azure fixture becomes detail.cloud with the dimensions and the essentials; the secret is the path segment", async () => {
    const s = await start();
    try {
      const proof = makeProof();
      const a = await post(s.port, `/${ID}/azure/${proof}`, JSON.stringify(azure()), { "content-type": "application/json" });
      expect(a.status).toBe(200);
      await vi.waitFor(() => expect(s.events).toHaveLength(1));
      const e = s.events[0]!;
      expectValid(e);
      expect(e.http?.path).toBe(`/${ID}/azure`);
      expect(detailOf(e)).toEqual({
        cloud: { provider: "azure", body: "read", azure: extractAzure(azure()) },
        cloud_secret: proof,
      });
      // On the Azure path the header is not the secret.
      await post(s.port, `/${ID}/azure`, JSON.stringify(azure()), { [CLOUD_SECRET_HEADER]: makeProof() });
      await vi.waitFor(() => expect(s.events).toHaveLength(2));
      expect(Object.keys(detailOf(s.events[1]))).toEqual(["cloud"]);
    } finally {
      await s.close();
    }
    await settled();
  });

  it("the secret header and the path segment never reach the event", async () => {
    const logged: unknown[] = [];
    const spies = (["log", "error", "warn", "info", "debug"] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation((...args: unknown[]) => void logged.push(args)),
    );
    const s = await start();
    try {
      const headerProof = makeProof();
      const pathProof = makeProof();
      await post(s.port, `/${ID}/aws`, JSON.stringify(aws()), { [CLOUD_SECRET_HEADER]: headerProof });
      await post(s.port, `/${ID}/azure/${pathProof}?q=1`, JSON.stringify(azure()), { [CLOUD_SECRET_HEADER]: headerProof });
      // Refused bodies too, and a GET.
      await post(s.port, `/${ID}/azure/${pathProof}`, "x".repeat(CLOUD_BODY_LIMIT + 1));
      await post(s.port, `/${ID}/aws`, "not json", { [CLOUD_SECRET_HEADER]: headerProof });
      await open(s.port, head("GET", `/${ID}/azure/${pathProof}`, { [CLOUD_SECRET_HEADER]: headerProof })).answer;
      // Any other path: the header is still left out of `headers`.
      await open(s.port, head("GET", `/${ID}/pixel.gif`, { [CLOUD_SECRET_HEADER]: headerProof })).answer;
      await vi.waitFor(() => expect(s.events).toHaveLength(6));
      for (const e of s.events) {
        expect(e.http?.headers ?? {}).not.toHaveProperty(CLOUD_SECRET_HEADER);
        expect(JSON.stringify(e.http)).not.toContain(headerProof);
        expect(JSON.stringify(e.http)).not.toContain(pathProof);
        const { cloud_secret: _presented, ...rest } = (e.detail ?? {}) as Record<string, unknown>;
        expect(JSON.stringify({ ...e, detail: rest })).not.toContain(headerProof);
        expect(JSON.stringify({ ...e, detail: rest })).not.toContain(pathProof);
      }
      expect(s.events[1]!.http?.path).toBe(`/${ID}/azure`);
      expect(s.events[2]!.http?.path).toBe(`/${ID}/azure`);
      expect(s.events[4]!.http?.path).toBe(`/${ID}/azure`);
      // Only `cloud_secret` holds a secret, and only the one of its path.
      expect(detailOf(s.events[0])["cloud_secret"]).toBe(headerProof);
      expect(detailOf(s.events[1])["cloud_secret"]).toBe(pathProof);
      expect(s.events[5]!.detail).toBeUndefined();
      expect(JSON.stringify(logged)).not.toContain(headerProof);
      expect(JSON.stringify(logged)).not.toContain(pathProof);
    } finally {
      await s.close();
      for (const spy of spies) spy.mockRestore();
    }
    await settled();
  });

  it("a body of 256 KiB + 1 byte is refused 413 and the event says too_large", async () => {
    expect(CLOUD_BODY_LIMIT).toBe(256 * 1024);
    const s = await start();
    try {
      const a = await post(s.port, `/${ID}/aws`, "x".repeat(CLOUD_BODY_LIMIT + 1), { [CLOUD_SECRET_HEADER]: "abc" });
      expect(a.status).toBe(413);
      expect(a.head.toLowerCase()).toContain("connection: close");
      await vi.waitFor(() => expect(s.events).toHaveLength(1));
      expectValid(s.events[0]);
      expect(detailOf(s.events[0])).toEqual({ cloud: { provider: "aws", body: "too_large" }, cloud_secret: "abc" });

      // A Content-Length of 262 145 is answered before any byte of the body is sent.
      const ex = open(s.port, head("POST", `/${ID}/azure/abc`, { "Content-Length": CLOUD_BODY_LIMIT + 1 }), { hold: true });
      const early = await ex.answer;
      expect(early.status).toBe(413);
      // The server closed the connection: nothing of the declared body is waited for.
      await vi.waitFor(() => expect(ex.peerClosed()).toBe(true));
      expect(ex.socket.bytesWritten).toBe(Buffer.byteLength(head("POST", `/${ID}/azure/abc`, { "Content-Length": CLOUD_BODY_LIMIT + 1 })));
      await vi.waitFor(() => expect(s.events).toHaveLength(2));
      expect(detailOf(s.events[1])).toEqual({ cloud: { provider: "azure", body: "too_large" }, cloud_secret: "abc" });

      // Exactly the limit is read.
      const atLimit = JSON.stringify({ pad: "x".repeat(CLOUD_BODY_LIMIT - 10) });
      expect(atLimit.length).toBe(CLOUD_BODY_LIMIT);
      expect((await post(s.port, `/${ID}/aws`, atLimit)).status).toBe(200);
      await vi.waitFor(() => expect(s.events).toHaveLength(3));
      expect(detailOf(s.events[2])).toEqual({ cloud: { provider: "aws", body: "read", aws: {} } });
    } finally {
      await s.close();
    }
    await settled();
  });

  it("a chunked body over the cap is cut at the cap", async () => {
    // On the wire: 8 KiB chunks until the server answers.
    const s = await start();
    try {
      const ex = open(s.port, head("POST", `/${ID}/aws`, { "Transfer-Encoding": "chunked" }), { hold: true });
      const chunk = Buffer.alloc(8 * 1024, 0x61);
      let sent = 0;
      let answered = false;
      void ex.answer.then(() => (answered = true));
      while (!answered && sent < 4 * CLOUD_BODY_LIMIT && !ex.socket.destroyed) {
        ex.socket.write(`${chunk.length.toString(16)}\r\n`);
        ex.socket.write(chunk);
        ex.socket.write("\r\n");
        sent += chunk.length;
        await new Promise((r) => setTimeout(r, 2));
      }
      const a = await ex.answer;
      expect(a.status).toBe(413);
      expect(sent).toBeLessThan(4 * CLOUD_BODY_LIMIT);
      await vi.waitFor(() => expect(ex.peerClosed()).toBe(true));
      ex.socket.destroy();
      await vi.waitFor(() => expect(s.events).toHaveLength(1));
      expect(detailOf(s.events[0])).toEqual({ cloud: { provider: "aws", body: "too_large" } });
    } finally {
      await s.close();
    }
    await settled();

    // In the reader: the bytes it pulls (and so holds) never exceed the cap plus one chunk.
    for (const size of [1, 1000, 8 * 1024, 64 * 1024, 100 * 1024]) {
      let pulled = 0;
      const stream = new Readable({
        highWaterMark: 0,
        read() {
          // Finite, so that a reader that never stops fails here instead of spinning.
          if (pulled >= 4 * CLOUD_BODY_LIMIT) {
            this.push(null);
            return;
          }
          pulled += size;
          this.push(Buffer.alloc(size, 0x61));
        },
      });
      const req = Object.assign(stream, { method: "POST", headers: {} }) as unknown as http.IncomingMessage;
      const r = await readCloudBody(req);
      expect(r.state, `chunk ${size}`).toBe("too_large");
      expect(r.json).toBeUndefined();
      expect(pulled, `chunk ${size}`).toBeLessThanOrEqual(CLOUD_BODY_LIMIT + size);
      // And nothing more is pulled afterwards: the reader stopped the stream.
      const atRefusal = pulled;
      for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
      expect(pulled, `chunk ${size}`).toBe(atRefusal);
      stream.destroy();
    }
    expect(cloudBodiesInFlight()).toBe(0);
  });

  it("a body that stalls is answered 408 after the deadline", async () => {
    expect(CLOUD_BODY_DEADLINE_MS).toBe(10_000);
    const s = await start();
    try {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      const ex = open(s.port, head("POST", `/${ID}/azure/abc`, { "Content-Length": 100 }) + '{"data":', { hold: true });
      let answered = false;
      void ex.answer.then(() => (answered = true));
      // Not vi.waitFor: under fake timers it moves the clock it polls with.
      await until(() => cloudBodiesInFlight() === 1);
      await vi.advanceTimersByTimeAsync(CLOUD_BODY_DEADLINE_MS - 1);
      await new Promise((r) => setImmediate(r));
      expect(answered).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      const a = await ex.answer;
      expect(a.status).toBe(408);
      vi.useRealTimers();
      await vi.waitFor(() => expect(s.events).toHaveLength(1));
      expectValid(s.events[0]);
      expect(detailOf(s.events[0])).toEqual({ cloud: { provider: "azure", body: "incomplete" }, cloud_secret: "abc" });
      // The socket is gone, not held.
      await vi.waitFor(() => expect(ex.peerClosed()).toBe(true));
      ex.socket.destroy();
      // A client that gives up mid-body is an incomplete event too.
      const quit = open(s.port, head("POST", `/${ID}/aws`, { "Content-Length": 100 }) + "{");
      await vi.waitFor(() => expect(cloudBodiesInFlight()).toBe(1));
      quit.socket.destroy();
      await vi.waitFor(() => expect(s.events).toHaveLength(2));
      expect(detailOf(s.events[1])).toEqual({ cloud: { provider: "aws", body: "incomplete" } });
    } finally {
      vi.useRealTimers();
      await s.close();
    }
    await settled();
  });

  it("the 65th body in flight is answered 503 at once", async () => {
    expect(MAX_CLOUD_BODIES_IN_FLIGHT).toBe(64);
    const s = await start({ trusted: true });
    const stalled: Exchange[] = [];
    try {
      // 16 sources, each at its own cap of 4: 64 in all.
      for (let i = 0; i < MAX_CLOUD_BODIES_IN_FLIGHT; i++) {
        stalled.push(stall(s.port, `192.0.2.${1 + (i % 16)}`));
      }
      await vi.waitFor(() => expect(cloudBodiesInFlight()).toBe(MAX_CLOUD_BODIES_IN_FLIGHT));
      expect(cloudBodySources()).toBe(16);
      // 136 more from new sources, 200 in all: each refused at once, with nothing read.
      const t0 = Date.now();
      const late = Array.from({ length: 136 }, (_, i) =>
        stall(s.port, `198.51.100.${1 + i}`, i % 2 ? `/${ID}/aws` : `/${ID}/azure/abc`, true),
      );
      const refused = await Promise.all(late.map((ex) => ex.answer));
      expect(Date.now() - t0).toBeLessThan(CLOUD_BODY_DEADLINE_MS / 2);
      for (const a of refused) expect(a.status).toBe(503);
      // Each refused connection is closed by the server, not held.
      await vi.waitFor(() => expect(late.filter((ex) => !ex.peerClosed())).toHaveLength(0));
      for (const ex of late) ex.socket.destroy();
      expect(cloudBodiesInFlight()).toBe(MAX_CLOUD_BODIES_IN_FLIGHT);
      await vi.waitFor(() => expect(s.events).toHaveLength(136));
      for (const e of s.events) {
        expectValid(e);
        expect((detailOf(e)["cloud"] as { body: string }).body).toBe("incomplete");
      }
      // Other paths are still served while the cap is reached.
      expect((await open(s.port, head("GET", `/${ID}/pixel.gif`, {})).answer).status).toBe(200);
    } finally {
      for (const ex of stalled) ex.socket.destroy();
      await settled();
      await s.close();
    }
    // Once the stalled bodies are gone, a slot is free again.
    const again = await start();
    try {
      expect((await post(again.port, `/${ID}/aws`, "{}")).status).toBe(200);
    } finally {
      await again.close();
    }
  });

  it("one source cannot hold every slot: its fifth body is answered 503 and another source is read meanwhile", async () => {
    expect(MAX_CLOUD_BODIES_PER_SOURCE).toBe(4);
    const s = await start({ trusted: true });
    const mine: Exchange[] = [];
    try {
      // One host re-opening 64 stalled POSTs: 4 are read, 60 refused at once.
      for (let i = 0; i < 4; i++) mine.push(stall(s.port, "203.0.113.5"));
      await vi.waitFor(() => expect(cloudBodiesInFlight()).toBe(4));
      const refused = Array.from({ length: 60 }, (_, i) => stall(s.port, "203.0.113.5", i % 2 ? `/${ID}/aws` : `/${ID}/azure/abc`, true));
      const answers = await Promise.all(refused.map((ex) => ex.answer));
      for (const a of answers) expect(a.status).toBe(503);
      await vi.waitFor(() => expect(refused.filter((ex) => !ex.peerClosed())).toHaveLength(0));
      for (const ex of refused) ex.socket.destroy();
      expect(cloudBodiesInFlight()).toBe(4);
      expect(cloudBodySources()).toBe(1);
      await vi.waitFor(() => expect(s.events).toHaveLength(60));
      for (const e of s.events) {
        expectValid(e);
        expect(e.sourceIp).toBe("203.0.113.5");
        expect((detailOf(e)["cloud"] as { body: string }).body).toBe("incomplete");
      }
      // Meanwhile a provider's event from another address is read.
      const other = open(
        s.port,
        Buffer.concat([
          Buffer.from(head("POST", `/${ID}/aws`, { "Content-Length": Buffer.byteLength(JSON.stringify(aws())), "X-Forwarded-For": "203.0.113.6" })),
          Buffer.from(JSON.stringify(aws())),
        ]),
      );
      expect((await other.answer).status).toBe(200);
      await vi.waitFor(() => expect(s.events).toHaveLength(61));
      expect(detailOf(s.events[60])["cloud"]).toMatchObject({ provider: "aws", body: "read" });
    } finally {
      for (const ex of mine) ex.socket.destroy();
      await settled();
      await s.close();
    }
  });

  it("an IPv6 /48 is one source for the in-flight cap (16 /64s of one sender cannot hold every slot)", async () => {
    expect(cloudSourceKey("2001:db8:1:2::a")).toBe(cloudSourceKey("2001:db8:1:2:ffff:ffff:ffff:ffff"));
    // Two addresses in different /64s of one /48 share the cap.
    expect(cloudSourceKey("2001:db8:1:2::1")).toBe(cloudSourceKey("2001:db8:1:3::1"));
    expect(cloudSourceKey("2001:db8:1::1")).toBe(cloudSourceKey("2001:db8:1:ffff:ffff:ffff:ffff:ffff"));
    expect(cloudSourceKey("2001:db8:1:2::1")).toBe("2001:db8:1::/48");
    expect(cloudSourceKey("2001:0db8:0001:0002:0000:0000:0000:000a")).toBe(cloudSourceKey("2001:db8:1:2::1"));
    expect(cloudSourceKey("2001:DB8:1:2::1")).toBe(cloudSourceKey("2001:db8:1:2::1"));
    expect(cloudSourceKey("2001:db8:1:2::1%eth0")).toBe(cloudSourceKey("2001:db8:1:2::1"));
    expect(cloudSourceKey("2001:db8:1:2::192.0.2.1")).toBe(cloudSourceKey("2001:db8:1:2::1"));
    expect(cloudSourceKey("::1")).toBe(cloudSourceKey("::2"));
    // Different /48s do not.
    expect(cloudSourceKey("2001:db8:2::1")).not.toBe(cloudSourceKey("2001:db8:1::1"));
    expect(cloudSourceKey("2001:db8::1")).not.toBe(cloudSourceKey("2001:db8:1::1"));
    expect(cloudSourceKey("2001:db9:1::1")).not.toBe(cloudSourceKey("2001:db8:1::1"));
    // IPv4, also when written as IPv4-mapped IPv6: one address, one source.
    expect(cloudSourceKey("192.0.2.1")).not.toBe(cloudSourceKey("192.0.2.2"));
    expect(cloudSourceKey("::ffff:192.0.2.1")).toBe(cloudSourceKey("192.0.2.1"));
    expect(cloudSourceKey("::ffff:192.0.2.1")).toBe("192.0.2.1");
    // Every spelling of an IPv4-mapped or IPv4-compatible address is its IPv4 address, not one ::/48 for them all.
    expect(cloudSourceKey("::ffff:c000:204")).toBe("192.0.2.4");
    expect(cloudSourceKey("::FFFF:C000:0204")).toBe("192.0.2.4");
    expect(cloudSourceKey("0:0:0:0:0:ffff:c000:204")).toBe("192.0.2.4");
    expect(cloudSourceKey("::192.0.2.4")).toBe("192.0.2.4");
    expect(cloudSourceKey("::c000:204")).toBe("192.0.2.4");
    expect(cloudSourceKey("::ffff:c000:205")).not.toBe(cloudSourceKey("::ffff:c000:204"));
    expect(cloudSourceKey("::198.51.100.7")).toBe("198.51.100.7");
    // ::1 and the rest of 0.0.0.0/8 are no IPv4 source: they stay IPv6.
    expect(cloudSourceKey("::1")).toBe("0:0:0::/48");

    const s = await start({ trusted: true });
    const held: Exchange[] = [];
    try {
      for (const a of ["2001:db8:1:2::a", "2001:db8:1:3::b", "2001:db8:1:4:1::c", "2001:db8:1:ffff::d"]) held.push(stall(s.port, a));
      await vi.waitFor(() => expect(cloudBodiesInFlight()).toBe(4));
      expect(cloudBodySources()).toBe(1);
      expect((await stall(s.port, "2001:db8:1:abcd::1").answer).status).toBe(503);
      // The next /48 is another source.
      held.push(stall(s.port, "2001:db8:2::1"));
      await vi.waitFor(() => expect(cloudBodiesInFlight()).toBe(5));
      expect(cloudBodySources()).toBe(2);
    } finally {
      for (const ex of held) ex.socket.destroy();
      await settled();
      await s.close();
    }
  });

  it("the source table is empty after 1 000 aborted bodies from 50 sources", { timeout: 60_000 }, async () => {
    const s = await start({ trusted: true });
    try {
      for (let round = 0; round < 20; round++) {
        const batch = Array.from({ length: 50 }, (_, i) =>
          stall(s.port, i % 5 === 0 ? `2001:db8:${i}::${round + 1}` : `192.0.2.${1 + i}`, i % 2 ? `/${ID}/aws` : `/${ID}/azure/abc`),
        );
        await vi.waitFor(() => expect(cloudBodiesInFlight()).toBe(50));
        // Half reset, half closed with a FIN.
        batch.forEach((ex, i) => (i % 2 ? ex.socket.destroy() : ex.socket.end()));
        await vi.waitFor(() => expect(cloudBodiesInFlight()).toBe(0));
        expect(cloudBodySources()).toBe(0);
        for (const ex of batch) ex.socket.destroy();
      }
      await vi.waitFor(() => expect(s.events).toHaveLength(1_000));
      for (const e of s.events) expect((detailOf(e)["cloud"] as { body: string }).body).toBe("incomplete");
    } finally {
      await s.close();
    }
    await settled();
  });

  it("a client that closes its side mid-body (a FIN, no reset) frees its slot at once", async () => {
    // A request stream that only closes (destroyed without an error: no
    // `end`, no `error`) frees its slot too, with no timer advanced. Over
    // the wire a FIN mid-body also brings `aborted` and `error` (Node 26),
    // so only this case shows the `close` listener is needed.
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      const stream = new Readable({ read() {} });
      stream.push("{");
      const reading = readCloudBody(Object.assign(stream, { method: "POST", headers: {} }) as unknown as http.IncomingMessage, "192.0.2.77");
      await until(() => cloudBodiesInFlight() === 1);
      expect(cloudBodySources()).toBe(1);
      stream.destroy();
      expect(await reading).toEqual({ state: "incomplete" });
      expect(cloudBodiesInFlight()).toBe(0);
      expect(cloudBodySources()).toBe(0);
    } finally {
      vi.useRealTimers();
    }

    const s = await start();
    try {
      // Fake timers: the deadline cannot be what frees the slot.
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      const ex = open(s.port, head("POST", `/${ID}/azure/abc`, { "Content-Length": 100 }) + '{"data":', { hold: true });
      await until(() => cloudBodiesInFlight() === 1);
      ex.socket.end();
      await until(() => cloudBodiesInFlight() === 0);
      expect(cloudBodySources()).toBe(0);
      vi.useRealTimers();
      await vi.waitFor(() => expect(s.events).toHaveLength(1));
      expect(detailOf(s.events[0])).toEqual({ cloud: { provider: "azure", body: "incomplete" }, cloud_secret: "abc" });
      ex.socket.destroy();
    } finally {
      vi.useRealTimers();
      await s.close();
    }
    await settled();
  });

  it("nested, __proto__ and constructor keys are ignored", async () => {
    const s = await start();
    try {
      const hostile =
        '{"__proto__":{"polluted":"yes","detail":{"eventName":"from-proto"}},' +
        '"constructor":{"prototype":{"polluted":"yes"}},' +
        '"detail":{"__proto__":{"eventName":"from-proto"},"constructor":{"prototype":{"polluted":"yes"}},' +
        '"userIdentity":{"__proto__":{"accessKeyId":"AKIAPROTO"},"accessKeyId":{"nested":"AKIANESTED"}},' +
        '"eventName":{"eventName":"nested"},"eventSource":["sts.amazonaws.com"],"awsRegion":"us-east-1"},' +
        '"data":{"essentials":{"__proto__":{"alertRule":"from-proto"}}}}';
      const a = await post(s.port, `/${ID}/aws`, hostile);
      expect(a.status).toBe(200);
      const z = await post(s.port, `/${ID}/azure/abc`, hostile.replace('"detail"', '"other"'));
      expect(z.status).toBe(200);
      // A body nested as deep as CLOUD_BODY_LIMIT (256 KiB) allows: parsed or refused, never thrown, and nothing taken.
      const depth = (CLOUD_BODY_LIMIT - 2) >> 1;
      const arrays = "[".repeat(depth) + "]".repeat(depth);
      const levels = Math.floor((CLOUD_BODY_LIMIT - 2) / 11);
      const objects = '{"detail":'.repeat(levels) + "{}" + "}".repeat(levels);
      expect(objects.length).toBeLessThanOrEqual(CLOUD_BODY_LIMIT);
      const t0 = performance.now();
      await post(s.port, `/${ID}/aws`, arrays);
      await post(s.port, `/${ID}/aws`, objects);
      expect(performance.now() - t0).toBeLessThan(2_000);
      await vi.waitFor(() => expect(s.events).toHaveLength(4));
      expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
      expect(Object.prototype).not.toHaveProperty("polluted");
      expect(detailOf(s.events[0])["cloud"]).toEqual({ provider: "aws", body: "read", aws: { awsRegion: "us-east-1" } });
      expect(detailOf(s.events[1])["cloud"]).toEqual({ provider: "azure", body: "read", azure: {} });
      expect(detailOf(s.events[2])["cloud"]).toEqual({ provider: "aws", body: "not_json" });
      expect(detailOf(s.events[3])["cloud"]).toEqual({ provider: "aws", body: "read", aws: {} });
      for (const e of s.events) expectValid(e);
    } finally {
      await s.close();
    }
    await settled();

    // Inherited properties are never read, even from a polluted prototype.
    Object.defineProperty(Object.prototype, "eventName", { value: "inherited", configurable: true, enumerable: false });
    Object.defineProperty(Object.prototype, "eventID", { value: "inherited-id", configurable: true, enumerable: false });
    Object.defineProperty(Object.prototype, "essentials", { value: { alertRule: "inherited" }, configurable: true });
    try {
      expect(extractAws({ detail: {} })).toEqual({});
      expect(extractAws({ detail: Object.create({ eventSource: "inherited" }) })).toEqual({});
      expect(extractAzure({ data: {} })).toEqual({});
    } finally {
      delete (Object.prototype as Record<string, unknown>)["eventName"];
      delete (Object.prototype as Record<string, unknown>)["eventID"];
      delete (Object.prototype as Record<string, unknown>)["essentials"];
    }
    // The result holds the fixed fields only, as own data properties of a plain object.
    const f = extractAws(JSON.parse('{"detail":{"__proto__":{"x":1},"eventName":"a"}}'));
    expect(Object.getPrototypeOf(f)).toBe(Object.prototype);
    expect(Object.keys(f)).toEqual(["eventName"]);
  });

  it("a GET to a cloud path is an event with body none and reads nothing", async () => {
    const s = await start();
    try {
      const a = await open(s.port, head("GET", `/${ID}/azure/abc`, {})).answer;
      expect(a.status).toBe(200);
      const h = await open(s.port, head("HEAD", `/${ID}/aws`, { [CLOUD_SECRET_HEADER]: "abc" })).answer;
      expect(h.status).toBe(200);
      // A POST with an empty body has none either.
      expect((await post(s.port, `/${ID}/aws`, "")).status).toBe(200);
      await vi.waitFor(() => expect(s.events).toHaveLength(3));
      expect(s.events[0]!.http?.method).toBe("GET");
      expect(detailOf(s.events[0])).toEqual({ cloud: { provider: "azure", body: "none" }, cloud_secret: "abc" });
      expect(detailOf(s.events[1])).toEqual({ cloud: { provider: "aws", body: "none" }, cloud_secret: "abc" });
      expect(detailOf(s.events[2])).toEqual({ cloud: { provider: "aws", body: "none" } });
      for (const e of s.events) expectValid(e);
      expect(cloudBodiesInFlight()).toBe(0);
    } finally {
      await s.close();
    }
    // The reader itself: no method but POST is read.
    let pulled = 0;
    const stream = new Readable({
      read() {
        pulled += 1;
        this.push(null);
      },
    });
    const r = await readCloudBody(Object.assign(stream, { method: "PUT", headers: {} }) as unknown as http.IncomingMessage);
    expect(r).toEqual({ state: "none" });
    expect(pulled).toBe(0);
  });

  it("a secret in another shape of a cloud path is never forwarded, and no body is read", async () => {
    const s = await start();
    try {
      const proof = makeProof();
      // [request path, what the client gets today, the forwarded path]
      const cases: [string, number, string][] = [
        [`/${ID}/azure/${proof}/x`, 200, `/${ID}/azure`],
        [`/${ID}/azure/x/${proof}?q=${proof}`, 200, `/${ID}/azure`],
        [`/${ID}/aws/${proof}`, 200, `/${ID}/aws`],
        [`//${ID}/aws//${proof}/`, 200, `/${ID}/aws`],
        // Not an id: answered as today; the cut is the same.
        [`/NOT-AN-ID/azure/${proof}`, 200, `/NOT-AN-ID/azure`],
      ];
      for (const [path, status] of cases) {
        const a = await post(s.port, path, JSON.stringify(azure()), { [CLOUD_SECRET_HEADER]: proof });
        expect(a.status, path).toBe(status);
        expect(a.body, path).not.toContain(proof);
      }
      // An absolute-form request line: answered as today (no cloud path), and cut the same.
      const abs = await post(s.port, `http://${BASE}/${ID}/azure/${proof}/x`, "{}");
      expect(abs.status).toBe(404);
      await vi.waitFor(() => expect(s.events).toHaveLength(cases.length + 1));
      expect(s.events.map((e) => e.http?.path)).toEqual([...cases.map((c) => c[2]), `/${ID}/azure`]);
      for (const e of s.events) {
        expect(JSON.stringify(e)).not.toContain(proof);
        expect(e.detail).toBeUndefined();
      }
      expect(cloudBodiesInFlight()).toBe(0);
    } finally {
      await s.close();
    }
  });

  it("a host label naming one token and a cloud path naming another: the secret is cut and not forwarded", async () => {
    const A = "a2b3c4d5e6f7";
    const s = await start();
    try {
      const proof = makeProof();
      const a = await open(
        s.port,
        `POST /${ID}/azure/${proof} HTTP/1.1\r\nHost: ${A}.${BASE}\r\nContent-Length: 2\r\n\r\n{}`,
      ).answer;
      expect(a.status).toBe(200);
      const b = await open(s.port, `POST /${ID}/aws HTTP/1.1\r\nHost: ${A}.${BASE}\r\n${CLOUD_SECRET_HEADER}: ${proof}\r\nContent-Length: 2\r\n\r\n{}`).answer;
      expect(b.status).toBe(200);
      // The same path on a host naming its own token is a cloud request.
      const c = await open(s.port, `POST /${ID}/azure/${proof} HTTP/1.1\r\nHost: ${ID}.${BASE}\r\nContent-Length: 2\r\n\r\n{}`).answer;
      expect(c.status).toBe(200);
      await vi.waitFor(() => expect(s.events).toHaveLength(3));
      // The event is for the host's token (the path's id is a candidate only on the base domain itself).
      expect(s.events[0]!.tokenHint).toBe(A);
      expect(s.events[0]!.http?.path).toBe(`/${ID}/azure`);
      expect(s.events[1]!.http?.path).toBe(`/${ID}/aws`);
      for (const e of s.events.slice(0, 2)) {
        expect(JSON.stringify(e)).not.toContain(proof);
        expect(e.detail).toBeUndefined();
      }
      expect(detailOf(s.events[2])).toEqual({ cloud: { provider: "azure", body: "read", azure: {} }, cloud_secret: proof });
    } finally {
      await s.close();
    }
    await settled();
  });

  it("any other path still reads no body", async () => {
    const s = await start();
    try {
      const a = await post(s.port, `/${ID}/pixel.gif`, JSON.stringify(aws()), { [CLOUD_SECRET_HEADER]: "abc" });
      expect(a.status).toBe(200);
      const b = await post(s.port, `/${ID}/aws/extra`, JSON.stringify(aws()));
      expect(b.status).toBe(200);
      await vi.waitFor(() => expect(s.events).toHaveLength(2));
      expect(s.events[0]!.detail).toBeUndefined();
      expect(s.events[1]!.detail).toBeUndefined();
      // Cut after the provider segment (fix round 1), but no body is read.
      expect(s.events[1]!.http?.path).toBe(`/${ID}/aws`);
      expect(cloudBodiesInFlight()).toBe(0);
    } finally {
      await s.close();
    }
  });

  it("a throw in the cloud handler answers 400, makes no event, and the gateway keeps serving", async () => {
    let throwOnce = true;
    const s = await start({
      onEvent: (e) => {
        if (throwOnce && e.detail !== undefined) {
          throwOnce = false;
          throw new Error("boom");
        }
      },
    });
    try {
      expect((await post(s.port, `/${ID}/aws`, JSON.stringify(aws()))).status).toBe(400);
      expect(s.events).toHaveLength(0);
      expect((await post(s.port, `/${ID}/aws`, JSON.stringify(aws()))).status).toBe(200);
      await vi.waitFor(() => expect(s.events).toHaveLength(1));
    } finally {
      await s.close();
    }
    await settled();
  });
});

// ---------------------------------------------------------------------------
// The fuzz target (Ruling 13): seeded random bodies through the parser and the
// detail builder, then a sample of them through the real server.

const SEED = 0x5eed_c10d;

/** mulberry32: small, seeded, good enough to spread inputs. */
function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const VOCAB = [
  "detail", "userIdentity", "accessKeyId", "eventID", "eventName", "eventSource", "sourceIPAddress", "userAgent", "awsRegion",
  "eventTime", "errorCode", "data", "essentials", "alertContext", "condition", "allOf", "dimensions", "name", "value",
  "AppId", "appid", "IPAddress", "ResultType", "ResourceDisplayName", "CreatedDateTime", "alertId", "alertRule",
  "severity", "signalType", "monitorCondition", "firedDateTime", "__proto__", "constructor", "prototype", "toString",
  "hasOwnProperty", "valueOf", "length",
];

function fuzzInputs(seed: number, count: number, mutated: number): Buffer[] {
  const rnd = prng(seed);
  const int = (n: number) => Math.floor(rnd() * n);
  const pick = <T,>(xs: readonly T[]): T => xs[int(xs.length)]!;
  const MAX = 260 * 1024;
  /** Mostly short, sometimes up to 260 KiB (past CLOUD_BODY_LIMIT). */
  const size = () => Math.floor(MAX * rnd() ** 4);
  const str = (): string => {
    switch (int(6)) {
      case 0:
        return pick(VOCAB);
      case 1:
        return "x".repeat(int(2000));
      case 2:
        return String.fromCharCode(...Array.from({ length: int(40) }, () => int(0x10000)));
      default:
        return Array.from({ length: int(12) }, () => pick("ab0.:-/\\\"\u0000é\ud83d".split(""))).join("");
    }
  };
  const value = (depth: number): unknown => {
    const k = depth > 6 ? int(5) : int(8);
    switch (k) {
      case 0:
        return str();
      case 1:
        return pick([0, -1, 1.5, 1e21, 50126, Number.MAX_SAFE_INTEGER, 2 ** 64]);
      case 2:
        return pick([true, false, null]);
      case 3:
        return int(2) ? str() : int(1_000_000);
      case 4:
        return {};
      case 5:
        return Array.from({ length: int(int(2) ? 4 : 40) }, () => value(depth + 1));
      default: {
        const o: Record<string, unknown> = {};
        for (let i = int(8); i > 0; i--) Object.defineProperty(o, pick(VOCAB), { value: value(depth + 1), enumerable: true, configurable: true, writable: true });
        return o;
      }
    }
  };
  const bytes = (n: number): Buffer => {
    const b = Buffer.alloc(n);
    for (let i = 0; i < n; i++) b[i] = int(256);
    return b;
  };
  /** Change one place of a fixture: a field's value, a type, a key, an added hostile key. */
  const mutate = (doc: Record<string, any>): string => {
    const nodes: Record<string, any>[] = [];
    const walk = (v: unknown) => {
      if (typeof v === "object" && v !== null) {
        nodes.push(v as Record<string, any>);
        for (const c of Object.values(v)) walk(c);
      }
    };
    walk(doc);
    for (let n = 1 + int(4); n > 0; n--) {
      const node = pick(nodes);
      const keys = Object.keys(node);
      const key = keys.length && int(3) ? pick(keys) : pick(VOCAB);
      // An array's `length` is left alone: it refuses most of these, some with a throw.
      if (Array.isArray(node) && key === "length") continue;
      const set = (v: unknown) => Reflect.defineProperty(node, key, { value: v, enumerable: true, configurable: true, writable: true });
      switch (int(4)) {
        case 0:
          set(value(2));
          break;
        case 1:
          Reflect.deleteProperty(node, key);
          break;
        case 2:
          set([Reflect.get(node, key), value(3)]);
          break;
        default:
          set("y".repeat(int(3000)));
      }
    }
    let text = JSON.stringify(doc);
    // Sometimes break the text itself: truncate, or flip a byte.
    if (int(5) === 0) text = text.slice(0, int(text.length));
    if (int(5) === 0) {
      const i = int(text.length);
      text = text.slice(0, i) + String.fromCharCode(int(128)) + text.slice(i + 1);
    }
    return text;
  };

  const out: Buffer[] = [];
  for (let i = 0; i < count; i++) {
    switch (i % 3) {
      case 0:
        out.push(bytes(size()));
        break;
      case 1: {
        // JSON text from the fields' vocabulary, sometimes padded past the cap.
        const t = JSON.stringify(value(0));
        out.push(Buffer.from(int(20) === 0 ? t + " ".repeat(size()) : t));
        break;
      }
      default: {
        // Valid UTF-8 text of JSON's own characters.
        const n = size();
        out.push(Buffer.from(Array.from({ length: Math.min(n, 4096) }, () => pick('{}[]":,0123456789.eE-+ truefalsn\\u'.split(""))).join("").repeat(Math.max(1, Math.floor(n / 4096)))));
      }
    }
  }
  for (let i = 0; i < mutated; i++) out.push(Buffer.from(mutate(int(2) ? aws() : azure())));
  return out;
}

describe("random bodies (fuzz target, seed printed on failure)", () => {
  it("random bodies never throw and always give a schema-valid event", { timeout: 120_000 }, async () => {
    const inputs = fuzzInputs(SEED, 10_000, 2_000);
    expect(inputs).toHaveLength(12_000);
    const states = new Map<string, number>();
    let withFields = 0;
    for (let i = 0; i < inputs.length; i++) {
      const label = `seed ${SEED.toString(16)} case ${i}`;
      const body = inputs[i]!;
      const provider: CloudProvider = i % 2 ? "aws" : "azure";
      let parsed: ReturnType<typeof parseCloudBody>;
      let detail: Record<string, unknown>;
      try {
        // What the reader does after counting: over the cap is too_large before any parse.
        parsed = body.length > CLOUD_BODY_LIMIT ? { state: "too_large" } : parseCloudBody(body);
        detail = cloudDetail(provider, parsed, i % 5 ? "s".repeat(i % 300) : null);
      } catch (err) {
        throw new Error(`${label}: threw ${String(err)}`);
      }
      states.set(parsed.state, (states.get(parsed.state) ?? 0) + 1);
      const fields = (detail["cloud"] as { aws?: object; azure?: object }).aws ?? (detail["cloud"] as { azure?: object }).azure;
      if (fields !== undefined && Object.keys(fields).length > 0) withFields += 1;
      const event: TriggerEvent = {
        kind: "http",
        tokenHint: ID,
        timestamp: new Date(0).toISOString(),
        sourceIp: "192.0.2.1",
        http: { method: "POST", host: BASE, path: `/${ID}/${provider}`, headers: {} },
        detail,
      };
      const r = reportedEventSchema.safeParse(event);
      if (!r.success) throw new Error(`${label}: reportedEventSchema ${r.error.message}`);
      const c = cloudEventDetailSchema.safeParse(detail["cloud"]);
      if (!c.success) throw new Error(`${label}: cloudEventDetailSchema ${c.error.message}`);
      if (c.data.provider !== provider) throw new Error(`${label}: provider ${c.data.provider}`);
      if (c.data.body !== "read" && (c.data.aws !== undefined || c.data.azure !== undefined)) throw new Error(`${label}: fields without a read body`);
    }
    // The mutated fixtures still give fields: the extractors are reached, not only the parser.
    expect(withFields, `seed ${SEED.toString(16)}`).toBeGreaterThan(500);
    // The inputs reach every state the parser can give.
    for (const st of ["read", "not_json", "too_large", "none"]) expect(states.get(st), `seed ${SEED.toString(16)}: state ${st}`).toBeGreaterThan(0);

    // A sample through the real server: never a throw, never an unanswered request.
    const s = await start();
    try {
      const sample = inputs.filter((_, i) => i % 60 === 0);
      for (let i = 0; i < sample.length; i++) {
        const a = await post(s.port, i % 2 ? `/${ID}/aws` : `/${ID}/azure/abc`, sample[i]!);
        expect([200, 413], `seed ${SEED.toString(16)} sample ${i}`).toContain(a.status);
      }
      await vi.waitFor(() => expect(s.events).toHaveLength(sample.length));
      s.events.forEach((e, i) => expectValid(e, `seed ${SEED.toString(16)} sample ${i}`));
    } finally {
      await s.close();
    }
    await settled();
  });
});

it("reserves per-source and global body capacity for cloud reports", async () => {
  const streams: Readable[] = [];
  function request() {
    const stream = new Readable({ read() {} });
    streams.push(stream);
    return Object.assign(stream, { method: "POST", headers: {} }) as unknown as http.IncomingMessage;
  }
  const held = [readCloudBody(request(), "source", "mcp"), readCloudBody(request(), "source", "mcp")];
  try {
    expect((await readCloudBody(request(), "source", "mcp")).refusal).toBe(503);
    held.push(readCloudBody(request(), "source"));
    for (let i = 0; i < 5; i++) held.push(readCloudBody(request(), String(i), "mcp"));
    expect(cloudBodiesInFlight()).toBe(8);
    expect((await readCloudBody(request(), "new", "mcp")).refusal).toBe(503);
    held.push(readCloudBody(request(), "new"));
    expect(cloudBodiesInFlight()).toBe(9);
  } finally {
    for (const stream of streams) stream.destroy();
    await Promise.all(held);
  }
  expect(cloudBodiesInFlight()).toBe(0);
});
