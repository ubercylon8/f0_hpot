# Durable Alert Delivery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** No trigger is lost between a sensor or the gateway and an operator's alert channel, and the console says so when a hop is broken.

**Architecture:** Every hop retries and ingest is idempotent. The agent spools events to disk, the gateway holds a bounded in-memory queue, and the API writes incident, throttle decision and deliveries in one SQLite transaction; an in-process worker then delivers with backoff. Throttle state moves into a table and reports what it suppressed as digests. Channel health is tracked separately from the operator's `enabled` switch.

**Tech Stack:** TypeScript (Fastify 5, Drizzle, better-sqlite3, zod, vitest), Go 1.26 (stdlib only), React 19 + Vite. No new dependencies in any package.

**Spec:** `docs/superpowers/specs/2026-12-10-durable-alert-delivery-design.md` — read it first. Section numbers below (§4.3 etc.) refer to it.

## Global Constraints

- Work on branch `feat/durable-alert-delivery`, not `master`. Conventional commits (`feat(api): …`, `feat(agent): …`).
- TypeScript is strict with `noUncheckedIndexedAccess`; handle `undefined` explicitly.
- A shape used by more than one app lives in `packages/shared` as a zod schema. After changing it run `pnpm --filter @f0/deception-shared build` before testing a dependent package.
- Migrations are additive, in `apps/api/src/db/index.ts` (`CREATE TABLE IF NOT EXISTS`, `addColumnIfMissing`), and mirrored in `apps/api/src/db/schema.ts`.
- Configuration is `F0_*` environment variables only. The task that adds one also adds its row to the env table in `AGENTS.md` and a commented line to `deploy/.env.example`. The agent takes none; its limits are Go constants.
- Gateway: no `exec`, no filesystem access, no database, a size cap on every input.
- No new npm or Go dependencies.
- New source files start with the header used in `scripts/dev/screenshots.mjs` (`Copyright 2026 The f0_hpot Authors` / `SPDX-License-Identifier: Apache-2.0`).
- A sender or gateway that sends no `eventId` must behave exactly as today.
- Values fixed by the spec, used verbatim: retry steps 5 s, 30 s, 2 min, 10 min, 30 min, 60 min, ±20 %; alert expiry 24 h; manual retry grants 1 h; digest windows 60 s, 5 min, 15 min, 60 min; quiet close 5 min; per-token ceiling 10/min; `failing` at 3 consecutive failures; system alerts once per hour per `(code, subject)`; backlog summary above 20; drain at most 5/s; `gateway_silent` after 120 s; gateway report every 30 s; gateway queue 10 000 entries, 16 MiB, 200 per token, 1 h per entry, 8 in flight, half reserved for confirmed ids; agent spool 10 000 files, 20 MiB, 7 days; agent bucket 600/min; event time accepted within `[received − 7 d, received + 5 min]`; retention 7 days for `sent`, 30 days for other terminal states.
- TS commands: `cd apps/api && npx vitest run src/<file>` (same for `apps/gateway`, `packages/shared`). Go: `cd agent && go test ./... && go vet ./... && gofmt -l .` (the last prints nothing).

## Review Focus

Conditions the spec implies but does not test. Each has a test in the task named.

1. **A receiver that accepts the connection and never answers.** One hung channel must not stall the others or the worker. → Task 5.
2. **A truncated or empty file in the agent spool** after a crash or a full disk. The sender must discard it and carry on, not block the queue behind it for seven days. → Task 16.
3. **A channel deleted, or a token hard-deleted, while its deliveries are pending or in flight.** No crash, no foreign-key error; an alert for a deleted token still goes out. → Task 7.
4. **A status code the outcome table does not list** (409, 405, 3xx). It must not wedge the head of a one-at-a-time queue. → Tasks 13 and 15.
5. **The proxy's address arriving as IPv4-mapped IPv6** (`::ffff:172.28.0.10`), which is how Node reports it on a dual-stack socket, and a malformed `X-Forwarded-For`. → Task 4.

## File Map

| File | Responsibility |
|---|---|
| `packages/shared/src/alert.ts` (new) | Alert payload, channel filter, health, pipeline status, gateway report, event id schemas |
| `apps/api/src/ingest/event-time.ts` (new) | Decide an incident's event time |
| `apps/api/src/rate-limit.ts` (new) | Trusted-proxy parsing; rate-limit principal for a request |
| `apps/api/src/alerts/backoff.ts` (new) | Retry delays; which failures block a channel's queue |
| `apps/api/src/alerts/outbox.ts` (new) | Insert alerts and deliveries; retention sweep |
| `apps/api/src/alerts/worker.ts` (new) | Delivery loop |
| `apps/api/src/alerts/throttle.ts` (new) | Persistent throttle windows and digests |
| `apps/api/src/alerts/routing.ts` (new) | Filter matching; which channels get an alert |
| `apps/api/src/alerts/health.ts` (new) | Channel health transitions, system alerts, backlog summary |
| `apps/api/src/alerts/render.ts` (new) | One-line text for digest and system alerts |
| `apps/api/src/alerts/pipeline.ts` (new) | What ingest calls; replaces `dispatcher.ts` |
| `apps/api/src/alerts/gateway-monitor.ts` (new) | Gateway silence and dropped-event detection |
| `apps/api/src/routes/pipeline.ts` (new) | Gateway status route, delivery list and retry routes |
| `apps/gateway/src/client-ip.ts` (new) | Source address behind a trusted proxy |
| `apps/gateway/src/forward-queue.ts` (new) | Bounded retrying queue to the API |
| `apps/gateway/src/status-beacon.ts` (new) | 30-second status report |
| `agent/internal/spool/spool.go` (new) | On-disk event spool and its sender |
| `scripts/e2e/pipeline.mjs` (new) | Self-contained outage tests |

Modified: `apps/api/src/{server.ts,auth.ts,db/index.ts,db/schema.ts,routes/tokens.ts,routes/alerts.ts,routes/status.ts,alerts/types.ts,alerts/webhook.ts,alerts/siem.ts,alerts/email.ts,alerts/syslog.ts}`, `apps/gateway/src/{server.ts,http.ts,artifacts.ts}`, `agent/{main.go,internal/api/client.go,internal/config/config.go}`, `apps/web/src/{api.ts,pages/channels.tsx,pages/incidents.tsx,pages/dashboard.tsx}`, `deploy/docker-compose.yml`. Deleted: `apps/api/src/alerts/dispatcher.ts` and its test (Task 7).

---

## Part 1 — Ingest contract (spec §4.1, §4.2)

### Task 1: Shared alert shapes

**Files:**
- Create: `packages/shared/src/alert.ts`
- Modify: `packages/shared/src/index.ts` (add `export * from "./alert.js";`)
- Test: `packages/shared/src/alert.test.ts`

**Interfaces:**
- Produces (each with its inferred type exported under the same name minus `Schema`, capitalised):
  - `eventIdSchema` — `z.string().regex(/^[a-z0-9]{16,64}$/)`
  - `alertKindSchema` — `"incident" | "digest" | "system"`
  - `systemAlertCodeSchema` — `"channel_failing" | "channel_recovered" | "alerts_expired" | "backlog_summary" | "gateway_silent" | "gateway_recovered" | "gateway_dropped"`
  - `deliveryStatusSchema` — `"pending" | "sending" | "sent" | "dead" | "cancelled" | "summarized"`
  - `alertChannelFilterSchema` — strict object `{ minSeverity?: IncidentSeverity; tokenTypes?: TokenType[] (max 32); tokenIds?: string[] (max 200, each ≤ 64); system?: boolean }`
  - `alertPayloadSchema` — `{ alertId: string; kind; tokenId: string; tokenType: string; severity; incidentId: string; seenAt: datetime; receivedAt: datetime; event: record<string, unknown>; digest?: { suppressedCount: int; firstAt: datetime; lastAt: datetime; sources?: { distinct: int; top: { ip: string; count: int }[] } }; system?: { code: SystemAlertCode; message: string; subject?: string } }`
  - `channelHealthSchema` — `{ state: "healthy" | "failing"; failingSince: string | null; lastSuccessAt: string | null; lastError: string | null; queued: int; nextAttemptAt: string | null }`
  - `gatewayStatusReportSchema` — `{ queued: int ≥ 0; oldestAgeSec: int ≥ 0; dropped: int ≥ 0; startedAt: datetime; version: string (≤ 64) }`
  - `pipelineStatusSchema` — `{ outbox: { pending: int; oldestPendingAgeSec: int | null; dead24h: int }; gateway: { state: "unknown" | "ok" | "silent"; lastSeenAt: string | null; queued: int; dropped: int } }`

- [ ] **Step 1: Write the failing tests** (`basePayload` is a valid `kind: "incident"` payload defined at the top of the file)

```ts
it("accepts a 32-char hex event id and rejects uppercase or short ones", () => {
  expect(eventIdSchema.safeParse("0123456789abcdef0123456789abcdef").success).toBe(true);
  expect(eventIdSchema.safeParse("ABCDEF0123456789").success).toBe(false);
  expect(eventIdSchema.safeParse("abc").success).toBe(false);
});
it("rejects unknown filter keys", () => {
  expect(alertChannelFilterSchema.safeParse({ minSeverity: "high" }).success).toBe(true);
  expect(alertChannelFilterSchema.safeParse({ severity: "high" }).success).toBe(false);
});
it("accepts an agent event in a payload", () => {
  // Agent events use kind "agent", which triggerEventSchema does not list.
  expect(alertPayloadSchema.safeParse({ ...basePayload, event: { kind: "agent", detail: { sensor: "ssh" } } }).success).toBe(true);
});
it("requires the legacy fields on every kind", () => {
  const { tokenId: _t, ...noToken } = { ...basePayload, kind: "system" as const };
  expect(alertPayloadSchema.safeParse(noToken).success).toBe(false);
});
```

- [ ] **Step 2: Run** `cd packages/shared && npx vitest run src/alert.test.ts` — FAIL, module not found.
- [ ] **Step 3: Implement the schemas listed under Produces.**
- [ ] **Step 4: Run the test** — PASS. Then `pnpm --filter @f0/deception-shared build`.
- [ ] **Step 5: Commit** `feat(shared): alert payload, channel filter and pipeline status schemas`

### Task 2: Event identity and event time

**Files:**
- Create: `apps/api/src/ingest/event-time.ts`
- Modify: `apps/api/src/db/schema.ts` (incidents: `eventId` → `event_id`, `receivedAt` → `received_at`), `apps/api/src/db/index.ts`, `apps/api/src/routes/tokens.ts` (ingest handler at `:553`, detail route at `:421`, list route at `:368`)
- Test: `apps/api/src/ingest.test.ts`

**Interfaces:**
- Consumes: `eventIdSchema` (Task 1).
- Produces: `resolveEventTime(raw: unknown, receivedAt: Date): string` (ISO string); constants `MAX_EVENT_AGE_MS = 7 * 86_400_000`, `MAX_EVENT_SKEW_MS = 300_000`. Ingest body field `eventId?`. Responses: `201 {id}` first time, `200 {id, duplicate: true}` on a repeat. Incident list and detail rows gain `receivedAt: string | null`.
- Migration: both columns via `addColumnIfMissing`, plus `CREATE UNIQUE INDEX IF NOT EXISTS incidents_event_idx ON incidents (token_id, event_id) WHERE event_id IS NOT NULL`.

Test helper for this and later API tests: build with `buildServer({ dbPath: ":memory:" })` in open mode as `alert-channel-edit.test.ts` does; create a `web_bug` token; post an agent-style event, which skips type rules:

```ts
const agentEvent = (tokenId: string, timestamp = new Date().toISOString(), ip = "203.0.113.9") =>
  ({ kind: "agent", tokenHint: tokenId, timestamp, sourceIp: ip, detail: { sensor: "ssh", source_ip: ip } });
```

- [ ] **Step 1: Write the failing tests**

```ts
it("a repeated eventId returns the first incident and records nothing new", async () => {
  const body = { tokenId, severity: "high", eventId: "a".repeat(32), event: agentEvent(tokenId) };
  const first = await post(body);  expect(first.statusCode).toBe(201);
  const again = await post(body);  expect(again.statusCode).toBe(200);
  expect(again.json()).toEqual({ id: first.json().id, duplicate: true });
  expect((await list()).length).toBe(1);
});
it("the same eventId on two tokens records two incidents", …);           // 201 and 201
it("rejects a malformed eventId", …);                                     // "ABC" → 400
it("without an eventId two identical posts record two incidents", …);     // today's behaviour
it("dates the incident at the event time and keeps the ingest time", async () => {
  const twoHoursAgo = new Date(Date.now() - 7_200_000).toISOString();
  const { id } = (await post({ tokenId, severity: "high", event: agentEvent(tokenId, twoHoursAgo) })).json();
  const row = (await get(id)).json();
  expect(row.seenAt).toBe(twoHoursAgo);
  expect(Date.now() - Date.parse(row.receivedAt)).toBeLessThan(5_000);
});
it("an event stamped an hour ahead is recorded, dated at ingest", …);     // 201; seenAt ≈ now
it("an event stamped eight days ago is recorded, dated at ingest", …);    // 201; seenAt ≈ now
describe("resolveEventTime", () => {
  const now = new Date("2026-12-10T12:00:00.000Z");
  it("falls back for junk", () => expect(resolveEventTime("nope", now)).toBe(now.toISOString()));
  it("accepts the 7-day and 5-minute edges", …);  // exactly −7 d and +5 min are accepted; 1 ms beyond is not
});
```

- [ ] **Step 2: Run** `cd apps/api && npx vitest run src/ingest.test.ts` — FAIL.
- [ ] **Step 3: Implement.** Look up `(token_id, event_id)` before inserting; also catch the unique-index violation and answer as a duplicate, since two retries can race.
- [ ] **Step 4: Run the test** — PASS. Run `npx vitest run` in `apps/api` — all pass.
- [ ] **Step 5: Commit** `feat(api): idempotent incident ingest and event-time dating`

### Task 3: Trusted proxy and per-principal rate limits (API)

**Files:**
- Create: `apps/api/src/rate-limit.ts`
- Modify: `apps/api/src/server.ts:22-29`, `apps/api/src/auth.ts` (export `isValidAgentCredential`), `deploy/docker-compose.yml`, `deploy/.env.example`, `AGENTS.md`
- Test: `apps/api/src/rate-limit.test.ts`

**Interfaces:**
- Produces:
  - `parseTrustedProxies(raw: string | undefined): string[] | false` — trimmed non-empty entries, or `false` when there are none.
  - `incidentPrincipal(request: FastifyRequest, db: Db, ctx: AuthContext): string` — for `POST /api/v1/incidents` only: `"gateway"` when the bearer equals the internal secret (timing-safe), `"agent:<id>"` when `x-agent-id` and the bearer are a valid agent credential, otherwise `request.ip`. For every other route, `request.ip`.
  - `AGENT_INCIDENT_LIMIT = 600`.
- `server.ts`: `Fastify({ trustProxy: parseTrustedProxies(process.env.F0_TRUSTED_PROXIES), … })`; the rate-limit plugin gets `keyGenerator: incidentPrincipal`, `allowList: (_req, key) => key === "gateway"`, `max: (_req, key) => key.startsWith("agent:") ? AGENT_INCIDENT_LIMIT : 300`. The principal is computed inside `keyGenerator`, so it does not depend on hook order.
- `deploy/docker-compose.yml`: give the default network a subnet `${F0_COMPOSE_SUBNET:-172.28.0.0/24}`, the `console` (Caddy) service the fixed address `${F0_PROXY_IP:-172.28.0.10}`, and set `F0_TRUSTED_PROXIES: ${F0_PROXY_IP:-172.28.0.10}` on `api` and `gateway`. It names that one address, never the subnet (§4.2).

- [ ] **Step 1: Write the failing tests** (use `app.inject`'s `remoteAddress` option)

```ts
it("parses a proxy list", () => {
  expect(parseTrustedProxies(" 10.0.0.5, 10.0.0.6 ")).toEqual(["10.0.0.5", "10.0.0.6"]);
  expect(parseTrustedProxies(undefined)).toBe(false);
  expect(parseTrustedProxies(" , ")).toBe(false);
});
it("never rate-limits the gateway", …);  // F0_INTERNAL_SECRET set; 400 posts with it → no 429 (all 404: unknown token)
it("gives each agent its own bucket of 600", …);
// enroll one agent; 600 incident posts are not 429; the 601st is 429 with a retry-after header;
// GET /api/v1/status with the admin token from the same remoteAddress is still 200.
it("a forged x-agent-id does not get an agent bucket", …);   // bad key → keyed by IP: 301st post is 429
it("buckets clients behind a trusted proxy separately", …);
// F0_TRUSTED_PROXIES=127.0.0.1; 300 requests with x-forwarded-for 198.51.100.1, then one with
// 198.51.100.2 → not 429.
it("ignores x-forwarded-for when no proxy is trusted", …);   // same two addresses share one bucket
```

- [ ] **Step 2: Run** `npx vitest run src/rate-limit.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — PASS; full `apps/api` suite passes. `docker compose -f deploy/docker-compose.yml config` succeeds with `deploy/local-demo.env`.
- [ ] **Step 5: Commit** `feat(api): per-principal incident limits and trusted-proxy client address`

### Task 4: Client address at the gateway

**Files:**
- Create: `apps/gateway/src/client-ip.ts`
- Modify: `apps/gateway/src/http.ts:41`, `apps/gateway/src/artifacts.ts:148`, `apps/gateway/src/server.ts`
- Test: `apps/gateway/src/client-ip.test.ts`

**Interfaces:**
- Produces:
  - `parseTrustedProxies(raw: string | undefined): net.BlockList` — entries are an address or a CIDR; invalid entries are skipped with one `console.error`.
  - `clientIp(peer: string | undefined, xff: string | string[] | undefined, trusted: net.BlockList): string` — strips a leading `::ffff:` from `peer` and from each entry. If `peer` is not trusted, returns `peer` (or `"0.0.0.0"` when undefined). Otherwise walks `xff` from the right: skips trusted entries; returns the first other entry if `net.isIP` accepts it; if that entry is not an address, or none is left, returns `peer`.
- `HttpServerOptions` and `artifactResponder`'s options each gain `trustedProxies: net.BlockList`. `http.ts`'s header comment "no proxy trust" becomes "trusts only `F0_TRUSTED_PROXIES`".

- [ ] **Step 1: Write the failing tests**

```ts
const trusted = parseTrustedProxies("172.28.0.10");
it("ignores the header from an untrusted peer", () =>
  expect(clientIp("198.51.100.4", "203.0.113.7", trusted)).toBe("198.51.100.4"));
it("takes the address the proxy saw", () =>
  expect(clientIp("172.28.0.10", "203.0.113.7", trusted)).toBe("203.0.113.7"));
it("takes the right-most untrusted entry, not a client-supplied one", () =>
  expect(clientIp("172.28.0.10", "1.2.3.4, 203.0.113.7", trusted)).toBe("203.0.113.7"));
it("recognises the proxy as IPv4-mapped IPv6", () =>
  expect(clientIp("::ffff:172.28.0.10", "203.0.113.7", trusted)).toBe("203.0.113.7"));
it("falls back to the peer on a malformed header", () => {
  expect(clientIp("172.28.0.10", "unknown", trusted)).toBe("172.28.0.10");
  expect(clientIp("172.28.0.10", "", trusted)).toBe("172.28.0.10");
  expect(clientIp("172.28.0.10", undefined, trusted)).toBe("172.28.0.10");
});
it("with nothing trusted behaves as before", () =>
  expect(clientIp("172.28.0.10", "203.0.113.7", parseTrustedProxies(undefined))).toBe("172.28.0.10"));
it("an HTTP event carries the forwarded address", …);
// startHttpServer on port 0 with trustedProxies containing 127.0.0.1; request with
// x-forwarded-for: 203.0.113.7 → onEvent's event.sourceIp === "203.0.113.7".
```

- [ ] **Step 2: Run** `cd apps/gateway && npx vitest run src/client-ip.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — PASS; `npx vitest run` in `apps/gateway` passes.
- [ ] **Step 5: Commit** `fix(gateway): record the real client address behind the TLS proxy`

---

## Part 2 — Outbox, throttle, pipeline (spec §4.3–§4.5)

### Task 5: Outbox tables and delivery worker

**Files:**
- Create: `apps/api/src/alerts/backoff.ts`, `apps/api/src/alerts/outbox.ts`, `apps/api/src/alerts/worker.ts`
- Modify: `apps/api/src/db/schema.ts`, `apps/api/src/db/index.ts`, `apps/api/src/alerts/types.ts`, `apps/api/src/alerts/webhook.ts`, `apps/api/src/alerts/siem.ts`
- Test: `apps/api/src/alerts/worker.test.ts`

**Interfaces:**
- Tables:
  - `alerts(id PK, kind, incident_id, token_id, severity, payload JSON, created_at)` — no foreign keys.
  - `alert_deliveries(id PK, alert_id → alerts ON DELETE CASCADE, channel_id → alert_channels ON DELETE CASCADE, status, attempts INT DEFAULT 0, blocking INT DEFAULT 0, next_attempt_at, expires_at, last_error, summary_delivery_id, created_at, updated_at, sent_at)`; indexes on `(status, next_attempt_at)` and `(channel_id, created_at)`.
  - `pipeline_state(key PK, value JSON, updated_at)`.
- `types.ts`: `class SendError extends Error { constructor(message: string, readonly status?: number) }`. `AlertPayload` becomes the shared type with `event` narrowed to `TriggerEvent`, as senders read it today. The webhook, Elasticsearch and Loki senders throw `SendError` with the response status.
- `backoff.ts`:
  - `RETRY_STEPS_MS = [5_000, 30_000, 120_000, 600_000, 1_800_000, 3_600_000]`
  - `retryDelayMs(failures: number, rand: () => number = Math.random): number` — step `min(failures, 6) − 1`, multiplied by `0.8 + 0.4 * rand()`.
  - `blocksQueue(err: unknown): boolean` — `false` only for a `SendError` whose status is 400–499 and not 408 or 429.
- `outbox.ts`:
  - `enqueueAlert(tx: Db, alert: { kind: AlertKind; incidentId?: string; tokenId?: string; severity: string; payload: Omit<AlertPayload, "alertId"> }, channelIds: string[], now: Date, maxAgeHours: number): string | null` — returns the alert id, or `null` and writes nothing when `channelIds` is empty. Ids: `newId("alr")`, `newId("dlv")`.
  - `sweepRetention(db: Db, now: Date): void` — removes `sent` deliveries older than 7 days, other terminal ones older than 30, then alerts with no deliveries.
- `worker.ts`:
  - `SEND_TIMEOUT_MS = 15_000`.
  - `interface WorkerOpts { senders: Record<string, AlertSender>; now?: () => number; rand?: () => number; onResult?: (channelId: string, ok: boolean, error?: string) => void; onTick?: (now: number) => void; onDelivered?: (deliveryId: string) => void; onDead?: (deliveryIds: string[]) => void }`
  - `class DeliveryWorker { constructor(db: Db, opts: WorkerOpts); setHooks(h: Partial<Pick<WorkerOpts, "onResult" | "onTick" | "onDelivered" | "onDead">>): void; recover(): void; tick(): Promise<boolean>; start(): void; nudge(): void; stop(): Promise<void> }` — `setHooks` exists because the objects the hooks call are built after the worker.
  - `tick()` in order: call `onTick`; mark `pending` rows past `expires_at` as `dead` (then `onDead`); run `sweepRetention` if 24 h have passed since `pipeline_state["sweep:last"]`; then for each enabled channel, concurrently, attempt at most one delivery. Returns whether anything was attempted.
  - Choosing a channel's delivery: if its oldest `pending` row with `blocking = 1` exists, attempt that row when due and nothing otherwise. If none is blocking, attempt the oldest due `pending` row.
  - `attempts` counts every send, the successful one included. On success: `attempts + 1`, `sent`, `sent_at`, channel `failure_count = 0`. On failure: `attempts + 1`, `last_error` (≤ 500 chars), `blocking = blocksQueue(err) ? 1 : 0`, `next_attempt_at = now + retryDelayMs(attempts)`, channel `failure_count + 1`. The worker owns `failure_count`; `onResult` fires after it is written. A send that outlives `SEND_TIMEOUT_MS` counts as a blocking failure.
  - `recover()`: `sending` → `pending`. `start()`: `recover()`, then loop — 200 ms after a tick that attempted something, 2 s otherwise. `nudge()` wakes it. `stop()` waits for the tick in flight.

- [ ] **Step 1: Write the failing tests** (in-memory DB via `createDb(":memory:")` + `migrate`; a fixed clock; recording senders)

```ts
it("delivers a pending delivery and marks it sent", …);               // sender called once; status sent; attempts 1; sent_at set
it("schedules the first retry 5 s out", …);                           // rand → 0.5; next_attempt_at === now + 5_000; attempts 1
it("walks the retry table", () =>
  expect([1,2,3,4,5,6,7].map((n) => retryDelayMs(n, () => 0.5)))
    .toEqual([5_000, 30_000, 120_000, 600_000, 1_800_000, 3_600_000, 3_600_000]));
it("jitters within ±20 %", () => {
  expect(retryDelayMs(1, () => 0)).toBe(4_000);
  expect(retryDelayMs(1, () => 1)).toBe(6_000);
});
it("classifies failures", () => {
  for (const s of [500, 503, 408, 429]) expect(blocksQueue(new SendError("x", s))).toBe(true);
  for (const s of [400, 401, 404, 422]) expect(blocksQueue(new SendError("x", s))).toBe(false);
  expect(blocksQueue(new TypeError("fetch failed"))).toBe(true);
});
it("an endpoint-down failure holds back later deliveries on that channel", …);
// two deliveries; sender throws SendError("x", 503); two ticks → second row still attempts 0.
it("a 4xx failure does not hold back later deliveries", …);
// first throws SendError("x", 400); next tick delivers the second; first stays pending with attempts 1.
it("one failing channel does not delay another", …);
it("a receiver that never answers does not stall other channels", async () => {
  // channel A's sender returns a promise that never settles; B's resolves.
  vi.useFakeTimers();
  const done = worker.tick();
  await vi.advanceTimersByTimeAsync(SEND_TIMEOUT_MS + 1);
  await done;
  expect(status(deliveryB)).toBe("sent");
  expect(row(deliveryA)).toMatchObject({ status: "pending", attempts: 1, blocking: 1 });
});
it("recover() returns interrupted sends to pending", …);
it("a delivery past expires_at dies without a send", …);              // status dead; onDead called with its id
it("skips a disabled channel's deliveries", …);
it("enqueueAlert writes nothing when no channel is given", …);        // returns null; alerts table empty
it("sweepRetention keeps a 6-day-old sent row and removes an 8-day-old one", …);
it("sweepRetention removes an alert left with no deliveries", …);
```

- [ ] **Step 2: Run** `npx vitest run src/alerts/worker.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — PASS. Nothing calls the worker yet; the full suite still passes.
- [ ] **Step 5: Commit** `feat(api): alert outbox tables and delivery worker`

### Task 6: Persistent throttle and digests

**Files:**
- Create: `apps/api/src/alerts/throttle.ts`
- Modify: `apps/api/src/db/schema.ts`, `apps/api/src/db/index.ts`
- Test: `apps/api/src/alerts/throttle.test.ts`

**Interfaces:**
- Table `alert_throttle(token_id, source_ip, PRIMARY KEY (token_id, source_ip), window_start INT, window_len_s INT, alerted INT, suppressed INT, max_severity_alerted, max_severity_suppressed, first_suppressed_at, last_hit_at INT, last_incident_id, sources JSON)`. `source_ip` is `"-"` for an absent source and `"*"` for the token-level row.
- Produces:
  - `WINDOW_STEPS_S = [60, 300, 900, 3600]`, `QUIET_CLOSE_S = 300`, `MAX_TRACKED_SOURCES = 200`.
  - `interface Hit { tokenId: string; sourceIp: string | null; severity: IncidentSeverity; incidentId: string; now: number }`
  - `interface DigestSpec { tokenId: string; sourceIp: string | null; suppressedCount: number; firstAt: string; lastAt: string; lastIncidentId: string; severity: IncidentSeverity; sources?: { distinct: number; top: { ip: string; count: number }[] } }` — `sourceIp: null` with `sources` set marks a token-level digest.
  - `class ThrottleStore { constructor(opts: { maxPerMinute: number; maxPerTokenPerMinute: number }); decide(tx: Db, hit: Hit): { alert: boolean }; closeDue(tx: Db, now: number): DigestSpec[] }`
- `decide`, in this order (§4.4):
  1. Per-source verdict: alert when the key has no row, or is in its first (60 s) window with `alerted < maxPerMinute`, or the hit is more severe than `max_severity_alerted`. Otherwise suppress on the source row.
  2. A hit that would alert is then checked against the token row: fewer than `maxPerTokenPerMinute` alerts in the last 60 s → alert. At the ceiling → suppress on the token row, recording the address in `sources` (exact up to `MAX_TRACKED_SOURCES`, a lower bound beyond), unless it is more severe than the token row's `max_severity_alerted`, in which case alert.
  3. A hit suppressed at the ceiling creates no per-source row.
  4. The token row follows the same window rules as a source row: created by the token's first alert, deleted when a window closes with nothing suppressed, and once it has suppressed anything it moves to the longer windows, in which every hit reaching step 2 is suppressed unless more severe.
- `closeDue`: a row closes when `now ≥ window_start + window_len_s`, or when it has suppressed hits and `now ≥ last_hit_at + QUIET_CLOSE_S`. With suppressed hits it yields a `DigestSpec`, zeroes `suppressed`, and reopens at `now` with the next length in `WINDOW_STEPS_S` (staying at 3600). Without, the row is deleted. `top` holds at most five sources.

- [ ] **Step 1: Write the failing tests** (`t` is seconds from a fixed origin; `hit(t, ip?, severity?)` calls `decide`)

```ts
it("alerts once, then suppresses within the minute", …);             // true, false, false
it("honours maxPerMinute 2 in the first window", …);                 // true, true, false
it("different sources and tokens are independent", …);
it("escalates the window 60 → 300 → 900 → 3600 → 3600", …);
// keep hitting once every 30 s; closeDue yields digests at t=60, 360, 1260, 4860, 8460.
it("suppresses every hit in a later window", …);                     // at t=61, alert === false
it("closes five minutes after the source goes quiet", …);
// reach the 3600 s window at t=1260; last hit at t=1300; closeDue(1599) → []; closeDue(1600) → one digest.
it("forgets a key whose window closed with nothing suppressed", …);  // hit(0); closeDue(61) → []; hit(62).alert === true
it("alerts at once on a more severe hit, then suppresses that severity", …);
// hit(0,"a","medium") true; hit(5,"a","high") true; hit(6,"a","high") false
it("treats an absent source as one key", …);                         // sourceIp null twice → true, false
it("caps one token at the per-token ceiling across sources", …);
// maxPerTokenPerMinute 10; 12 distinct addresses in 30 s → 10 true, 2 false;
// row count for the token is 11 (10 sources + "*"); closeDue(61) yields one digest with
// sourceIp null, suppressedCount 2, sources.distinct 2.
it("escalates above the ceiling", …);                                // 10 medium alerts, then a high from a new address → true
it("lists at most five top sources", …);
it("counts add up over a sustained run", () => {
  // One address hits every 4 s from t=0 to t=1800 inclusive (451 hits). Each second from 0 to 2101:
  // closeDue first, then that second's hit if there is one.
  expect(alerts).toBe(1);
  expect(alerts + digests.reduce((n, d) => n + d.suppressedCount, 0)).toBe(451);
  expect(digestTimes).toEqual([60, 360, 1260, 2100]);   // the last is the quiet close: 1800 + 300
});
```

- [ ] **Step 2: Run** `npx vitest run src/alerts/throttle.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — PASS.
- [ ] **Step 5: Commit** `feat(api): persistent alert throttle with escalating digests`

### Task 7: Wire the pipeline into ingest

**Files:**
- Create: `apps/api/src/alerts/pipeline.ts`, `apps/api/src/alerts/senders.ts` (the `senders` registry moved out of `dispatcher.ts`), `apps/api/src/alerts/senders.test.ts` (the "senders registry" tests moved from `dispatcher.test.ts`)
- Delete: `apps/api/src/alerts/dispatcher.ts`, `apps/api/src/alerts/dispatcher.test.ts`
- Modify: `apps/api/src/server.ts`, `apps/api/src/routes/tokens.ts:553-627`, `apps/api/src/routes/alerts.ts`, `apps/api/src/db/schema.ts` + `db/index.ts` (incidents `throttled` boolean, default false), `AGENTS.md`, `deploy/.env.example`, `CLAUDE.md:44`
- Test: `apps/api/src/alert-pipeline.test.ts`

**Interfaces:**
- Consumes: `enqueueAlert`, `DeliveryWorker` (Task 5); `ThrottleStore`, `DigestSpec` (Task 6).
- Produces:
  - `class AlertPipeline { constructor(db: Db, worker: DeliveryWorker, throttle: ThrottleStore, opts: { maxAgeHours: number; now?: () => number }); recordIncident(tx: Db, inc: { incidentId: string; tokenId: string; tokenType: string; severity: IncidentSeverity; sourceIp: string | null; seenAt: string; receivedAt: string; event: Record<string, unknown> }): { throttled: boolean }; sweep(now: number): void; afterCommit(): void; testChannel(channelId: string): Promise<void> }`
  - `recordIncident` calls `throttle.decide`; when it alerts, enqueues a `kind: "incident"` alert to every enabled channel. `sweep` runs `throttle.closeDue` in a transaction and enqueues one `kind: "digest"` alert per spec; the worker's `onTick` calls it. In a digest payload the legacy fields describe `lastIncidentId` (its event, token type, `seenAt`); if that incident is gone the event is `{}`.
  - `buildServer(opts: { dbPath?: string; senders?: Record<string, AlertSender>; now?: () => number })` returns `{ app, db, worker, pipeline }`. The worker is started only in the `process.argv[1]` block; an `onClose` hook calls `worker.stop()`. Tests call `worker.tick()` themselves.
  - New env: `F0_ALERT_MAX_AGE_HOURS` (24), `F0_MAX_ALERTS_PER_TOKEN_PER_MINUTE` (10).
- The ingest handler becomes one `db.transaction`: generate the incident id, call `recordIncident`, insert the incident with the `throttled` it returned. `pipeline.afterCommit()` runs after the transaction returns. (Alerts hold no foreign key to incidents, so this order is safe.) Duplicates (Task 2) return before the transaction.
- `registerTokenRoutes` and `registerAlertRoutes` take the `AlertPipeline` where they took the dispatcher. `PATCH … enabled: false` also sets that channel's `pending` deliveries to `cancelled`.

- [ ] **Step 1: Write the failing tests**

```ts
it("an incident creates one delivery per enabled channel and the worker sends them", …);
// two webhook channels; one post; alerts 1 row kind "incident"; deliveries 2; after tick both senders
// called once with payload.kind === "incident", payload.alertId set, payload.receivedAt set.
it("a throttled hit creates no alert and marks the incident", …);     // second post: alerts still 1; incident.throttled true
it("a suppressed hit is reported by a digest", …);
// clock +61 s; tick → payload.kind "digest", digest.suppressedCount 1, incidentId = the suppressed incident,
// tokenId/tokenType/event present.
it("survives a crash between commit and send", async () => {
  // file DB in a temp dir; post; do not tick; app.close(); buildServer on the same file with a recording
  // sender; worker.recover(); await worker.tick(); → sender called exactly once.
});
it("with no channel records the incident and no alert", …);
it("a duplicate eventId creates no second alert", …);
it("an alert outlives a hard-deleted token", …);
// post; DELETE /api/v1/tokens/:id?hard=true; tick → sender still called once.
it("deleting a channel mid-queue leaves the worker healthy", …);
// two pending deliveries; DELETE the channel; tick resolves; alert_deliveries has no row for it.
it("disabling a channel cancels its pending deliveries", …);
it("the channel test button still sends synchronously and writes no delivery", …);
```

- [ ] **Step 2: Run** `npx vitest run src/alert-pipeline.test.ts` — FAIL.
- [ ] **Step 3: Implement.** Update `CLAUDE.md:44` and `ARCHITECTURE.md`'s trigger flow in the same commit: alerting is now "outbox with retries; throttled hits are reported as digests".
- [ ] **Step 4: Run** the full `apps/api` suite and `pnpm typecheck` — PASS.
- [ ] **Step 5: Commit** `feat(api): transactional alert outbox replaces fire-and-forget dispatch`

### Task 8: Channel health, system alerts and recovery

**Files:**
- Create: `apps/api/src/alerts/health.ts`
- Modify: `apps/api/src/alerts/pipeline.ts`, `apps/api/src/alerts/worker.ts` (wire hooks), `apps/api/src/server.ts`, `apps/api/src/db/schema.ts` + `db/index.ts` (alert_channels: `failing_since`, `last_success_at`, `last_error`, `legacy_breaker_disabled`), `apps/api/src/routes/alerts.ts`
- Test: `apps/api/src/alert-health.test.ts`

**Interfaces:**
- Consumes: worker hooks `onResult`, `onDelivered`, `onDead` (Task 5); `enqueueAlert`.
- Produces:
  - `FAILING_THRESHOLD = 3`, `SYSTEM_ALERT_INTERVAL_MS = 3_600_000`, `BACKLOG_SUMMARY_THRESHOLD = 20`.
  - `raiseSystemAlert(tx: Db, a: { code: SystemAlertCode; subject: string; message: string; severity: IncidentSeverity; excludeChannelId?: string; onlyChannelId?: string }, now: Date, maxAgeHours: number): string | null` — returns the alert id, or `null` when limited or no channel qualifies. Hourly limit per `(code, subject)` via `pipeline_state["system:<code>:<subject>"]`. With `onlyChannelId` the alert goes to that channel alone and skips the limit (the `backlog_summary` exemption, §4.3). Payload legacy fields: `tokenId: "system"`, `tokenType: "system"`, `incidentId` = the alert id, `event` in the shape `testChannel` sends today.
  - `class ChannelHealth { constructor(db: Db, opts: { maxAgeHours: number; now?: () => number }); onResult(channelId: string, ok: boolean, error?: string): void; onDelivered(deliveryId: string): void; onDead(deliveryIds: string[]): void }`
  - `markLegacyBreakerDisabled(client: Database.Database): void` — sets `legacy_breaker_disabled = 1` where `enabled = 0 AND failure_count >= 5`. `migrate` calls it only in the run that adds the column (`addColumnIfMissing` must return whether it added).
- Behaviour:
  - Failure reaching `FAILING_THRESHOLD`: set `failing_since`; raise `channel_failing` (high), subject the channel id, excluding that channel. Message: `Alert channel "<kind>" is failing: <error>. <n> alert(s) queued.` (Task 10 swaps `<kind>` for the label.)
  - Success while failing: clear `failing_since`; set `last_success_at`. If more than `BACKLOG_SUMMARY_THRESHOLD` deliveries are pending for it, raise `backlog_summary` with `onlyChannelId`, and park the backlog: set each row's `summary_delivery_id` to the summary's delivery id and `next_attempt_at` to its `expires_at`. Then raise `channel_recovered` (low), excluding that channel.
  - `onDelivered(summaryDeliveryId)`: its dependants become `summarized`. `onDead` containing a summary: its dependants become due now with `summary_delivery_id` cleared.
  - `onDead` with other rows: raise `alerts_expired` (high), subject `"outbox"`, message `<n> alert(s) expired undelivered.`
  - Every success sets `last_success_at`; every failure sets `last_error`.
  - Enabling a channel clears `legacy_breaker_disabled`.

- [ ] **Step 1: Write the failing tests** (channels A and B; A's sender fails on demand)

```ts
it("three failures mark the channel failing and tell the other channel", …);
// A.failure_count 3, failing_since set, enabled still true; B has one system delivery with
// payload.system.code "channel_failing", subject A.id; A has none.
it("does not repeat channel_failing within the hour when the channel flaps", …);
it("a success clears failing and sends channel_recovered", …);        // failure_count 0; failing_since null; B gets code "channel_recovered", severity low
it("more than 20 queued alerts collapse into one summary", …);
// 25 pending on failing A; A recovers → A's sender is next called once, with system.code
// "backlog_summary"; then all 25 rows are "summarized" and never sent.
it("20 queued alerts drain one by one", …);                           // no backlog_summary; 20 sends
it("a summary that dies releases its backlog", …);                    // rows pending again, summary_delivery_id null
it("expired deliveries raise alerts_expired", …);
it("backlog_summary ignores the hourly limit", …);                    // two recoveries in one hour → two summaries
it("marks only breaker-disabled rows", …);
// rows (enabled 0, fc 5), (enabled 0, fc 0), (enabled 1, fc 5) → only the first is marked.
it("enabling a channel clears the legacy mark", …);
```

- [ ] **Step 2: Run** `npx vitest run src/alert-health.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full `apps/api` suite — PASS.
- [ ] **Step 5: Commit** `feat(api): channel health, system alerts and backlog summary`

### Task 9: Sender text for digest and system alerts

**Files:**
- Create: `apps/api/src/alerts/render.ts`
- Modify: `apps/api/src/alerts/email.ts`, `syslog.ts`, `siem.ts`
- Test: `apps/api/src/alerts/render.test.ts`

**Interfaces:**
- Produces: `summaryLine(alert: AlertPayload): string | null` — `null` for `kind: "incident"`, so each sender keeps today's wording for incidents byte for byte.
  - Digest, one source: `<n> more hit(s) on <tokenType> (<tokenId>) from <ip> between <firstAt> and <lastAt>`
  - Digest, token level: `<n> more hit(s) on <tokenType> (<tokenId>) from <distinct> source(s) between <firstAt> and <lastAt>; top: <ip> ×<count>, …`
  - System: `[pipeline] <system.message>`
- Email: when `summaryLine` is non-null it is the subject (after the prefix) and the first line of the body. Syslog and Loki: it replaces the message text. Elasticsearch: the document gains `kind`, `alert_id`, and `digest` or `system` when present. Webhook: unchanged, it already posts the whole payload.

- [ ] **Step 1: Write the failing tests**

```ts
it("returns null for an incident", …);
it("renders a single-source digest", () =>
  expect(summaryLine(digest)).toBe(
    "37 more hit(s) on web_bug (abc234def567) from 203.0.113.9 between 2026-12-10T12:00:00.000Z and 2026-12-10T12:04:59.000Z"));
it("renders a token-level digest with its top sources", …);
it("renders a system alert", () => expect(summaryLine(system)).toBe("[pipeline] Alert channel \"webhook\" is failing: webhook responded 503. 3 alert(s) queued."));
it("the Elasticsearch document carries kind and alert_id", …);        // capture fetch body via vi.stubGlobal("fetch", …)
it("an incident email is unchanged", …);                              // renderText(incident) equals a fixture of today's output
```

- [ ] **Step 2: Run** `npx vitest run src/alerts/render.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — PASS.
- [ ] **Step 5: Commit** `feat(api): render digest and system alerts in every sender`

---

## Part 3 — Routing and console (spec §4.6, §4.9, §4.10)

### Task 10: Channel label, filter and delivery mode

**Files:**
- Create: `apps/api/src/alerts/routing.ts`
- Modify: `apps/api/src/db/schema.ts` + `db/index.ts` (alert_channels: `label`, `filter` JSON, `throttle` boolean default true), `apps/api/src/routes/alerts.ts`, `apps/api/src/alerts/pipeline.ts`, `apps/api/src/alerts/health.ts`, `scripts/e2e/seed.mjs` and any script or MCP call that creates a channel
- Test: `apps/api/src/alerts/routing.test.ts`, `apps/api/src/alert-routing.test.ts`

**Interfaces:**
- Consumes: `alertChannelFilterSchema` (Task 1).
- Produces:
  - `matchesFilter(filter: AlertChannelFilter | null, a: { kind: AlertKind; severity: IncidentSeverity; tokenType?: string; tokenId?: string }): boolean` — for `system`, true unless `filter.system === false`; for the other kinds, `minSeverity`, `tokenTypes` and `tokenIds` combined with AND.
  - `channelsFor(tx: Db, a: { kind: AlertKind; severity: IncidentSeverity; tokenType?: string; tokenId?: string }, opts: { throttleAllowed: boolean; excludeChannelId?: string }): string[]` — enabled channels that match. For `incident`: a `throttle = false` channel always, a `throttle = true` channel only when `throttleAllowed`. For `digest`: `throttle = true` channels only.
  - `backfillLabels(client: Database.Database): void` — a channel with a null label gets `<kind> <n>`, `n` counting from 1 by `created_at` within its kind.
- `pipeline.recordIncident` calls `throttle.decide` once and passes its verdict as `throttleAllowed`; an incident is `throttled` when the verdict is suppress. `raiseSystemAlert` and the backlog rule use `channelsFor` and the channel's `throttle` (a `throttle = false` channel never gets a `backlog_summary`).
- Routes: `POST /api/v1/alert-channels` requires `label` (1–80 chars) and accepts `filter`, `throttle`; `PATCH` accepts all three; `GET` returns them. System alert messages now name the channel by label.

- [ ] **Step 1: Write the failing tests**

```ts
describe("matchesFilter", () => {
  it("null matches everything", …);
  it("minSeverity high rejects medium and accepts high", …);
  it("tokenTypes and tokenIds combine with AND", …);
  it("matches a digest on its severity", …);
  it("a system alert ignores minSeverity and tokenTypes", () =>
    expect(matchesFilter({ minSeverity: "high", tokenTypes: ["dns"] }, { kind: "system", severity: "low" })).toBe(true));
  it("system: false turns system alerts off", …);
});
it("routes by severity and delivery mode", async () => {
  // A: { minSeverity: "high" }, throttle true.  B: throttle false.
  // one medium hit → deliveries: A 0, B 1.
  // three high hits from one source → A 1, B 3 more.
  // clock +61 s, tick → the digest goes to A only.
});
it("an every-incident channel never receives a backlog summary", …);
it("POST without a label is 400; an unknown filter key is 400", …);
it("backfills labels per kind in creation order", …);                 // webhook 1, webhook 2, email 1
```

- [ ] **Step 2: Run** `npx vitest run src/alerts/routing.test.ts src/alert-routing.test.ts` — FAIL.
- [ ] **Step 3: Implement.** Earlier tests that create channels now need a `label`; update them.
- [ ] **Step 4: Run** the full `apps/api` suite — PASS.
- [ ] **Step 5: Commit** `feat(api): per-channel label, filter and every-incident mode`

### Task 11: API surface for delivery state

**Files:**
- Create: `apps/api/src/routes/pipeline.ts`
- Modify: `apps/api/src/routes/alerts.ts` (list adds `health`), `apps/api/src/routes/tokens.ts:421` (detail), `apps/api/src/routes/status.ts`, `apps/api/src/server.ts`
- Test: `apps/api/src/alert-surface.test.ts`

**Interfaces:**
- Consumes: `channelHealthSchema`, `pipelineStatusSchema` (Task 1).
- Produces:
  - `registerPipelineRoutes(app: FastifyInstance, db: Db, deps: { worker: DeliveryWorker; now?: () => number }): void`
  - `GET /api/v1/alert-channels` rows gain `health: ChannelHealth` and `legacyBreakerDisabled: boolean`. `state` is `failing` when `failure_count ≥ 3`; `queued` counts `pending`; `nextAttemptAt` is the earliest among them.
  - `GET /api/v1/alert-channels/:id/deliveries?limit=` (1–200, default 50), newest first: `{ id, alertId, kind, severity, status, attempts, lastError, createdAt, sentAt, nextAttemptAt }[]`.
  - `POST /api/v1/alert-deliveries/:id/retry` — for `pending` or `dead`: `status = pending`, `blocking = 0`, `next_attempt_at = now`, `expires_at = now + 1 h`, then `worker.nudge()`; `200 {ok: true}`. Any other status: `409`. Unknown id: `404`.
  - `GET /api/v1/incidents/:id` gains `throttled: boolean` and `alerts: { channelId, channelLabel, channelKind, kind, status, attempts, sentAt, lastError, nextAttemptAt }[]`.
  - `GET /api/v1/status` gains `pipeline: PipelineStatus`. Until Task 14 the gateway part is `{ state: "unknown", lastSeenAt: null, queued: 0, dropped: 0 }`. `StatusDeps` gains `pipeline: () => PipelineStatus`.

- [ ] **Step 1: Write the failing tests**

```ts
it("a healthy channel reports healthy with nothing queued", …);
it("a failing channel reports its error, queue and next attempt", …);
it("lists deliveries newest first and caps limit at 200", …);         // limit=500 → 400
it("retry revives a dead delivery for one hour", …);                  // expires_at === now + 3_600_000; next tick sends it
it("retry refuses a sent delivery", …);                               // 409
it("incident detail lists its deliveries and the throttled flag", …);
it("status reports the outbox", …);                                   // pending 2, oldestPendingAgeSec ≈ 30, dead24h 1
```

- [ ] **Step 2: Run** `npx vitest run src/alert-surface.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the full suite — PASS.
- [ ] **Step 5: Commit** `feat(api): expose channel health, deliveries and pipeline status`

### Task 12: Console

**Files:**
- Modify: `apps/web/src/api.ts`, `apps/web/src/pages/channels.tsx`, `apps/web/src/pages/incidents.tsx`, `apps/web/src/pages/dashboard.tsx:79-135`, `scripts/e2e/channels-ui.mjs`, `scripts/e2e/incidents-ui.mjs`

**Interfaces:**
- Consumes: the routes of Tasks 10 and 11; types from `@f0/deception-shared`.
- `api.ts`: `AlertChannel` gains `label`, `filter`, `throttle`, `health`, `legacyBreakerDisabled`; `Incident` gains `receivedAt`, `throttled`, `alerts?`; `ServerStatus` gains `pipeline`. New methods: `createChannel(kind, label, config, filter, throttle)`, `updateChannel(id, patch)`, `listDeliveries(channelId)`, `retryDelivery(id)`.

The web package has no unit tests; the checks are typecheck, build and the e2e scripts.

- [ ] **Step 1: Channel card** (`ChannelCard`). Title `<kind> · <label>`. A line `receives: <high only | medium and above | all severities> · <all token types | n token types> · <throttled | every incident>`. When `health.state === "failing"`: `● failing since <time> — <n> queued, next retry in <duration>`, then `last error: <text>`. Always `last delivered <time>` or `never delivered`. Buttons: test, edit, deliveries, retry now (only when queued > 0; calls `retryDelivery` on the oldest pending), delete. The `consecutive failures` badge at `:270` goes.
- [ ] **Step 2: Channel dialog** (`ChannelDialog`). Add: Label (required); Minimum severity (any / medium / high); Token types (multi-select from `tokenTypeSchema.options`); a switch "Pipeline health alerts" (`filter.system`, on by default); a switch "Send every incident (no throttling)" (`throttle` inverted — off by default, on by default when the kind is `elasticsearch`, `loki` or `syslog`).
- [ ] **Step 3: Deliveries sheet.** A `Sheet` listing `listDeliveries`: time, kind, status, attempts, last error, and a retry button on `pending` and `dead` rows.
- [ ] **Step 4: Incident detail** (`incidents.tsx`, the expanded row). An "Alerts" block: one line per entry of `alerts` — `<label> (<kind>)  <delivered HH:MM:SS · n attempts | queued · retry in <d> · <error> | expired | summarized>`. When `throttled`: `suppressed by throttle on throttled channels · counted in a digest`. When `alerts` is empty and not throttled: `no delivery records kept`. When `receivedAt − seenAt > 60 s`: `Happened <time> · received <time> (delayed <duration>)`.
- [ ] **Step 5: Dashboard strip** (`dashboard.tsx:79-135`). Replace the `failureCount > 0` test with `health.state === "failing"`. Add items from `status.pipeline`: `<n> alert(s) queued for more than 5 minutes` (`oldestPendingAgeSec > 300`), `<n> alert(s) expired in the last 24 hours`, `gateway silent since <time>`, `gateway dropped <n> event(s)`, and `<n> channel(s) disabled by the old circuit breaker — re-enable` (links to `/channels`).
- [ ] **Step 6: Verify.** `pnpm --filter @f0/deception-web typecheck && pnpm --filter @f0/deception-web build` — both succeed.
- [ ] **Step 7: Extend the e2e scripts.** In `channels-ui.mjs`: the add dialog refuses an empty label; a channel pointed at a closed port shows `failing since` after three attempts (hurry it with `POST /alert-deliveries/:id/retry`); the deliveries sheet lists the failed delivery; "retry now" delivers once the sink is up. In `incidents-ui.mjs`: the expanded row shows the Alerts block. Run both against the demo stack as `AGENTS.md` describes: `F0_E2E_KEY=… node scripts/e2e/channels-ui.mjs` and `… incidents-ui.mjs` — all checks pass.
- [ ] **Step 8: Commit** `feat(console): channel health, routing controls and per-incident delivery state`

---

## Part 4 — Gateway (spec §4.7)

### Task 13: Forward queue

**Files:**
- Create: `apps/gateway/src/forward-queue.ts`
- Modify: `apps/gateway/src/server.ts:18-61`, `AGENTS.md`, `deploy/.env.example`
- Test: `apps/gateway/src/forward-queue.test.ts`

**Interfaces:**
- Produces:
  - `newEventId(): string` — `randomBytes(16).toString("hex")`.
  - `classify(status: number): "done" | "retry"` — done: 2xx and every 4xx except 401, 403, 408, 429. Retry: everything else.
  - `interface ForwardEntry { eventId: string; tokenId: string; severity: string; event: TriggerEvent }`
  - `interface QueueOpts { post: (e: ForwardEntry) => Promise<{ status: number; retryAfterSec?: number }>; maxEntries?: number; maxBytes?: number; perTokenMax?: number; maxAgeMs?: number; concurrency?: number; confirmedMax?: number; now?: () => number }` — defaults 10 000, 16 MiB, 200, 3 600 000, 8, 10 000.
  - `class ForwardQueue { constructor(opts: QueueOpts); enqueue(e: ForwardEntry): boolean; stats(): { queued: number; oldestAgeSec: number; dropped: number }; flush(timeoutMs: number): Promise<void>; stop(): void }`
- Rules: FIFO; a rejected `post` or a `retry` status puts the entry back at the head and pauses the queue for the retry delay (1 s doubling to 30 s, or `retryAfterSec` when given; reset by any `done`). `enqueue` returns `false` and counts a drop when: the queue is at `maxEntries`; the entry would exceed `maxBytes`; its token already has `perTokenMax` queued; or its token is unconfirmed and unconfirmed entries already hold `maxEntries / 2`. A token id is confirmed once any post for it returned 2xx; the confirmed set evicts least-recently-used beyond `confirmedMax`. An entry older than `maxAgeMs` is dropped and counted when it reaches the head.
- `server.ts`: `onEvent` mints one `eventId` per event and enqueues once per candidate. `post` is today's `fetch` to `/api/v1/incidents` with the body `{ eventId, tokenId, severity, event }`, returning the status and a parsed `retry-after`. `F0_GATEWAY_QUEUE_MAX` sets `maxEntries`. A `SIGTERM` handler awaits `queue.flush(5_000)` before exit.

- [ ] **Step 1: Write the failing tests** (fake timers; `post` is a controllable stub)

```ts
it("classifies statuses", () => {
  for (const s of [200, 201, 400, 404, 405, 409, 413, 422]) expect(classify(s)).toBe("done");
  for (const s of [301, 401, 403, 408, 429, 500, 503]) expect(classify(s)).toBe("retry");
});
it("mints ids the API accepts", () => expect(newEventId()).toMatch(/^[a-z0-9]{32}$/));
it("posts an entry once on 201", …);
it("does not retry a 404", …);
it("retries a 503 after 1 s, then 2 s, capped at 30 s", …);
it("honours retry-after", …);                                          // retryAfterSec 7 → next post at +7 s
it("retries when post rejects", …);
it("keeps at most 8 posts in flight", …);                              // 20 entries, post never settles → 8 calls
it("keeps order across a retry", …);
it("drops the new entry when full and counts it", …);
it("reserves half the queue for confirmed tokens", () => {
  // maxEntries 4, post never settles after a first 201 for "good".
  // unconfirmed a, b enqueue → true, true; c → false (dropped 1); "good" twice → true, true.
});
it("caps one token at perTokenMax", …);
it("caps total bytes", …);
it("drops an entry older than an hour", …);
it("flush resolves when the queue empties, or at the timeout", …);
```

- [ ] **Step 2: Run** `cd apps/gateway && npx vitest run src/forward-queue.test.ts` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the `apps/gateway` suite — PASS. Then the local smoke run from `AGENTS.md`: start API and gateway, `curl` a web-bug URL, see the incident; stop the API, `curl` again, restart it, see the second incident appear.
- [ ] **Step 5: Commit** `feat(gateway): bounded retrying queue for incident forwarding`

### Task 14: Gateway status report and silence detection

**Files:**
- Create: `apps/gateway/src/status-beacon.ts`, `apps/api/src/alerts/gateway-monitor.ts`
- Modify: `apps/gateway/src/server.ts`, `apps/api/src/routes/pipeline.ts`, `apps/api/src/auth.ts:INTERNAL_ROUTES`, `apps/api/src/server.ts`, `apps/api/src/routes/status.ts`
- Test: `apps/api/src/gateway-monitor.test.ts`, `apps/gateway/src/status-beacon.test.ts`

**Interfaces:**
- Consumes: `gatewayStatusReportSchema` (Task 1); `ForwardQueue.stats` (Task 13); `raiseSystemAlert` (Task 8).
- Produces:
  - Gateway: `startBeacon(opts: { stats: () => { queued: number; oldestAgeSec: number; dropped: number }; post: (report: GatewayStatusReport) => Promise<number>; version: string; intervalMs?: number }): { stop(): void }` — default 30 000 ms; `startedAt` fixed at start; a `404` or a rejected post is ignored without logging more than once.
  - API: `POST /api/v1/internal/gateway-status`, internal scope, body `gatewayStatusReportSchema`, answers `204`.
  - `GATEWAY_SILENT_MS = 120_000`.
  - `class GatewayMonitor { constructor(db: Db, opts: { maxAgeHours: number; now?: () => number }); report(r: GatewayStatusReport): void; check(now: number): void; status(): PipelineStatus["gateway"] }` — state lives in `pipeline_state["gateway"]` as `{ report, receivedAt, silent }`.
  - `report`: if it was silent, raise `gateway_recovered` (low). If `startedAt` is unchanged and `dropped` grew by `n > 0`, or `startedAt` changed and `dropped` is `n > 0`, raise `gateway_dropped` (high): `Gateway dropped <n> event(s) it could not forward.` Subject `"gateway"` throughout.
  - `check` (called from the worker's `onTick`): a stored report older than `GATEWAY_SILENT_MS` and not yet marked silent → mark it, raise `gateway_silent` (high): `Gateway has not reported for <n> s. Tokens may be blind.`
  - `status()`: `unknown` with no stored report, else `silent` or `ok`.

- [ ] **Step 1: Write the failing tests**

```ts
it("is unknown and raises nothing before any report", …);
it("raises gateway_silent once, 120 s after the last report", …);     // check at +119 s nothing; +121 s one alert; again +200 s none
it("raises gateway_recovered when reports resume", …);                // state "ok"
it("raises gateway_dropped for newly dropped events only", …);        // dropped 0 → 5 → 5: one alert naming 5
it("counts from zero after a gateway restart", …);                    // new startedAt, dropped 2 → alert naming 2
it("remembers the gateway across an API restart", …);                 // file DB; report; rebuild; check at +121 s → silent
it("the route needs the internal secret", …);                         // F0_INTERNAL_SECRET set; no bearer → 401; with it → 204
it("status carries the gateway part", …);
// gateway side:
it("posts a report every 30 s with a fixed startedAt", …);
it("stays quiet when the API answers 404", …);
```

- [ ] **Step 2: Run** both test files — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** both suites — PASS.
- [ ] **Step 5: Commit** `feat: gateway status report and silence detection`

---

## Part 5 — Agent (spec §4.8)

### Task 15: Report outcomes and event ids

**Files:**
- Modify: `agent/internal/api/client.go:146-175`
- Test: `agent/internal/api/report_test.go`

**Interfaces:**
- Produces:
  - `Incident` gains `EventID string \`json:"eventId,omitempty"\``.
  - `type ReportResult struct { Done bool; Status int; RetryAfter time.Duration }`
  - `func (c *Client) ReportIncident(inc Incident) (ReportResult, error)` — `error` is non-nil only when no response arrived. `Done` is true for 2xx and for every 4xx except 401, 403, 408, 429. `RetryAfter` is the `Retry-After` header in seconds when present and positive.
  - `func NewEventID() string` — 32 lowercase hex characters from `crypto/rand`.
- `main.go`'s existing call is adapted to the new return type in this task so the build stays green; Task 16 replaces it.

- [ ] **Step 1: Write the failing tests** (table-driven, `httptest.NewServer`)

```go
func TestReportIncidentOutcomes(t *testing.T) {
	cases := []struct{ status int; done bool }{
		{201, true}, {200, true}, {404, true}, {400, true}, {409, true}, {413, true}, {422, true},
		{401, false}, {403, false}, {408, false}, {429, false}, {500, false}, {503, false}, {302, false},
	}
	// for each: res.Done == tc.done, res.Status == tc.status, err == nil
}
func TestReportIncidentRetryAfter(t *testing.T)   // 429 + "Retry-After: 7" → RetryAfter == 7*time.Second
func TestReportIncidentNetworkError(t *testing.T) // closed server → err != nil, Done false
func TestReportIncidentSendsEventID(t *testing.T) // body JSON has "eventId" equal to inc.EventID
func TestNewEventID(t *testing.T)                 // matches ^[a-f0-9]{32}$; two calls differ
```

The 302 case needs a client that does not follow redirects for this request; set `CheckRedirect` to return `http.ErrUseLastResponse` on the client built in `New`.

- [ ] **Step 2: Run** `cd agent && go test ./internal/api/ -run 'ReportIncident|NewEventID' -v` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./... && go vet ./... && gofmt -l .` — PASS, no output from `gofmt`.
- [ ] **Step 5: Commit** `feat(agent): classify incident report outcomes and send event ids`

### Task 16: On-disk spool

**Files:**
- Create: `agent/internal/spool/spool.go`
- Modify: `agent/internal/config/config.go` (add `SpoolDir() (string, error)` — `<state dir>/spool`, created `0700`), `agent/main.go:98-122,170-186`, `docs/AGENT-GUIDE.md`
- Test: `agent/internal/spool/spool_test.go`

**Interfaces:**
- Consumes: `api.Incident`, `api.ReportResult`, `api.NewEventID` (Task 15).
- Produces:
  - `const ( MaxFiles = 10000; MaxBytes = 20 << 20; MaxAge = 7 * 24 * time.Hour; memQueueSize = 256 )`
  - `type Sender func(api.Incident) (api.ReportResult, error)`
  - `type Option func(*Spool)` with `WithLimits(files int, bytes int64)`, `WithClock(func() time.Time)`, `WithBackoff(func(attempt int) time.Duration)` — for tests.
  - `func Open(dir string, opts ...Option) (*Spool, error)` — creates `dir` `0700`; removes leftover `*.tmp`; removes files older than `MaxAge` (age from the nanosecond prefix of the name); counts what remains.
  - `func (s *Spool) Put(inc api.Incident)` — sets `EventID` when empty; writes `<unix nanos>-<8 hex>.json` as temp file (`0600`), `Sync`, rename; signals the sender. Never touches the network and never blocks on the sender.
  - `func (s *Spool) Run(ctx context.Context, send Sender)` — blocks until `ctx` is done.
  - `func (s *Spool) Len() int`
- `Run`: oldest file first, one at a time. `Done` → delete. Not done or an error → keep, wait (default backoff 1 s doubling to 60 s with jitter, or `RetryAfter` when set), retry. A file that is not valid JSON is deleted and logged with its name. Files older than `MaxAge` are dropped hourly.
- Overflow: at the limit `Put` drops the new event and records it in `overflow.json` as `map[tokenID]{Count int; First, Last time.Time}`, rewritten atomically at most once a second. Each time the spool empties and `overflow.json` exists, `Run` sends one incident per token, then removes the file:

```go
api.Incident{EventID: api.NewEventID(), TokenID: tokenID, Severity: "high", Event: map[string]interface{}{
	"kind": "agent", "tokenHint": tokenID, "timestamp": rec.Last.Format(time.RFC3339), "sourceIp": "",
	"detail": map[string]interface{}{"sensor": "agent", "event": "spool_overflow",
		"dropped": rec.Count, "first": rec.First.Format(time.RFC3339), "last": rec.Last.Format(time.RFC3339)},
}}
```

- If the file cannot be written, `Put` logs once per minute and places the event on an in-memory channel of `memQueueSize`; `Run` drains that channel as well. A full channel counts as overflow.
- `main.go`: `runAgent` opens the spool from `config.SpoolDir()` (a failure to open is logged and falls back to a spool in `os.TempDir()`), starts `go sp.Run(sendCtx, client.ReportIncident)`, and `report` becomes "build the `api.Incident`, `sp.Put`". On `api.ErrRevoked`, cancel `sendCtx` alongside `sensors.StopAll()`.

- [ ] **Step 1: Write the failing tests** (`t.TempDir()`; a fake `Sender` recording calls; `WithBackoff` returning 1 ms)

```go
func TestPutWritesOnePrivateFile(t *testing.T)        // one *.json, mode 0600, dir 0700, no *.tmp; EventID set
func TestRunSendsOldestFirstAndDeletes(t *testing.T)  // Put a, b, c → sender sees a, b, c; Len() == 0
func TestRunKeepsAndRetriesOnFailure(t *testing.T)    // sender fails twice then Done → 3 calls for the same EventID
func TestRunHonoursRetryAfter(t *testing.T)           // RetryAfter 50ms overrides the 1ms backoff
func TestSpoolSurvivesRestart(t *testing.T)           // Put 3; Open the same dir again → Len() == 3, same order, same EventIDs
func TestPutDoesNotBlockOnAStuckSender(t *testing.T)  // sender blocks forever; 100 Puts return within 1s
func TestOverflowKeepsOldestAndReportsTheRest(t *testing.T)
// WithLimits(5, 1<<20); 8 Puts on one token → Len() == 5 with the first five EventIDs; after draining the
// sender's 6th call has detail.event "spool_overflow", dropped 3; overflow.json is gone.
func TestOverflowIsCountedPerToken(t *testing.T)      // two tokens → two summary incidents with their own counts
func TestByteLimit(t *testing.T)                      // WithLimits(1000, 2048) and ~1 KiB events → third Put is dropped
func TestCorruptFileIsDiscarded(t *testing.T)
// write "0000000000000000001-deadbeef.json" containing `{"tokenId":` and an empty second file before valid ones;
// Run sends the valid ones and both bad files are gone.
func TestOpenPrunesOldFiles(t *testing.T)             // a file whose name is 8 days old is removed; a 6-day-old one stays
func TestOpenRemovesLeftoverTempFiles(t *testing.T)
func TestUnwritableDirFallsBackToMemory(t *testing.T) // chmod 0500 the dir; skip when os.Geteuid() == 0 or on windows; Put then Run still sends
```

- [ ] **Step 2: Run** `cd agent && go test ./internal/spool/ -v` — FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `go test ./... && go vet ./... && gofmt -l .` — PASS. `make release` cross-builds all five platforms. The mode-bit assertions in `TestPutWritesOnePrivateFile` are skipped on Windows.
- [ ] **Step 5: Check the Windows state directory.** On the Windows VM run `icacls C:\ProgramData\f0-deception`. Expected: only `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators` have access. If `BUILTIN\Users` appears, restrict the directory in `agent/internal/config/statedir_windows.go` when it is created, add a test for the helper, and repeat this step.
- [ ] **Step 6: Document.** In `docs/AGENT-GUIDE.md` add a "Trigger spool" section: where it lives, the three limits, what an overflow incident looks like, that it holds captured credentials in clear, and that a retired agent keeps its spool until it ages out.
- [ ] **Step 7: Commit** `feat(agent): spool triggers to disk so an unreachable console loses nothing`

---

## Part 6 — End to end

### Task 17: Outage tests, deployment notes, changelog

**Files:**
- Create: `scripts/e2e/pipeline.mjs`
- Modify: `package.json` (add to the `e2e` script), `docs/ALERTING.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `deploy/README.md`, `docs/internal/TEST-FINDINGS.md` (§5c: remove nothing; add the rate-limit, source-IP and liveness findings as closed)

**Interfaces:**
- Consumes: built outputs — `apps/api/dist/server.js`, `apps/gateway/dist/server.js`, `agent/bin/f0-deception-agent-<os>-<arch>` (`pnpm build`, `make -C agent build`).
- `pipeline.mjs` is self-contained and needs no `F0_E2E_KEY`: it spawns its own API, gateway and agent on unused ports with a temp directory for the database and for the agent's `HOME`, sets `F0_ADMIN_TOKEN`, `F0_INTERNAL_SECRET`, `F0_ENROLLMENT_TOKEN` and `F0_TRUSTED_PROXIES=127.0.0.1` itself, and kills every child on exit. It reuses `makeReporter` from `scripts/e2e/lib.mjs`.

- [ ] **Step 1: Write the script's checks**

1. **Console outage.** Enroll the agent; give it an `http_login` sensor through `PUT /api/v1/agents/:id/sensors`; create a `web_bug` token. Kill the API. Send 50 `POST /login` requests to the sensor (usernames `user0`…`user49`) and 50 web-bug requests to the gateway (`User-Agent: e2e-0`…`e2e-49`), recording the send times. Start the API on the same database. Within 60 s `GET /api/v1/incidents` returns exactly 100, each tag appears exactly once, and every `seenAt` is within 2 s of its send time while `receivedAt` is later.
2. **Channel outage.** Two webhook channels on local sinks; close sink A. Fire one incident. Poll until channel A's `health.state` is `failing` (hurry each retry with the retry route). Sink B has received a payload with `system.code === "channel_failing"`. Channel A is still `enabled`. Reopen sink A, retry: A receives the incident, B receives `channel_recovered`.
3. **Crash.** Sink A accepts connections and holds them. Fire one incident, wait until its delivery is `sending`, `SIGKILL` the API. Make the sink answer, start the API: the sink receives the alert.
4. **Burst.** 1 000 web-bug requests through the gateway in under a minute → 1 000 incidents, and the gateway's log has no `429`.
5. **Recovery storm.** Channel A failing with 50 queued alerts from 50 source addresses (distinct `X-Forwarded-For` values, which the gateway honours because the script's own address is trusted); reopen the sink → it receives one payload with `system.code === "backlog_summary"` and no incident payloads.

- [ ] **Step 2: Run** `pnpm build && make -C agent build && node scripts/e2e/pipeline.mjs` — every check reports ok. Run it a second time to show it leaves nothing behind.
- [ ] **Step 3: Run everything.** `pnpm typecheck && pnpm test`, `cd agent && go test ./... && go vet ./... && gofmt -l .`, `semgrep scan --config .semgrep.yml`, then the seeded suite `pnpm e2e` against the demo stack. All pass.
- [ ] **Step 4: Write the docs.**
  - `docs/ALERTING.md`: delivery and retry schedule; digests and their windows; the per-token ceiling; channel filter and every-incident mode; the seven system alert codes; the payload's new fields with one example per `kind`; "receivers should dedupe on `alertId`".
  - `ARCHITECTURE.md`: the trigger flow with the three retry points and what each loses on a crash.
  - `deploy/README.md`: `F0_TRUSTED_PROXIES`, the fixed proxy address, and that an existing deployment must `docker compose down` then `up` once for the network change.
  - `CHANGELOG.md`, under Unreleased — **Changed:** a persistent source now produces one alert and then digests, not one alert a minute; one token is capped at ten immediate alerts a minute; a failing channel is no longer disabled; `POST /api/v1/alert-channels` requires `label`; incident `seenAt` is the event time. **Added:** everything else. **Upgrade note:** channels the old breaker disabled are flagged, not re-enabled.
- [ ] **Step 5: Commit** `test(e2e): outage, crash and burst checks for the alert pipeline; docs`

---

## Acceptance map

| Spec §6 | Proven by |
|---|---|
| 1 Console outage | Task 17 check 1; Tasks 2, 13, 16 |
| 2 Channel outage | Task 17 check 2; Task 8 |
| 3 Crash | Task 17 check 3; Task 7 |
| 4 Sustained source | Task 6 "counts add up" (same schedule, 451 hits on whole seconds) |
| 5 Burst | Task 17 check 4; Task 3 |
| 6 Replay | Task 2; Task 7 "duplicate eventId" |
| 7 Routing | Task 10 |
| 8 Recovery storm | Task 8; Task 17 check 5 |
| 9 Spoofed sources | Task 6 "caps one token" |
| 10 Agent overflow | Task 16 `TestOverflowKeepsOldestAndReportsTheRest` |
