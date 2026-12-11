import { startHttpServer } from "./http.js";
import { startDnsServer, extractTokenHints } from "./dns.js";
import { startSmtpServer } from "./smtp.js";
import { extractTokenHints as extractHostHints } from "./http.js";
import { artifactResponder } from "./artifacts.js";
import { parseTrustedProxies } from "./client-ip.js";
import { matchEventToType } from "@f0/deception-tokens-core";
import {
  ForwardQueue,
  classify,
  newEventId,
  parseQueueMax,
  type ForwardEntry,
} from "./forward-queue.js";
import { runShutdown } from "./shutdown.js";
import { startBeacon } from "./status-beacon.js";
import { startupRefusal } from "./startup.js";
import { createRequire } from "node:module";
import type { GatewayStatusReport } from "@f0/deception-shared";

// Before anything listens: a placeholder secret is refused, as the API refuses it.
const refusal = startupRefusal(process.env);
if (refusal) {
  console.error(refusal);
  process.exit(1);
}

const baseDomains = (process.env.F0_TOKEN_DOMAINS ?? "tokens.example.com")
  .split(",")
  .map((d) => d.trim().toLowerCase())
  .filter(Boolean);
const gatewayIp = process.env.F0_GATEWAY_IP ?? "127.0.0.1";
const gatewayOrigin =
  process.env.F0_GATEWAY_ORIGIN ?? `http://${baseDomains[0]}:${process.env.F0_HTTP_PORT ?? 8080}`;
const apiBaseUrl = process.env.F0_API_BASE_URL ?? "http://127.0.0.1:8443";
const apiInternalSecret = process.env.F0_INTERNAL_SECRET;
const trustedProxies = parseTrustedProxies(process.env.F0_TRUSTED_PROXIES);

const forwardQueue = new ForwardQueue({
  post: postIncident,
  maxEntries: parseQueueMax(process.env.F0_GATEWAY_QUEUE_MAX),
});

// Version of this package, read once (a JSON require, not a file access path
// derived from any input); the beacon sends it with every status report.
const gatewayVersion = (() => {
  try {
    const v = (createRequire(import.meta.url)("../package.json") as { version?: unknown }).version;
    return typeof v === "string" ? v.slice(0, 64) : "unknown";
  } catch {
    return "unknown";
  }
})();

// Tells the API every 30 s that the gateway is alive (spec §4.7).
const statusBeacon = startBeacon({
  stats: () => forwardQueue.stats(),
  post: postStatus,
  version: gatewayVersion,
});

// On SIGTERM/SIGINT spend up to 5 s delivering what is queued (spec §4.7).
// `once`: a second signal takes the default action and exits at once.
async function shutdown(signal: string): Promise<void> {
  await runShutdown(signal, {
    listeners: { http: httpServer, dns: dnsSocket, smtp: smtpServer },
    queue: forwardQueue,
    stopBeacon: () => statusBeacon.stop(),
    closeMs: 3_000,
    flushMs: 5_000,
    log: (m) => console.error(m),
  });
  process.exit(0);
}
process.once("SIGTERM", () => void shutdown("SIGTERM"));
process.once("SIGINT", () => void shutdown("SIGINT"));

/** At most one log line per key per minute: a flood must not become a log flood. */
const lastLogged = new Map<string, number>();
function logAtMostPerMinute(key: string, message: string): void {
  const now = Date.now();
  if (now - (lastLogged.get(key) ?? -Infinity) < 60_000) return;
  lastLogged.set(key, now);
  console.error(message);
}

/** Integer seconds only; the HTTP-date form is ignored (the queue's own backoff applies). */
function parseRetryAfter(raw: string | null): number | undefined {
  if (raw === null || !/^\d{1,6}$/.test(raw.trim())) return undefined;
  return Number(raw.trim());
}

/**
 * Read and discard the API's answer (a small JSON document) so the keep-alive
 * socket goes back to the pool; past 64 KiB, cancel instead of reading on.
 */
async function discardBody(res: Response): Promise<void> {
  const reader = res.body?.getReader();
  if (!reader) return;
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return;
      total += value.byteLength;
      if (total > 64 * 1024) {
        await reader.cancel();
        return;
      }
    }
  } catch {
    // Timed out or reset mid-body: the status is already known.
  }
}

function describeFetchError(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  const code = (err.cause as { code?: unknown } | undefined)?.code;
  return typeof code === "string" ? `${err.message} (${code})` : err.message;
}

async function postIncident(
  entry: ForwardEntry,
): Promise<{ status: number; retryAfterSec?: number }> {
  let res: Response;
  try {
    res = await fetch(`${apiBaseUrl}/api/v1/incidents`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(apiInternalSecret
          ? { authorization: `Bearer ${apiInternalSecret}` }
          : {}),
      },
      body: JSON.stringify(entry),
      signal: AbortSignal.timeout(10_000),
    });
  } catch (err) {
    logAtMostPerMinute(
      "error",
      `incident forward error (will retry): ${describeFetchError(err)}`,
    );
    throw err;
  }
  await discardBody(res);
  const status = res.status;
  // 404 = forwarded candidate isn't a live token id: expected, benign.
  if (status !== 404 && (status < 200 || status >= 300)) {
    const outcome = classify(status) === "done" ? "not retried" : "will retry";
    logAtMostPerMinute(
      `status:${status}`,
      `incident forward failed: API answered ${status} (${outcome}), event ${entry.eventId}`,
    );
  }
  const retryAfterSec = parseRetryAfter(res.headers.get("retry-after"));
  return retryAfterSec === undefined ? { status } : { status, retryAfterSec };
}

async function postStatus(report: GatewayStatusReport): Promise<number> {
  const res = await fetch(`${apiBaseUrl}/api/v1/internal/gateway-status`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(apiInternalSecret ? { authorization: `Bearer ${apiInternalSecret}` } : {}),
    },
    body: JSON.stringify(report),
    signal: AbortSignal.timeout(10_000),
  });
  await discardBody(res);
  return res.status;
}

function onEvent(event: Parameters<typeof matchEventToType>[0]): void {
  // The token id can sit at any label depth under the base domain, or in
  // the first path segment for apex-hosted artifacts (docs embed
  // https://base.domain/<tokenId>/pixel.gif). Forward every plausible
  // candidate; the API confirms against each token's actual type rules.
  const candidates = new Set<string>();
  if (event.kind === "dns") {
    for (const c of extractTokenHints(event.dns?.queryName ?? "", baseDomains)) candidates.add(c);
  } else if (event.kind === "http" && event.http) {
    for (const c of extractHostHints(event.http.host, baseDomains)) candidates.add(c);
    // Apex-hosted artifact: /<tokenId>/...
    const firstSegment = event.http.path.split("?")[0]!.split("/").filter(Boolean)[0];
    if (firstSegment && isOnBaseDomain(event.http.host)) candidates.add(firstSegment);
  } else if (event.kind === "smtp") {
    candidates.add(event.smtp?.to.split("@")[0] ?? "");
  }
  candidates.delete("");
  // One id per event, shared by its candidates: the API dedupes on
  // (tokenId, eventId), so a retried post never makes a second incident.
  let eventId: string | undefined;
  for (const tokenId of candidates) {
    const def = matchEventToType(event, tokenId);
    if (!def) continue;
    const match = def.matchTrigger(event, tokenId);
    if (!match.matched) continue;
    eventId ??= newEventId();
    // A refused entry is counted and logged by the queue; never throw here.
    forwardQueue.enqueue({ eventId, tokenId, severity: match.severity, event });
  }
}

function isOnBaseDomain(host: string): boolean {
  return baseDomains.includes(host);
}

const httpPort = Number(process.env.F0_HTTP_PORT ?? 8080);
const dnsPort = Number(process.env.F0_DNS_PORT ?? 5353);

const httpServer = startHttpServer({
  port: httpPort,
  baseDomains,
  trustedProxies,
  onEvent,
  respond: artifactResponder({ gatewayOrigin, apiBaseUrl, apiInternalSecret, trustedProxies }),
}).listen(httpPort, () => console.log(`gateway HTTP listening on :${httpPort}`));

const dnsSocket = startDnsServer({
  port: dnsPort,
  host: gatewayIp,
  baseDomains,
  onEvent,
});
console.log(`gateway DNS listening on udp/:${dnsPort}`);

const smtpPort = Number(process.env.F0_SMTP_PORT ?? 2525);
const smtpServer = startSmtpServer({
  port: smtpPort,
  mailDomains: (process.env.F0_MAIL_DOMAINS ?? baseDomains.join(","))
    .split(",")
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean),
  onEvent,
});

// Startup self-check: if the API enforces auth and our secret is wrong or
// missing, incident forwarding and artifact lookups will be rejected —
// say so loudly instead of silently dropping triggers. The API may not be
// up yet, so only a definitive 401/403 warns; anything else is ignored.
{
  // Probe an INTERNAL route, not /status. The internal secret is
  // deliberately not accepted on console routes, so probing /status warned
  // on every correctly-configured start — training operators to ignore the
  // one message that matters. A nonexistent token id answers 404 when the
  // credentials are good and 401/403 when they are not.
  const res = await fetch(
    `${apiBaseUrl}/api/v1/tokens/000000000000/internal-config`,
    {
      signal: AbortSignal.timeout(3000),
      headers: apiInternalSecret ? { authorization: `Bearer ${apiInternalSecret}` } : {},
    },
  ).catch(() => null);
  if (res && (res.status === 401 || res.status === 403)) {
    console.error(
      `WARNING: API answered ${res.status} for the gateway credentials. ` +
        "Incident forwarding and internal artifact lookups will be REJECTED. " +
        "Set F0_INTERNAL_SECRET on both the API and the gateway.",
    );
  }
}
console.log(`gateway SMTP listening on :${smtpPort}`);
