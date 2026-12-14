/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The benchmark estate: tokens of every type, agents with sensors, a year of
 * incidents with their groups, channels, known networks, suppressions and
 * cloud decoys, built deterministically from a seed.
 *
 * It writes through the API's own Drizzle schema and functions, which the
 * caller passes in (`api`): seed.mjs passes the API's built modules
 * (apps/api/dist), the API's vitest suite its sources. Rows go in as bulk
 * multi-row inserts in large transactions; a row whose state is derived goes
 * through the API's function for it: groups (backfillIncidentGroups, the
 * API's own grouping), captured values (splitCaptured, storeSecrets), cloud
 * decoys (ensureCloudDecoy, armCloudDecoy), alerts (enqueueAlert) and the
 * vault backfill's state (backfillVault, run once on the empty tables as a
 * fresh install does on its first tick).
 *
 * Everything but the ids those functions mint themselves (vault rows, alert
 * and delivery ids, group ids, cloud secrets) follows from the seed, the size
 * and the anchor time; estateChecksum hashes the seeded ids and the grouping
 * (each incident with its group's first incident), which do not depend on
 * those minted ids. Addresses are RFC 5737 / RFC 3849 documentation ranges or
 * RFC 1918 private ones; names are example.com or *.example.test.
 */
import { createHash, createHmac } from "node:crypto";

const DAY_MS = 86_400_000;
const TOKEN_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz";
const LOWER36 = "0123456789abcdefghijklmnopqrstuvwxyz";
const HEX = "0123456789abcdef";
const BASE_DOMAIN = "tokens.example.com";

/** The estates by name. `full` is the budgets' estate (spec §4); `small` one tenth of what scales. */
export const SIZES = {
  full: { tokens: 10_000, agents: 1_000, incidents: 1_000_000, networks: 1_000 },
  small: { tokens: 1_000, agents: 100, incidents: 100_000, networks: 100 },
};
/** What does not scale: a year, five sensors an agent, 10 channels of which 3 are enabled (the ingest budget's), 3 suppressions. */
export const FIXED = { days: 365, sensorsPerAgent: 5, channels: 10, enabledChannels: 3, suppressions: 3 };

/** A size by name, or `{ scale }` of the full estate (the API's guards use 1/500 and 1/50). */
export function sizeOf(size) {
  if (typeof size === "string") {
    const s = SIZES[size];
    if (!s) throw new Error(`unknown size ${size}: choose ${Object.keys(SIZES).join(" or ")}`);
    return { ...s };
  }
  const scale = size.scale;
  const full = SIZES.full;
  return {
    tokens: Math.max(1, Math.round(full.tokens * scale)),
    agents: Math.max(1, Math.round(full.agents * scale)),
    incidents: Math.max(1, Math.round(full.incidents * scale)),
    networks: Math.max(1, Math.round(full.networks * scale)),
  };
}

// ---------------------------------------------------------------- randomness

/** sfc32 seeded through splitmix32: a fast PRNG whose stream depends on the seed alone. */
export function prng(seed) {
  let s = seed >>> 0;
  const split = () => {
    s = (s + 0x9e3779b9) >>> 0;
    let z = s;
    z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0;
    z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
    return (z ^ (z >>> 16)) >>> 0;
  };
  let a = split();
  let b = split();
  let c = split();
  let d = split();
  const next = () => {
    a >>>= 0;
    b >>>= 0;
    c >>>= 0;
    d >>>= 0;
    const t = (a + b) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    d = (d + 1) | 0;
    const r = (t + d) | 0;
    c = (c + r) | 0;
    return (r >>> 0) / 4294967296;
  };
  for (let i = 0; i < 12; i++) next();
  const r = {
    next,
    int: (n) => Math.floor(next() * n),
    pick: (arr) => arr[Math.floor(next() * arr.length)],
    chance: (p) => next() < p,
    chars: (alphabet, n) => {
      let out = "";
      for (let i = 0; i < n; i++) out += alphabet[Math.floor(next() * alphabet.length)];
      return out;
    },
    /** Geometric on 1, 2, … with mean `mean`. */
    geometric: (mean) => {
      const p = 1 / mean;
      return 1 + Math.floor(Math.log(1 - next()) / Math.log(1 - p));
    },
  };
  return r;
}

/** The agent key of the estate's agent number `i` (seed.mjs's estate file and run.mjs's heartbeats derive it alike). */
export function agentKeyFor(seed, i) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const bytes = createHmac("sha256", `f0-bench-agent-key:${seed}`).update(String(i)).digest();
  const more = createHmac("sha256", `f0-bench-agent-key:${seed}`).update(`${i}+`).digest();
  const all = Buffer.concat([bytes, more]);
  let out = "fdk_";
  for (let k = 0; k < 40; k++) out += alphabet[(all[k] ?? 0) % alphabet.length];
  return out;
}

/** A Zipf-like weight table over `n` items in a seeded order: a few items get most of the hits. */
function zipfTable(r, n, s = 1.05) {
  const order = Array.from({ length: n }, (_, i) => i);
  for (let i = n - 1; i > 0; i--) {
    const j = r.int(i + 1);
    [order[i], order[j]] = [order[j], order[i]];
  }
  const cum = new Float64Array(n);
  let total = 0;
  for (let rank = 0; rank < n; rank++) {
    total += 1 / Math.pow(rank + 1, s);
    cum[rank] = total;
  }
  return {
    draw() {
      const x = r.next() * total;
      let lo = 0;
      let hi = n - 1;
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        if ((cum[mid] ?? 0) < x) lo = mid + 1;
        else hi = mid;
      }
      return order[lo] ?? 0;
    },
  };
}

const chunks = (rows, size) => Array.from({ length: Math.ceil(rows.length / size) }, (_, i) => rows.slice(i * size, (i + 1) * size));

// ---------------------------------------------------------------- the shapes

/** The 16 types besides honeypot, and how often an estate holds each (web bugs and documents most). */
const TOKEN_MIX = [
  ["web_bug", 14],
  ["dns", 12],
  ["word_doc", 10],
  ["excel_doc", 8],
  ["pdf_doc", 8],
  ["windows_folder", 6],
  ["qr_code", 5],
  ["email", 6],
  ["custom_image", 3],
  ["fast_redirect", 3],
  ["cloned_website", 3],
  ["sensitive_cmd", 4],
  ["sql_injection", 3],
  ["aws_keys", 6],
  ["azure_config", 3],
  ["ad_account", 6],
];

/** A config each type's own configSchema accepts (checked through it). */
function configFor(type, i) {
  switch (type) {
    case "fast_redirect":
      return { target_url: `https://intranet.example.com/portal/${i}` };
    case "cloned_website":
      return { target_url: `https://login.example.com/${i}` };
    case "word_doc":
      return { filename: `Q${(i % 4) + 1}-budget-${i}.docx` };
    case "excel_doc":
      return { filename: `payroll-${i}.xlsx` };
    case "pdf_doc":
      return { filename: `contract-${i}.pdf` };
    case "sensitive_cmd":
      return { cmd_name: ["ifconfig", "ipconfig", "whoami", "cat_etc_shadow"][i % 4] };
    case "ad_account":
      return i % 2 === 0
        ? { sam_account_name: `svc-sql${i}`, kind: "kerberoast", spn: `MSSQLSvc/db${i}.corp.example.test:1433` }
        : { sam_account_name: `adm-backup${i}`, kind: "asrep" };
    case "sql_injection":
      return { path: "/search.php", server_kind: i % 2 === 0 ? "nginx" : "apache" };
    default:
      return {};
  }
}

const TAGS = ["prod", "finance", "hr", "dev", "dmz", "crown-jewels", "eu", "us", "legacy", "ot"];
const OWNERS = ["soc@example.com", "blue-team@example.com", "it-ops@example.com", null, null];
const SENSOR_KINDS = ["ssh", "http_login", "smb", "rdp", "file_watch"];

const USER_AGENTS = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
  "Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.17928; Pro)",
  "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
  "curl/8.5.0",
  "python-requests/2.32.3",
  "Go-http-client/1.1",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
  "Microsoft-WebDAV-MiniRedir/10.0.19045",
];
const LANGS = ["en-US,en;q=0.9", "de-DE,de;q=0.8,en;q=0.5", "fr-FR,fr;q=0.9", "es-ES,es;q=0.9", undefined];
const USERNAMES = ["admin", "root", "administrator", "svc_backup", "jdoe", "oracle", "test", "ubuntu", "sa", "postgres"];
const SSH_CLIENTS = ["SSH-2.0-OpenSSH_9.6", "SSH-2.0-libssh_0.10.6", "SSH-2.0-Go", "SSH-2.0-PuTTY_Release_0.81"];

/** The HTTP path a type's artifact is fetched on (the gateway's artifactResponder paths). */
const HTTP_PATH = {
  web_bug: "pixel.gif",
  word_doc: "pixel.gif",
  excel_doc: "pixel.gif",
  pdf_doc: "pixel.gif",
  custom_image: "image",
  fast_redirect: "r",
  qr_code: "qr",
  cloned_website: "site",
  sensitive_cmd: "cmd/run",
  sql_injection: "sqli",
};
const DNS_TYPES = new Set(["dns", "windows_folder"]);
const AGENT_TYPES = new Set(["honeypot", "ad_account"]);
const CLOUD_TYPES = new Set(["aws_keys", "azure_config"]);

/** An address of the documentation ranges: v6 under 2001:db8::/32 or v4 in the three TEST-NETs. */
/** Country codes the seeded locations are spread over (ISO 3166-1 alpha-2). */
const GEO_COUNTRIES = ["US", "CN", "RU", "DE", "NL", "GB", "FR", "BR", "IN", "VN", "KR", "JP", "SG", "UA", "RO", "IR", "TR", "ID", "CA", "PL", "HK", "TW", "IT", "ES", "SE", "AR", "MX", "ZA", "TH", "BG"];
/** Distinct points (cities) the located sources fall on. */
const GEO_POINTS = 480;

/**
 * Where the geo lookup places `source` (geoip.ts' shape: country, lat,
 * lon), or null: an internet source is located (19 in 20: a lookup misses
 * now and then), a private one never. Derived from the address alone, so
 * a source is always at the same point and the seed's random draws (the
 * ids, the checksum) are the same as before the estate had locations.
 */
function geoOf(source, internal) {
  if (internal) return null;
  const h = createHash("sha256").update(source).digest().readUInt32BE(0);
  if (h % 20 === 0) return null;
  const city = (h >>> 5) % GEO_POINTS;
  const country = GEO_COUNTRIES[city % GEO_COUNTRIES.length];
  // Spread over -60..70 and -170..170, two decimals as a city's coordinates are.
  const lat = Math.round(((city * 3_701) % 13_000) - 6_000) / 100;
  const lon = Math.round(((city * 7_309) % 34_000) - 17_000) / 100;
  return { country, lat, lon };
}

function publicSource(r) {
  if (r.chance(0.65)) {
    const h = () => r.int(0x10000).toString(16);
    return `2001:db8:${h()}:${h()}::${h()}`;
  }
  const nets = ["192.0.2", "198.51.100", "203.0.113"];
  return `${r.pick(nets)}.${1 + r.int(254)}`;
}

// ---------------------------------------------------------------- building

/**
 * Builds the estate into `db` (an empty, migrated database). `api` holds the
 * API's modules (see seed.mjs); `opts`: `{ size, seed, anchor, log }`, with
 * `size` a name of SIZES or `{ scale }` and `anchor` the estate's "now" in
 * ms (the year of incidents ends there). Answers the counts and the seed.
 */
export function buildEstate(db, api, opts) {
  const seed = opts.seed ?? 1;
  const anchor = opts.anchor;
  const log = opts.log ?? (() => {});
  const size = sizeOf(opts.size);
  const r = prng(seed);
  const s = api.schema;
  const client = db.$client;
  const iso = (ms) => new Date(ms).toISOString();
  const started = performance.now();
  const lap = (what) => log(`${what} (${((performance.now() - started) / 1000).toFixed(1)} s)`);

  // A fresh install's first tick finds the vault backfill done (nothing to move).
  const sealer = api.initSealing(db, {}, new Date(anchor));
  api.backfillVault(db, sealer, undefined, { info: () => {}, error: (m) => log(`vault: ${m}`) });

  // ---------------------------------------------------------- tokens
  const sensorsTotal = size.agents * FIXED.sensorsPerAgent;
  const others = Math.max(size.tokens - sensorsTotal, TOKEN_MIX.length);
  const usedIds = new Set();
  const tokenId = () => {
    for (;;) {
      const id = r.chars(TOKEN_ALPHABET, 12);
      if (!usedIds.has(id)) {
        usedIds.add(id);
        return id;
      }
    }
  };
  const mixTotal = TOKEN_MIX.reduce((n, [, w]) => n + w, 0);
  const tokenRows = [];
  // The first 16 cover every type once; the rest follow the mix.
  for (let i = 0; i < others; i++) {
    let type;
    if (i < TOKEN_MIX.length) type = TOKEN_MIX[i][0];
    else {
      let x = r.next() * mixTotal;
      type = TOKEN_MIX[TOKEN_MIX.length - 1][0];
      for (const [t, w] of TOKEN_MIX) {
        if ((x -= w) < 0) {
          type = t;
          break;
        }
      }
    }
    const def = api.getTokenType(type);
    if (!def) throw new Error(`the API's registry has no type ${type}`);
    const config = def.configSchema.parse(configFor(type, i));
    const created = anchor - (30 + r.int(370)) * DAY_MS - r.int(DAY_MS);
    const tagCount = r.int(3);
    const tags = [...new Set(Array.from({ length: tagCount }, () => r.pick(TAGS)))].sort();
    tokenRows.push({
      id: tokenId(),
      type,
      memo: `${type.replace(/_/g, " ")} ${i}`,
      status: r.chance(0.03) ? "revoked" : r.chance(0.03) ? "paused" : "active",
      config,
      createdAt: iso(created),
      tags,
      owner: r.pick(OWNERS),
      placement: r.chance(0.5) ? `share ${r.int(40)}` : null,
      reviewAt: r.chance(0.05) ? iso(anchor + (r.int(60) - 20) * DAY_MS) : null,
    });
  }

  // ---------------------------------------------------------- agents and sensors
  const agentRows = [];
  const sensorRows = [];
  const bindRows = [];
  const sensorOf = []; // per honeypot token: { agent index, kind }
  for (let a = 0; a < size.agents; a++) {
    const id = `agt_${r.chars(HEX, 16)}`;
    const windows = r.chance(0.6);
    const hostname = `${windows ? "ws" : "srv"}-${String(a).padStart(4, "0")}.corp.example.test`;
    const created = anchor - (20 + r.int(340)) * DAY_MS;
    agentRows.push({
      id,
      agentKeyHash: api.hashAgentKey(agentKeyFor(seed, a)),
      hostname,
      platform: windows ? "windows/amd64" : "linux/amd64",
      version: "1.4.2",
      status: "online",
      lastSeenAt: iso(anchor - r.int(50_000)),
      createdAt: iso(created),
      hostWrites: JSON.stringify({ state: "ok", entries: r.int(6) }),
      lastSourceIp: `10.${Math.floor(a / 250) % 4}.${a % 250}.${10 + r.int(200)}`,
      sensorsVersion: 1,
      approval: "approved",
      enrolledVia: "bootstrap",
    });
    for (let k = 0; k < FIXED.sensorsPerAgent; k++) {
      const kind = SENSOR_KINDS[k % SENSOR_KINDS.length];
      const tid = tokenId();
      const host = hostname.split(".")[0];
      tokenRows.push({
        id: tid,
        type: "honeypot",
        memo: `${host} · ${kind}`,
        status: "active",
        config: api.getTokenType("honeypot").configSchema.parse({ sensor: kind, host }),
        createdAt: iso(created + DAY_MS),
        tags: [],
        owner: null,
        placement: null,
        reviewAt: null,
      });
      sensorOf.push({ agent: a, kind, tokenId: tid });
      sensorRows.push({
        id: `sen_${r.chars(TOKEN_ALPHABET, 12)}`,
        agentId: id,
        kind,
        enabled: true,
        config: kind === "ssh" ? { port: 2222, token_id: tid } : { token_id: tid },
        createdAt: iso(created + DAY_MS),
        state: "running",
        stateAt: iso(anchor - r.int(60_000)),
        panics: 0,
        changedAt: iso(created + DAY_MS),
      });
      bindRows.push({ agentId: id, tokenId: tid, assignedAt: iso(created + DAY_MS) });
    }
  }
  // An ad_account token's events come from an agent's winlog sensor: each is bound to one agent.
  const adAgent = new Map();
  for (const t of tokenRows) {
    if (t.type !== "ad_account") continue;
    const a = r.int(size.agents);
    adAgent.set(t.id, a);
    bindRows.push({ agentId: agentRows[a].id, tokenId: t.id, assignedAt: t.createdAt });
  }

  // ---------------------------------------------------------- networks, channels, suppressions
  const networkRows = Array.from({ length: size.networks }, (_, i) => ({
    id: `net_${r.chars(TOKEN_ALPHABET, 12)}`,
    cidr: `10.${Math.floor(i / 250)}.${i % 250}.0/24`,
    label: `site ${Math.floor(i / 16)} vlan ${i % 16}`,
    note: r.chance(0.2) ? "printers and badge readers" : null,
    createdAt: iso(anchor - 200 * DAY_MS),
    updatedAt: iso(anchor - 200 * DAY_MS),
  }));
  const channelRows = Array.from({ length: FIXED.channels }, (_, i) => ({
    id: `chn_${r.chars(TOKEN_ALPHABET, 12)}`,
    kind: "webhook",
    // The enabled ones point at the bench's own sink, which run.mjs sets before it starts the API.
    config: { url: i < FIXED.enabledChannels ? `http://127.0.0.1:9/bench-sink/${i}` : `https://hooks.example.com/disabled/${i}` },
    enabled: i < FIXED.enabledChannels,
    createdAt: iso(anchor - 300 * DAY_MS),
    label: i < FIXED.enabledChannels ? `SOC webhook ${i}` : `old webhook ${i}`,
    filter: i === 1 ? { minSeverity: "high" } : null,
    throttle: i !== 2,
  }));
  const suppressionRows = Array.from({ length: FIXED.suppressions }, (_, i) => ({
    id: `sup_${r.chars(TOKEN_ALPHABET, 12)}`,
    cidr: `10.250.${i}.0/24`,
    tokenTags: "[]",
    tokenTypes: "[]",
    startsAt: iso(anchor - 10 * DAY_MS),
    endsAt: iso(anchor + 20 * DAY_MS),
    reason: `vulnerability scanner ${i}`,
    createdAt: iso(anchor - 10 * DAY_MS),
    createdBy: "admin",
    updatedAt: iso(anchor - 10 * DAY_MS),
  }));

  db.transaction((tx) => {
    for (const c of chunks(tokenRows, 500)) tx.insert(s.tokens).values(c).run();
    for (const c of chunks(agentRows, 500)) tx.insert(s.agents).values(c).run();
    for (const c of chunks(sensorRows, 500)) tx.insert(s.agentSensors).values(c).run();
    for (const c of chunks(bindRows, 500)) tx.insert(s.agentTokens).values(c).run();
    for (const c of chunks(networkRows, 500)) tx.insert(s.knownNetworks).values(c).run();
    tx.insert(s.alertChannels).values(channelRows).run();
    tx.insert(s.suppressions).values(suppressionRows).run();
    // Cloud decoys, through the cloud store (sealed secrets); half of them armed.
    let n = 0;
    for (const t of tokenRows) {
      if (!CLOUD_TYPES.has(t.type)) continue;
      const provider = t.type === "aws_keys" ? "aws" : "azure";
      api.ensureCloudDecoy(tx, sealer, t.id, provider, new Date(anchor - 60 * DAY_MS));
      if (n++ % 2 === 1) continue;
      const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
      const uuid = () => `${r.chars(HEX, 8)}-${r.chars(HEX, 4)}-4${r.chars(HEX, 3)}-${r.pick(["8", "9", "a", "b"])}${r.chars(HEX, 3)}-${r.chars(HEX, 12)}`;
      const key =
        provider === "aws"
          ? { accessKeyId: "AK" + "IA" + r.chars(B32, 16), secretAccessKey: r.chars(B64, 40) }
          : { tenantId: uuid(), clientId: uuid(), clientSecret: r.chars(B64, 40) };
      api.armCloudDecoy(tx, sealer, t.id, key, new Date(anchor - 59 * DAY_MS));
      t.armed = true;
    }
  });
  lap(`${tokenRows.length} tokens, ${agentRows.length} agents, ${sensorRows.length} sensors, ${networkRows.length} networks`);

  // ---------------------------------------------------------- incidents
  // Which tokens can be hit: active ones (a paused or revoked token records nothing new; the
  // year's history of those is left out for simplicity). Gateway tokens and agent tokens apart.
  const gatewayTokens = tokenRows.filter((t) => t.status === "active" && !AGENT_TYPES.has(t.type));
  const agentTokens = tokenRows.filter((t) => t.status === "active" && AGENT_TYPES.has(t.type));
  const armedTokens = tokenRows.filter((t) => t.armed && t.status === "active");
  const gwPick = zipfTable(r, gatewayTokens.length);
  const agPick = zipfTable(r, Math.max(1, agentTokens.length));
  // Sources: a pool of documentation-range addresses, a few busy; internal hosts for agents; resolvers for DNS.
  const publicPool = Array.from({ length: Math.max(50, Math.round(size.incidents / 25)) }, () => publicSource(r));
  const pubPick = zipfTable(r, publicPool.length, 0.9);
  const resolvers = Array.from({ length: 40 }, () => publicSource(r));
  const internalSource = () =>
    r.chance(0.85)
      ? `10.${Math.floor(r.int(size.networks) / 250)}.${r.int(size.networks) % 250}.${1 + r.int(254)}`
      : `${r.pick(["192.0.2", "198.51.100", "203.0.113"])}.${1 + r.int(254)}`;
  const sensorByToken = new Map(sensorOf.map((x) => [x.tokenId, x]));

  // The bursts: one token, one source, a few hits minutes apart; now and then a scan.
  const bursts = [];
  let planned = 0;
  const year = FIXED.days * DAY_MS;
  while (planned < size.incidents) {
    let token;
    let source;
    let count;
    let critical = false;
    let internal = false;
    if (armedTokens.length > 0 && r.chance(0.0005)) {
      token = r.pick(armedTokens);
      source = publicSource(r);
      count = 1;
      critical = true;
    } else if (r.chance(0.55) || agentTokens.length === 0) {
      token = gatewayTokens[gwPick.draw()];
      source = DNS_TYPES.has(token.type) ? r.pick(resolvers) : publicPool[pubPick.draw()];
      count = r.chance(0.005) ? 50 + r.int(450) : r.geometric(3.5);
    } else {
      token = agentTokens[agPick.draw()];
      source = internalSource();
      internal = true;
      count = r.chance(0.01) ? 30 + r.int(300) : r.geometric(4.5);
    }
    count = Math.min(count, size.incidents - planned);
    // Starts spread over the year, more in recent months; hits 5 s to 10 min apart (a scan faster).
    const start = anchor - year * Math.pow(r.next(), 1.2) - 60_000;
    const gap = count > 40 ? 500 + r.int(4_000) : 5_000 + r.int(600_000);
    bursts.push({ token, source, count, start, gap, critical, internal });
    planned += count;
  }
  // Every hit's time and burst, in time order.
  const times = new Float64Array(planned);
  const burstOf = new Int32Array(planned);
  const indexIn = new Int32Array(planned);
  let k = 0;
  for (let b = 0; b < bursts.length; b++) {
    const burst = bursts[b];
    for (let j = 0; j < burst.count; j++) {
      times[k] = Math.min(burst.start + j * burst.gap + r.int(1000), anchor - 1000);
      burstOf[k] = b;
      indexIn[k] = j;
      k++;
    }
  }
  const order = new Uint32Array(planned);
  for (let i = 0; i < planned; i++) order[i] = i;
  order.sort((x, y) => (times[x] ?? 0) - (times[y] ?? 0) || x - y);
  lap(`${bursts.length} bursts planned`);

  const usedIncidentIds = new Set();
  const incidentId = () => {
    for (;;) {
      const id = `inc_${r.chars(LOWER36, 20)}`;
      if (!usedIncidentIds.has(id)) {
        usedIncidentIds.add(id);
        return id;
      }
    }
  };
  const vaultFrom = anchor - 30 * DAY_MS;
  const alertFrom = anchor - 7 * DAY_MS;
  const enabledChannels = channelRows.filter((c) => c.enabled).map((c) => c.id);
  const ROWS_PER_INSERT = 400;
  const ROWS_PER_TX = 50_000;
  let written = 0;
  let secretsStored = 0;
  let alertsWritten = 0;

  const eventFor = (burst, j, t) => {
    const token = burst.token;
    const ts = iso(t - r.int(1500));
    const port = 1024 + r.int(60_000);
    if (burst.critical) {
      const provider = token.type === "aws_keys" ? "aws" : "azure";
      return {
        severity: "critical",
        event: {
          kind: "http",
          tokenHint: "",
          timestamp: ts,
          sourceIp: burst.source,
          http: { method: "POST", host: BASE_DOMAIN, path: `/${token.id}/${provider}`, userAgent: "Amazon CloudWatch Events", headers: { "content-type": "application/json" } },
          detail: { event: "key_used", secret: "matched", cloud: { provider, forwarder: "203.0.113.200", [provider]: { eventName: "GetCallerIdentity", eventId: r.chars(HEX, 32) } } },
        },
      };
    }
    if (AGENT_TYPES.has(token.type)) {
      const sensor = token.type === "ad_account" ? "winlog" : (sensorByToken.get(token.id)?.kind ?? "ssh");
      const detail = { sensor, source_ip: burst.source, source_port: port };
      let severity = "medium";
      if (sensor === "ssh" || sensor === "http_login" || sensor === "rdp") {
        detail.username = r.pick(USERNAMES);
        detail.password = r.chars(LOWER36, 6 + r.int(10));
        if (sensor === "ssh") detail.client_version = r.pick(SSH_CLIENTS);
        severity = r.chance(0.4) ? "high" : r.chance(0.1) ? "low" : "medium";
      } else if (sensor === "smb") {
        detail.username = r.pick(USERNAMES);
        detail.share = "finance$";
        detail.file = `Q${1 + r.int(4)} forecast.xlsx`;
        severity = "high";
      } else if (sensor === "file_watch") {
        detail.path = `/srv/share/finance/passwords-${r.int(9)}.txt`;
        detail.op = "read";
        severity = "high";
      } else {
        detail.event_id = 4769;
        detail.account = `svc-backup${r.int(99)}`;
        severity = "high";
      }
      return { severity, event: { kind: "agent", tokenHint: token.id, timestamp: ts, sourceIp: burst.source, detail } };
    }
    const def = api.getTokenType(token.type);
    let event;
    if (DNS_TYPES.has(token.type)) {
      const prefix = token.type === "windows_folder" ? `${r.pick(["ws", "srv"])}${r.int(900)}.` : r.chance(0.3) ? `x0${j}.` : "";
      event = { kind: "dns", tokenHint: token.id, timestamp: ts, sourceIp: burst.source, sourcePort: port, dns: { queryName: `${prefix}${token.id}.${BASE_DOMAIN}`, queryType: r.chance(0.8) ? "A" : "AAAA" } };
    } else if (token.type === "email") {
      event = { kind: "smtp", tokenHint: token.id, timestamp: ts, sourceIp: burst.source, smtp: { from: `bounce-${r.int(999)}@mail.example.com`, to: `${token.id}@${BASE_DOMAIN}`, subject: r.pick(["Invoice", "RE: your account", "Password reset", "Meeting notes"]) } };
    } else {
      const path = CLOUD_TYPES.has(token.type)
        ? `/${token.id}/${token.type === "aws_keys" ? "aws" : "azure"}`
        : `/${token.id}/${HTTP_PATH[token.type] ?? "pixel.gif"}${r.chance(0.2) ? `?u=${r.chars(LOWER36, 8)}` : ""}`.replace(/\/cmd\/run\?.*$/, "/cmd/run");
      const ua = r.pick(USER_AGENTS);
      const lang = r.pick(LANGS);
      const headers = { host: BASE_DOMAIN, "user-agent": ua, accept: "image/avif,image/webp,*/*", "accept-encoding": "gzip, deflate, br", connection: "keep-alive" };
      if (lang) headers["accept-language"] = lang;
      event = {
        kind: "http",
        tokenHint: "",
        timestamp: ts,
        sourceIp: burst.source,
        sourcePort: port,
        http: { method: CLOUD_TYPES.has(token.type) ? "POST" : "GET", host: BASE_DOMAIN, path, userAgent: ua, ...(lang ? { acceptLanguage: lang } : {}), headers },
      };
      if (CLOUD_TYPES.has(token.type)) event.detail = { event: "probe", secret: "absent", cloud: { provider: token.type === "aws_keys" ? "aws" : "azure" } };
    }
    // The token's own rule says whether it is a hit and how severe (a cloud probe without its secret is low).
    const match = def.matchTrigger(event, token.id, CLOUD_TYPES.has(token.type) ? { cloudSecret: "absent" } : {});
    if (!match.matched) throw new Error(`seeded ${token.type} event does not match its token's rule: ${JSON.stringify(event)}`);
    const severity = CLOUD_TYPES.has(token.type) && match.severity === "critical" ? "low" : match.severity;
    return { severity, event };
  };

  let rows = [];
  let pendingSecrets = [];
  let pendingAlerts = [];
  const flush = () => {
    if (rows.length === 0) return;
    const batch = rows;
    const secrets = pendingSecrets;
    const alertsDue = pendingAlerts;
    rows = [];
    pendingSecrets = [];
    pendingAlerts = [];
    db.transaction((tx) => {
      for (const c of chunks(batch, ROWS_PER_INSERT)) tx.insert(s.incidents).values(c).run();
      for (const x of secrets) {
        api.storeSecrets(tx, sealer, x.incidentId, x.secrets, x.createdAt);
        secretsStored += x.secrets.length;
      }
      for (const x of alertsDue) {
        const alertId = api.enqueueAlert(tx, x.alert, x.channels, new Date(x.at), 24);
        if (alertId === null) continue;
        alertsWritten++;
        tx.update(s.alertDeliveries)
          .set({ status: "sent", attempts: 1, sentAt: iso(x.at + 400), updatedAt: iso(x.at + 400) })
          .where(api.eq(s.alertDeliveries.alertId, alertId))
          .run();
      }
    });
    written += batch.length;
    if (written % 200_000 < batch.length) lap(`${written} incidents`);
  };

  for (let n = 0; n < planned; n++) {
    const i = order[n];
    const burst = bursts[burstOf[i]];
    const j = indexIn[i];
    const t = times[i];
    const { severity, event: raw } = eventFor(burst, j, t);
    const fromAgent = AGENT_TYPES.has(burst.token.type);
    // Captured values leave the event as ingest takes them out (vault.ts).
    const { event, secrets } = api.splitCaptured(raw);
    const id = incidentId();
    const receivedAt = iso(t);
    const throttled = j > 0;
    const agentIdx = fromAgent ? (burst.token.type === "ad_account" ? adAgent.get(burst.token.id) : sensorByToken.get(burst.token.id)?.agent) : undefined;
    const located = geoOf(burst.source, burst.internal === true);
    rows.push({
      id,
      tokenId: burst.token.id,
      severity,
      acknowledged: t < alertFrom ? r.chance(0.97) : r.chance(0.4),
      event,
      seenAt: typeof event.timestamp === "string" ? event.timestamp : receivedAt,
      receivedAt,
      eventId: r.chars(HEX, 32),
      throttled,
      notes: r.chance(0.002) ? "pen test, ticket SEC-1042" : null,
      sourceIp: burst.source,
      geo: located,
      country: located?.country ?? null,
      agentId: agentIdx === undefined ? null : (agentRows[agentIdx]?.id ?? null),
      breadcrumb: null,
      breadcrumbId: null,
      groupId: null,
      suppressedBy: null,
    });
    // The vault keeps captured values 30 days; older ones were swept (their entries say so).
    if (secrets.length > 0 && t >= vaultFrom) pendingSecrets.push({ incidentId: id, secrets, createdAt: receivedAt });
    // Sent alerts are kept 7 days: the hits of the last week that passed the throttle have theirs.
    if (!throttled && t >= alertFrom) {
      pendingAlerts.push({
        at: t,
        channels: enabledChannels.filter((_c, ci) => ci !== 1 || severity === "high" || severity === "critical"),
        alert: {
          kind: "incident",
          incidentId: id,
          tokenId: burst.token.id,
          severity,
          payload: {
            kind: "incident",
            incidentId: id,
            tokenId: burst.token.id,
            tokenType: burst.token.type,
            severity,
            seenAt: receivedAt,
            receivedAt,
            event,
            attack: { techniques: api.incidentTechniques({ tokenType: burst.token.type, tokenConfig: burst.token.config, event }) },
          },
        },
      });
    }
    if (rows.length >= ROWS_PER_TX) flush();
  }
  flush();
  lap(`${written} incidents, ${secretsStored} captured values, ${alertsWritten} alerts`);

  // Groups: the API's own grouping of stored incidents (the upgrade that added groups).
  const grouped = api.backfillIncidentGroups(client, { info: () => {} });
  lap(`${grouped.groups} incident groups`);

  return {
    seed,
    anchor: iso(anchor),
    size,
    tokens: tokenRows.length,
    agents: agentRows.length,
    sensors: sensorRows.length,
    incidents: written,
    groups: grouped.groups,
    networks: networkRows.length,
    channels: channelRows.length,
    enabledChannels: enabledChannels.length,
    suppressions: suppressionRows.length,
    secrets: secretsStored,
    alerts: alertsWritten,
    seconds: Math.round((performance.now() - started) / 100) / 10,
  };
}

/**
 * The estate's row counts and a SHA-256 over its seeded ids (tokens, agents,
 * sensors, incidents, networks, channels, suppressions, in id order) and its
 * grouping (each incident id with its group's first incident id). Ids that
 * the API's functions mint at random (groups, vault, alerts, cloud secrets)
 * are left out; the grouping is in it all the same.
 */
export function estateChecksum(client) {
  const hash = createHash("sha256");
  const counts = {};
  for (const table of ["tokens", "agents", "agent_sensors", "incidents", "known_networks", "alert_channels", "suppressions"]) {
    let n = 0;
    hash.update(`\n${table}:`);
    for (const row of client.prepare(`SELECT id FROM ${table} ORDER BY id`).iterate()) {
      hash.update(`${row.id},`);
      n++;
    }
    counts[table] = n;
  }
  hash.update("\ngrouping:");
  for (const row of client
    .prepare(
      "SELECT i.id AS id, coalesce(g.first, '-') AS first FROM incidents i " +
        "LEFT JOIN (SELECT group_id, min(id) AS first FROM incidents WHERE group_id IS NOT NULL GROUP BY group_id) g USING (group_id) ORDER BY i.id",
    )
    .iterate()) {
    hash.update(`${row.id}>${row.first},`);
  }
  for (const table of ["incident_groups", "incident_secrets", "alerts", "alert_deliveries", "cloud_decoys", "agent_tokens"]) {
    counts[table] = client.prepare(`SELECT count(*) AS n FROM ${table}`).get().n;
  }
  return { counts, checksum: hash.digest("hex") };
}
