/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The stack a bench suite runs against: a copy of the estate's database
 * (a reflink where the file system has them, so the estate stays as seeded
 * and every suite starts from it), the API and the gateway from their
 * builds on loopback, a webhook sink for the estate's three enabled
 * channels, and an admin API key minted into the copy. Processes, logs and
 * the temp directory are scripts/e2e/stack.mjs's: killed and removed however
 * the run ends.
 */
import { randomBytes } from "node:crypto";
import { constants, copyFileSync, existsSync, rmSync } from "node:fs";
import http from "node:http";
import { createStack, freeTcpPort, freeUdpPort, stopChild, waitUntil } from "../../e2e/stack.mjs";
import { API_JS, Database, GATEWAY_JS, ROOT, loadApi } from "./api-modules.mjs";
import { startApiTap } from "./api-tap.mjs";
import { probeArgs, probeLines } from "./memory-probe.mjs";
import { BASE_DOMAIN } from "./load.mjs";

/** A webhook receiver that answers 200 to everything and counts. */
function startSink() {
  const sink = { received: 0, server: null, port: 0 };
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        sink.received++;
        res.writeHead(200, { "content-type": "application/json" });
        res.end("{}");
      });
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      sink.server = server;
      sink.port = server.address().port;
      resolve(sink);
    });
  });
}

/**
 * Copies `estateDb` to `<estateDb>.run.db` (its WAL checkpointed first),
 * points the enabled channels at a sink, marks every approved agent seen now
 * (an estate seeded an hour ago would otherwise start with every agent
 * silent), mints an admin key, then starts the API and (unless `gateway:
 * false`) the gateway. Answers the stack. With `tap: <run>` the gateway
 * reaches the API through a recording pass-through (api-tap.mjs), which
 * keeps every ingest answer the API gave it: `stack.tap`. With
 * `gatewayProbe: true` (run.mjs --memory-probe; off by default) the gateway
 * runs with `--expose-gc` and the bench's memory probe
 * (memory-probe-preload.mjs): `stack.gatewayMemory()` then answers its heap
 * before and after a forced collection, and null without it.
 */
export async function startBench(estateDb, { gateway = true, tap = null, gatewayProbe = false, reader = false, log = () => {} } = {}) {
  const runDb = `${estateDb}.run.db`;
  for (const p of [runDb, `${runDb}-wal`, `${runDb}-shm`]) rmSync(p, { force: true });
  {
    const src = new Database(estateDb);
    src.pragma("wal_checkpoint(TRUNCATE)");
    src.close();
  }
  copyFileSync(estateDb, runDb, constants.COPYFILE_FICLONE);

  const sink = await startSink();
  let armedAws = null;
  const api = await loadApi();
  const key = api.newApiKey();
  {
    const db = api.createDb(runDb);
    // Upgrade the disposable copy before inserting a key with the current schema.
    api.migrate(db);
    const at = new Date().toISOString();
    db.transaction((tx) => {
      tx.insert(api.schema.apiKeys).values({ id: `key_bench${randomBytes(6).toString("hex")}`, keyHash: api.hashApiKey(key), label: "bench", role: "admin", createdAt: at }).run();
      const channels = tx.select().from(api.schema.alertChannels).where(api.eq(api.schema.alertChannels.enabled, true)).all();
      for (const c of channels) {
        tx.update(api.schema.alertChannels).set({ config: { url: `http://127.0.0.1:${sink.port}/hook/${c.id}` } }).where(api.eq(api.schema.alertChannels.id, c.id)).run();
      }
      tx.update(api.schema.agents).set({ lastSeenAt: at, status: "online" }).where(api.eq(api.schema.agents.approval, "approved")).run();
    });
    // An armed AWS key decoy, its key id and ingest secret (the cloud store's own read), for a `critical` through the gateway.
    const sealer = api.initSealing(db, {}, new Date());
    for (const row of db.$client.prepare("SELECT t.id AS id FROM tokens t JOIN cloud_decoys c ON c.token_id = t.id WHERE t.type = 'aws_keys' AND t.status = 'active' AND c.key_id IS NOT NULL ORDER BY t.id LIMIT 1").all()) {
      const input = api.cloudModuleInput(db, sealer, row.id);
      const status = api.cloudStatus(db, row.id);
      if (input && status?.keyId) armedAws = { tokenId: row.id, ingestSecret: input.ingestSecret, keyId: status.keyId };
    }
    db.$client.close();
  }

  const { dir, startChild, readLog } = createStack("f0-bench-");
  const [apiPort, httpPort, smtpPort, dnsPort, readerPort] = await Promise.all([
    freeTcpPort(), freeTcpPort(), freeTcpPort(), freeUdpPort(), reader ? freeTcpPort() : undefined,
  ]);
  const internal = randomBytes(24).toString("hex");
  const baseEnv = { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: dir, LANG: "C.UTF-8", NODE_ENV: "production" };
  const apiUrl = `http://127.0.0.1:${apiPort}`;
  const apiTap = gateway && tap !== null ? await startApiTap(apiUrl, tap) : null;
  const apiEnv = {
    ...baseEnv,
    F0_DB_PATH: runDb,
    F0_API_PORT: String(apiPort),
    ...(readerPort ? { F0_READER_PORT: String(readerPort) } : {}),
    F0_INTERNAL_SECRET: internal,
    F0_TOKEN_DOMAINS: BASE_DOMAIN,
    F0_GATEWAY_ORIGIN: `http://${BASE_DOMAIN}:${httpPort}`,
  };
  const gatewayEnv = {
    ...baseEnv,
    F0_API_BASE_URL: apiTap ? apiTap.url : apiUrl,
    F0_INTERNAL_SECRET: internal,
    F0_HTTP_PORT: String(httpPort),
    F0_DNS_PORT: String(dnsPort),
    F0_SMTP_PORT: String(smtpPort),
    F0_GATEWAY_IP: "127.0.0.1",
    F0_GATEWAY_BURST_MAX: process.env.F0_BENCH_BURST_MAX ?? "0",
    F0_TOKEN_DOMAINS: BASE_DOMAIN,
    F0_GATEWAY_ORIGIN: `http://${BASE_DOMAIN}:${httpPort}`,
  };

  const call = async (path, { method = "GET", body, headers = {}, localAddress } = {}) => {
    const started = performance.now();
    const res = await new Promise((resolve, reject) => {
      const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
      const req = http.request(
        {
          host: "127.0.0.1",
          port: readerPort && method === "GET" && readerPath(path) ? readerPort : apiPort,
          path,
          method,
          agent: false,
          ...(localAddress ? { localAddress } : {}),
          headers: { authorization: `Bearer ${key}`, ...(payload ? { "content-type": "application/json", "content-length": payload.length } : {}), ...headers },
        },
        (r) => {
          const parts = [];
          r.on("data", (c) => parts.push(c));
          r.on("end", () => resolve({ status: r.statusCode, headers: r.headers, text: Buffer.concat(parts).toString("utf8") }));
        },
      );
      req.setTimeout(60_000, () => req.destroy(new Error(`${path}: timeout`)));
      req.on("error", reject);
      if (payload) req.write(payload);
      req.end();
    });
    return { ...res, ms: performance.now() - started };
  };

  log(`starting the API on the copy ${runDb}`);
  const apiStarted = performance.now();
  const apiProc = startChild("api", process.execPath, [API_JS], apiEnv, { cwd: ROOT });
  await waitUntil("API up", 300_000, async () => {
    if (apiProc.exitCode !== null) throw new Error(`the API exited: ${readLog("api").slice(-2000)}`);
    return (await call("/api/v1/status")).status === 200;
  }, 200);
  const apiStartMs = Math.round(performance.now() - apiStarted);
  let gatewayProc = null;
  if (gateway) {
    gatewayProc = startChild("gateway", process.execPath, [...probeArgs(gatewayProbe), GATEWAY_JS], gatewayEnv, { cwd: ROOT });
    await waitUntil("gateway up", 30_000, async () => {
      if (gatewayProc.exitCode !== null) throw new Error(`the gateway exited: ${readLog("gateway").slice(-2000)}`);
      const status = await new Promise((resolve) => {
        const req = http.request({ host: "127.0.0.1", port: httpPort, path: "/", headers: { host: BASE_DOMAIN } }, (r) => {
          r.resume();
          resolve(r.statusCode);
        });
        req.on("error", () => resolve(0));
        req.end();
      });
      return status > 0;
    }, 200);
  }

  const maxRowid = () => {
    const db = new Database(runDb, { readonly: true });
    try {
      return db.prepare("SELECT coalesce(max(rowid), 0) AS m FROM incidents").get().m;
    } finally {
      db.close();
    }
  };

  /** The gateway's memory before and after a forced collection (gatewayProbe), or null within 10 s. */
  const gatewayMemory = async () => {
    if (!gatewayProc || !gatewayProbe) return null;
    const seen = probeLines(readLog("gateway")).length;
    process.kill(gatewayProc.pid, "SIGUSR2");
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      const lines = probeLines(readLog("gateway"));
      if (lines.length > seen) return lines[lines.length - 1];
      await new Promise((r) => setTimeout(r, 100));
    }
    return null;
  };

  return {
    runDb,
    key,
    gatewayMemory,
    sink,
    armedAws,
    apiPid: apiProc.pid,
    gatewayPid: gatewayProc?.pid ?? null,
    apiStartMs,
    gateway: { httpPort, dnsPort, smtpPort },
    apiUrl,
    tap: apiTap,
    call,
    maxRowid,
    readLog,
    async stop() {
      if (gatewayProc) await stopChild(gatewayProc, "SIGTERM", 10_000);
      if (apiTap) await apiTap.close();
      await stopChild(apiProc, "SIGTERM", 30_000);
      await new Promise((r) => sink.server.close(r));
      for (const p of [runDb, `${runDb}-wal`, `${runDb}-shm`]) if (existsSync(p)) rmSync(p, { force: true });
    },
  };
}

/** Match the console proxy: only the fleet summary can use the reader. */
export function readerPath(path) {
  const url = new URL(path, "http://localhost");
  if (url.pathname === "/api/v1/agents") return url.searchParams.get("view") === "summary";
  return /^\/api\/v1\/(tokens|incidents|incident-groups|stats|coverage|known-networks|suppressions)$/.test(url.pathname);
}
