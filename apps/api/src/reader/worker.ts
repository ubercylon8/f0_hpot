// SPDX-License-Identifier: Apache-2.0
import { parentPort, workerData } from "node:worker_threads";
import Database from "better-sqlite3";
import { drizzle } from "drizzle-orm/better-sqlite3";
import type { DashboardStats } from "@f0/deception-shared";
import { assertStartable, buildAuthContext } from "../auth.js";
import * as schema from "../db/schema.js";
import { configureHttp, createHttpApp } from "../server.js";
import { registerAgentList } from "../routes/agents.js";
import { registerCoverageRoutes } from "../routes/coverage.js";
import { registerGroupList } from "../routes/incident-groups.js";
import { registerSourceLists } from "../routes/sources.js";
import { dashboardStats, registerStatsRoutes } from "../routes/stats.js";
import { registerTokenLists } from "../routes/tokens.js";
import { StatsCache } from "../stats-cache.js";
import { localStore, sharedStore } from "./limits.js";
import { MAX_PENDING, readerWrites, type ReaderData, type ToReader, type ToWriter } from "./protocol.js";

// A separate event loop accepts console connections even during an ingest
// transaction. Never migrate, unseal, start delivery or run timers on this connection.
async function listen({ dbPath, port, host, dirty }: ReaderData) {
  const channel = parentPort!;
  const post = (msg: ToWriter) => channel.postMessage(msg);
  const sqlite = new Database(dbPath, { readonly: true, fileMustExist: true });
  sqlite.pragma("query_only = ON");
  sqlite.pragma("cache_size = -65536");
  if (sqlite.pragma("journal_mode", { simple: true }) !== "wal") throw new Error("reader requires WAL");
  const db = drizzle(sqlite, { schema });
  const auth = buildAuthContext();
  assertStartable(db, auth);
  const app = createHttpApp();
  const limits = localStore();
  const cache = new StatsCache<DashboardStats>(Date.now);
  let pending = 0;
  readerWrites.set(db, write => {
    if (pending >= MAX_PENDING) throw new Error("reader metadata backlog");
    pending++;
    post({ kind: "write", write });
  });
  const send = readerWrites.get(db)!;
  configureHttp(app, db, auth, Date.now, {
    store: sharedStore(limits.incr.bind(limits)),
    audit: (event, now) => send({ kind: "audit", event, now }),
    checkAnswers: false,
  });
  app.addHook("preHandler", async request => {
    if (request.routeOptions.url === "/api/v1/stats" && Atomics.exchange(dirty, 0, 0)) cache.clear();
  });
  app.after(() => {
    registerTokenLists(app, db, Date.now);
    registerGroupList(app, db, Date.now);
    registerAgentList(app, db, Date.now);
    registerSourceLists(app, db, Date.now);
    registerStatsRoutes(app, db, cache, Date.now);
    registerCoverageRoutes(app, db, Date.now);
  });
  channel.on("message", (message: ToReader) => {
    switch (message.kind) {
      case "limit":
        limits.incr(message.key, (err, result) => {
          if (err || !result) throw new Error("rate limit failed");
          post({ kind: "limited", id: message.id, ...result });
        }, message.window, message.max);
        break;
      case "ack": pending--; break;
      case "close":
        // MessagePort is FIFO. The host drains queued writes before worker exit.
        void app.close().then(() => {
          sqlite.close();
          channel.close();
        });
        break;
    }
  });
  await app.ready();
  dashboardStats(db, cache);
  await app.listen({ port, host });
  post({ kind: "ready" });
}

await listen(workerData as ReaderData);
