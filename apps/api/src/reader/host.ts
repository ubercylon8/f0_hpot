// SPDX-License-Identifier: Apache-2.0
import { Worker } from "node:worker_threads";
import type { FastifyBaseLogger } from "fastify";
import { recordAudit } from "../audit.js";
import type { Db } from "../db/index.js";
import { noteEnvAdminUse, noteExpiredUse } from "../principal.js";
import { sqliteOf } from "../shutdown.js";
import { sharedStore, type LimitCallback } from "./limits.js";
import { MAX_PENDING, type ReaderConfig, type ReaderWrite, type ToReader, type ToWriter } from "./protocol.js";

export function applyReaderWrite(db: Db, write: ReaderWrite): void {
  switch (write.kind) {
    case "admin": return noteEnvAdminUse(db, write.now);
    case "expired": return noteExpiredUse(db, write.key, write.now, write.sourceIp);
    case "audit": return recordAudit(db, write.event, new Date(write.now));
    case "key": {
      // A later request on the writer may already have updated the same key.
      const at = new Date(write.now).toISOString();
      sqliteOf(db).prepare(`UPDATE api_keys SET
        last_used_at = max(coalesce(last_used_at, ''), ?),
        bearer_uses = bearer_uses + ? WHERE id = ?`).run(at, Number(write.bearer), write.id);
    }
  }
}

export class ReaderHost {
  private worker?: Worker;
  private readonly pending = new Map<number, LimitCallback>();
  private sequence = 0;
  private stopping = false;

  constructor(private readonly config: ReaderConfig, private readonly db: Db, private readonly log: FastifyBaseLogger,
    private readonly failed: () => void) {}

  private post(msg: ToReader): void { this.worker?.postMessage(msg); }
  // Coalesce invalidations even when the worker is busy computing the last
  // snapshot. A later HTTP request can arrive before a MessagePort event.
  private readonly dirty = new Int32Array(new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT));
  invalidate(): void { Atomics.store(this.dirty, 0, 1); }

  readonly store = sharedStore((key, cb, window, max) => {
    if (!this.worker || this.pending.size >= MAX_PENDING) return cb(new Error("reader unavailable"));
    const id = ++this.sequence;
    const timer = setTimeout(() => {
      this.pending.delete(id);
      cb(new Error("rate limit timeout"));
    }, 5000).unref();
    this.pending.set(id, (error, result) => {
      clearTimeout(timer);
      cb(error, result);
    });
    this.post({ kind: "limit", key, id, window, max });
  });

  async start(): Promise<void> {
    const env = { ...process.env };
    delete env.F0_MASTER_KEY;
    delete env.F0_MASTER_KEY_FILE;
    delete env.F0_MASTER_KEY_OLD;
    const worker = this.worker = new Worker(new URL("./worker.js", import.meta.url), {
      workerData: { ...this.config, dirty: this.dirty },
      env,
    });
    await new Promise<void>((resolve, reject) => {
      let ready = false;
      const timer = setTimeout(() => {
        reject(new Error("reader startup timed out"));
        void worker.terminate();
      }, 90_000).unref();
      worker.on("message", (message: ToWriter) => {
        switch (message.kind) {
          case "ready":
            clearTimeout(timer);
            ready = true;
            resolve();
            break;
          case "write":
            try {
              applyReaderWrite(this.db, message.write);
            } catch {
              this.log.error({ kind: message.write.kind }, "could not persist reader metadata");
            }
            this.post({ kind: "ack" });
            break;
          case "limited": {
            const cb = this.pending.get(message.id);
            this.pending.delete(message.id);
            cb?.(null, { current: message.current, ttl: message.ttl });
            break;
          }
        }
      });
      worker.on("error", err => this.log.error({ errorClass: err instanceof Error ? err.name : "unknown" }, "console reader failed"));
      worker.once("exit", () => {
        clearTimeout(timer);
        this.worker = undefined;
        for (const cb of this.pending.values()) cb(new Error("reader stopped"));
        this.pending.clear();
        if (!ready) reject(new Error("console reader failed to start"));
        else if (!this.stopping) this.failed();
      });
    });
  }

  async close(): Promise<void> {
    this.stopping = true;
    const worker = this.worker;
    if (!worker) return;
    await new Promise<void>(resolve => {
      const timer = setTimeout(() => void worker.terminate(), 5000).unref();
      worker.once("exit", () => { clearTimeout(timer); resolve(); });
      this.post({ kind: "close" });
    });
  }
}
