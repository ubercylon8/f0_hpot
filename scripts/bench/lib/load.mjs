/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The load generator: it hits the gateway as a client would (HTTP GET of a
 * token's pixel URL, a DNS query for a name under a DNS token), at a set
 * rate, from loopback source addresses of its own (127.1.x.y: each source is
 * a separate client to the gateway and the API), and keeps, per event, when
 * it was sent, whether the gateway took it, and (from the poller, poller.mjs)
 * when the API had committed it.
 */
import { createSocket } from "node:dgram";
import http from "node:http";
import { Worker } from "node:worker_threads";
import { dnsPacket } from "./api-modules.mjs";

const now = () => performance.timeOrigin + performance.now();
export const BASE_DOMAIN = "tokens.example.com";

/** The loopback address of source number `n` (0 … 65,279): 127.1.x.y. */
export const sourceAddress = (n) => `127.1.${Math.floor(n / 254) % 255}.${(n % 254) + 1}`;

export class Load {
  /**
   * `gateway`: { httpPort, dnsPort }; `run`: the run's tag prefix;
   * `dbPath` and `fromRowid` for the poller.
   */
  constructor({ gateway, run, dbPath, fromRowid, pollMs = 5 }) {
    this.gateway = gateway;
    this.run = run;
    this.seq = 0;
    /** tag -> { kind, tokenId, source, sentAt, acceptedAt, status, visibleAt, eventId, severity, group } */
    this.events = new Map();
    this.agents = new Map();
    this.dnsSockets = new Map();
    this.inFlight = 0;
    this.poller = new Worker(new URL("./poller.mjs", import.meta.url), { workerData: { dbPath, run, everyMs: pollMs, fromRowid } });
    this.pollMs = pollMs;
    this.pollError = null;
    this.poller.on("message", (m) => {
      if (Array.isArray(m)) {
        for (const [tag, at, eventId, severity, tokenId] of m) {
          const e = this.events.get(tag);
          if (!e) continue;
          if (e.visibleAt !== undefined) {
            e.duplicates = (e.duplicates ?? 0) + 1;
            continue;
          }
          e.visibleAt = at;
          e.eventId = eventId;
          e.severity = severity;
          e.recordedToken = tokenId;
        }
      } else if (m && typeof m === "object" && "error" in m) this.pollError = m.error;
    });
    // A poller that dies stops recording: the suite must fail, not report fewer events.
    this.closing = false;
    this.poller.on("error", (err) => {
      this.pollError = err instanceof Error ? err.message : String(err);
    });
    this.pollerExited = false;
    this.poller.on("exit", (code) => {
      this.pollerExited = true;
      if (!this.closing && this.pollError === null) this.pollError = `the poller exited (code ${code})`;
    });
  }

  /** Throws when the poller failed: every count after that point would be short. */
  assertPolling() {
    if (this.pollError !== null) throw new Error(`the database poller failed: ${this.pollError}`);
  }

  /**
   * Latency of every event of `group` sent, in ms: from its send to the poll that saw it committed,
   * Infinity for an event that was refused or never recorded (so a lost event fails a latency budget
   * instead of leaving it out).
   */
  latencies(group) {
    return this.of(group).map((e) => (e.status === 200 && e.visibleAt !== undefined ? e.visibleAt - e.sentAt : Infinity));
  }

  agentFor(source) {
    let a = this.agents.get(source);
    if (!a) {
      a = new http.Agent({ keepAlive: true, maxSockets: 64, localAddress: source });
      this.agents.set(source, a);
    }
    return a;
  }

  dnsSocketFor(source) {
    let s = this.dnsSockets.get(source);
    if (!s) {
      s = createSocket("udp4");
      s.bind({ address: source, port: 0 });
      s.on("message", (msg) => {
        try {
          const id = dnsPacket.decode(msg).id;
          const pending = s.pending.get(id);
          if (pending) {
            s.pending.delete(id);
            pending();
          }
        } catch {
          // not a DNS answer
        }
      });
      s.on("error", () => {});
      s.pending = new Map();
      s.nextId = 1;
      this.dnsSockets.set(source, s);
    }
    return s;
  }

  newTag() {
    return (this.seq++).toString(36);
  }

  /** One GET of `/<token>/pixel.gif` from `source`; resolves when answered. */
  http(tokenId, source, group, extraHeaders = {}) {
    const tag = this.newTag();
    const e = { kind: "http", tokenId, source, group, sentAt: now() };
    this.events.set(tag, e);
    this.inFlight++;
    return new Promise((resolve) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: this.gateway.httpPort,
          path: `/${tokenId}/pixel.gif`,
          agent: this.agentFor(source),
          headers: { host: BASE_DOMAIN, "user-agent": `f0-bench/${this.run}/${tag}`, accept: "image/*", ...extraHeaders },
        },
        (res) => {
          res.resume();
          res.on("end", () => {
            e.status = res.statusCode;
            e.acceptedAt = now();
            this.inFlight--;
            resolve(e);
          });
        },
      );
      req.setTimeout(15_000, () => req.destroy(new Error("timeout")));
      req.on("error", (err) => {
        e.status = 0;
        e.error = err.message;
        this.inFlight--;
        resolve(e);
      });
      req.end();
    });
  }

  /** One A query for `b0<tag>.<token>.tokens.example.com` from `source`; resolves on the answer or after 5 s. */
  dns(tokenId, source, group) {
    const tag = this.newTag();
    const e = { kind: "dns", tokenId, source, group, sentAt: now() };
    this.events.set(tag, e);
    const s = this.dnsSocketFor(source);
    const id = s.nextId;
    s.nextId = (s.nextId % 65535) + 1;
    const query = dnsPacket.encode({ type: "query", id, flags: dnsPacket.RECURSION_DESIRED, questions: [{ type: "A", name: `b0${tag}.${tokenId}.${BASE_DOMAIN}` }] });
    this.inFlight++;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        s.pending.delete(id);
        e.status = 0;
        e.error = "no answer";
        this.inFlight--;
        resolve(e);
      }, 5_000);
      s.pending.set(id, () => {
        clearTimeout(timer);
        e.status = 200;
        e.acceptedAt = now();
        this.inFlight--;
        resolve(e);
      });
      s.send(query, this.gateway.dnsPort, "127.0.0.1");
    });
  }

  /**
   * Calls `send(i)` `rate` times a second for `seconds`, catching up every
   * 2 ms, with at most `maxInFlight` unanswered (what cannot be sent in time
   * is counted, not queued). Resolves to { sent, skipped, seconds,
   * achievedPerSecond } once every send is answered.
   */
  async atRate({ rate, seconds, send, maxInFlight = 2_000 }) {
    const started = now();
    const total = Math.round(rate * seconds);
    let sent = 0;
    let skipped = 0;
    const pending = [];
    await new Promise((done) => {
      const timer = setInterval(() => {
        const due = Math.min(total, Math.floor(((now() - started) / 1000) * rate));
        while (sent + skipped < due) {
          if (this.inFlight >= maxInFlight) {
            skipped++;
            continue;
          }
          pending.push(send(sent));
          sent++;
        }
        if (sent + skipped >= total) {
          clearInterval(timer);
          done();
        }
      }, 2);
    });
    const took = (now() - started) / 1000;
    await Promise.all(pending);
    return { sent, skipped, seconds: Math.round(took * 10) / 10, achievedPerSecond: Math.round(sent / took) };
  }

  /** The events of `group` (or all). */
  of(group) {
    return [...this.events.values()].filter((e) => group === undefined || e.group === group);
  }

  /** Waits until every accepted event of `group` is visible or `ms` passes; answers how many are still missing. */
  async drain(group, ms) {
    const deadline = now() + ms;
    for (;;) {
      const missing = this.of(group).filter((e) => e.status === 200 && e.visibleAt === undefined).length;
      if (missing === 0 || now() > deadline) return missing;
      await new Promise((r) => setTimeout(r, 50));
    }
  }

  /** Counts of `group`: sent, accepted by the gateway, recorded, missing, duplicates, distinct event ids. */
  tally(group) {
    const list = this.of(group);
    const accepted = list.filter((e) => e.status === 200);
    const recorded = accepted.filter((e) => e.visibleAt !== undefined);
    return {
      sent: list.length,
      accepted: accepted.length,
      notAccepted: list.length - accepted.length,
      recorded: recorded.length,
      shortfall: accepted.length - recorded.length,
      distinctEventIds: new Set(recorded.map((e) => e.eventId)).size,
      duplicates: list.reduce((n, e) => n + (e.duplicates ?? 0), 0),
    };
  }

  async close() {
    this.closing = true;
    // Wait for the poller to say it stopped, to exit, or 2 s. A poller that
    // already exited answers nothing: nothing to wait for. The timer is kept
    // referenced (and cleared): with the worker gone it is what keeps the
    // event loop alive until this settles (Node 22 ends a test otherwise).
    if (!this.pollerExited) {
      await new Promise((resolve) => {
        const timer = setTimeout(done, 2_000);
        function done() {
          clearTimeout(timer);
          resolve();
        }
        this.poller.on("message", (m) => m === "stopped" && done());
        this.poller.once("exit", done);
        this.poller.postMessage("stop");
      });
    }
    await this.poller.terminate();
    for (const a of this.agents.values()) a.destroy();
    for (const s of this.dnsSockets.values()) s.close();
  }
}
