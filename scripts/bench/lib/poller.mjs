/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A worker thread that watches the incidents table for the bench's own
 * events and says when each became visible, i.e. committed. It reads the
 * database read-only through a connection of its own (WAL: a reader never
 * blocks the API's writer), every `everyMs`, the rows after the last rowid
 * it saw. A bench event is tagged: an HTTP one by its user agent
 * `f0-bench/<run>/<tag>`, a DNS one by its first label `b0<tag>`.
 *
 * workerData: { dbPath, run, everyMs, fromRowid }. Posts arrays of
 * [tag, visibleAtMs, eventId, severity, tokenId]; answers "stop" with a
 * final "stopped".
 */
import { parentPort, workerData } from "node:worker_threads";
import { Database } from "./api-modules.mjs";

const { dbPath, run, everyMs, fromRowid } = workerData;
const db = new Database(dbPath, { readonly: true, fileMustExist: true });
const next = db.prepare(
  "SELECT rowid AS r, event_id AS e, severity AS s, token_id AS t, " +
    "json_extract(event, '$.http.userAgent') AS ua, json_extract(event, '$.dns.queryName') AS qn " +
    "FROM incidents WHERE rowid > ? ORDER BY rowid LIMIT 20000",
);
const uaPrefix = `f0-bench/${run}/`;
let last = fromRowid;
let stopping = false;
const now = () => performance.timeOrigin + performance.now();

function poll() {
  for (;;) {
    const rows = next.all(last);
    if (rows.length === 0) return;
    const at = now();
    const out = [];
    for (const row of rows) {
      last = row.r;
      let tag = null;
      if (typeof row.ua === "string" && row.ua.startsWith(uaPrefix)) tag = row.ua.slice(uaPrefix.length);
      else if (typeof row.qn === "string" && row.qn.startsWith("b0")) tag = row.qn.slice(2, row.qn.indexOf("."));
      if (tag !== null) out.push([tag, at, row.e, row.s, row.t]);
    }
    if (out.length > 0) parentPort.postMessage(out);
    if (rows.length < 20000) return;
  }
}

parentPort.on("message", (m) => {
  if (m === "stop") {
    stopping = true;
    poll();
    db.close();
    parentPort.postMessage("stopped");
  }
});

(function loop() {
  if (stopping) return;
  try {
    poll();
  } catch (err) {
    parentPort.postMessage({ error: err instanceof Error ? err.message : String(err) });
  }
  setTimeout(loop, everyMs);
})();
