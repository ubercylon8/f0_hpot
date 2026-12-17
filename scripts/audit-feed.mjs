// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
// One audit export record per line. Only projected events leave the collector.
import { pathToFileURL } from "node:url";
import { projectWatch, watchConfigSchema, tokenIdSchema } from "../packages/shared/dist/index.js";

export async function feed(input, token, submit) {
  const config = watchConfigSchema.parse(token.config);
  const id = tokenIdSchema.parse(token.id);
  const counts = { matched: 0, imported: 0, duplicate: 0, ignored: 0, invalid: 0 };
  async function processLine(bytes) {
    if (!bytes.length) return;
    let record;
    try { record = JSON.parse(bytes.toString("utf8")); }
    catch { counts.invalid++; return; }
    const event = projectWatch(id, config, record);
    if (!event) { counts.ignored++; return; }
    counts.matched++;
    if (submit) {
      const result = await submit({ tokenId: id, event });
      if (result.duplicate) counts.duplicate++;
      else counts.imported++;
    }
  }
  let buffer = Buffer.alloc(0);
  for await (const chunk of input) {
    let rest = Buffer.from(chunk);
    while (rest.length) {
      const newline = rest.indexOf(10);
      const end = newline < 0 ? rest.length : newline;
      if (buffer.length + end > 262144) throw new Error("record too large");
      buffer = Buffer.concat([buffer, rest.subarray(0, end)]);
      if (newline < 0) break;
      await processLine(buffer);
      buffer = Buffer.alloc(0);
      rest = rest.subarray(end + 1);
    }
  }
  await processLine(buffer);
  return counts;
}

async function main() {
  const [id, mode, extra] = process.argv.slice(2);
  if (!tokenIdSchema.safeParse(id).success || extra || !["--preview", "--submit"].includes(mode)) {
    throw new Error("usage");
  }
  const origin = new URL(process.env.F0_API_BASE_URL);
  const key = process.env.F0_API_TOKEN;
  if (!key || origin.username || origin.password || origin.search || origin.hash || origin.pathname !== "/" ||
      !(origin.protocol === "https:" || (origin.protocol === "http:" && origin.hostname === "127.0.0.1"))) throw new Error("configuration");
  async function api(path, payload) {
    const res = await fetch(new URL("/api/v1/" + path, origin), {
      method: payload ? "POST" : "GET", redirect: "error", signal: AbortSignal.timeout(15000),
      headers: { authorization: "Bearer " + key, "content-type": "application/json" },
      body: payload ? JSON.stringify(payload) : undefined,
    });
    if (!res.ok) throw new Error("request refused");
    return res.json();
  }
  const token = await api("tokens/" + id);
  if (token.id !== id || token.type !== "audit_watch" || token.status !== "active") throw new Error("inactive");
  const result = await feed(process.stdin, token, mode === "--submit" ? data => api("incidents", data) : null);
  console.log(JSON.stringify(result));
  if (result.invalid) process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => {
    console.error("Audit feed stopped. Check F0_API_BASE_URL, F0_API_TOKEN, token ID, mode (--preview or --submit) and record size. Earlier matches may have committed.");
    process.exitCode = 1;
  });
}
