// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
// Run in a private network namespace with loopback up, after pnpm build.
// Pass a Python interpreter with mcp and kubernetes. Requires OpenSSL,
// LibreOffice and pdftotext. No external account or cluster is used.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFile, writeFile, mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:https";
import { request } from "node:http";
import { fileURLToPath } from "node:url";
import { inventoryReference } from "../../packages/shared/dist/index.js";
import { run } from "./developer.mjs";

const python = process.argv[2] ?? "python3";
const dir = await mkdtemp(join(tmpdir(), "client-matrix-"));
async function command(name, args, input = "") {
  const child = spawn(name, args, {
    cwd: dir, env: { PATH: process.env.PATH, HOME: dir, LANG: "C.UTF-8", NO_PROXY: "*" },
    stdio: ["pipe", "ignore", "ignore"], timeout: 45000,
  });
  child.stdin.on("error", () => {});
  child.stdin.end(input);
  const [code] = await once(child, "close");
  assert.equal(code, 0, `${name} failed. Check client dependencies.`);
}
try {
  const ca = join(dir, "cert.pem");
  const key = join(dir, "tls.key");
  await command("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", ca,
    "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"]);
  await run(async ({ url, baseURL, apiKey, pixel, events, create, inject, fixture }) => {
    const backend = new URL(url);
    const tls = createServer({ cert: await readFile(ca), key: await readFile(key) }, (req, res) => {
      const upstream = request({ hostname: "127.0.0.1", port: backend.port, method: req.method,
        path: req.url, headers: req.headers }, response => {
        res.writeHead(response.statusCode, response.headers);
        response.pipe(res);
      });
      upstream.on("error", () => res.destroy());
      req.pipe(upstream);
    });
    tls.listen(0, "127.0.0.1");
    await once(tls, "listening");
    try {
      for (const [type, name] of [["excel_doc", "figures.xlsx"], ["word_doc", "quarterly_report.docx"], ["pdf_doc", "report.pdf"]]) {
        const token = await create(type);
        const file = await inject("/tokens/" + token.id + "/files/0");
        assert.equal(file.statusCode, 200);
        await writeFile(join(dir, name), file.rawPayload);
        const output = type === "pdf_doc" ? "report.txt" : name.split(".")[0] + ".pdf";
        if (type === "pdf_doc") await command("pdftotext", [name, output]);
        else await command("libreoffice", ["--headless", "--convert-to", "pdf", "--outdir", dir, name]);
        assert.ok((await stat(join(dir, output))).size);
        assert.equal(events.length, 0, "unexpected background fetch during headless rendering");
      }
      const saved = process.env.F0_GATEWAY_ORIGIN;
      process.env.F0_GATEWAY_ORIGIN = "https://127.0.0.1:" + tls.address().port;
      const kube = await create("kubeconfig");
      process.env.F0_GATEWAY_ORIGIN = saved;
      const config = await fixture(kube);
      const doc = inventoryReference(pixel);
      await command(python, [fileURLToPath(new URL("./client-matrix.py", import.meta.url))], JSON.stringify({ url, config, ca, doc }));
      assert.equal(events.filter(e => e.http.path.endsWith("/pixel.gif")).length, 0);
      for (const stage of ["initialize", "tools_list", "tool_call"]) {
        assert.equal(events.filter(e => e.detail?.event === stage).length, 1);
      }
      for (const marker of ["private-fixture", apiKey]) {
        const response = await fetch(baseURL + "/models", { headers: { authorization: "Bearer " + marker } });
        assert.equal(response.status, 401);
      }
      assert.equal((await fetch(doc.match(/<([^>]+)>/)[1])).status, 200);
      const hits = (await inject("/incidents?token_id=" + kube.id)).json();
      assert.equal(hits[0]?.event.detail.event, "marker_matched");
    } finally {
      tls.close();
      tls.closeAllConnections();
    }
  });
} finally {
  await rm(dir, { recursive: true, force: true });
}
