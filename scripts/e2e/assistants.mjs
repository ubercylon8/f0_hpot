// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { run } from "./developer.mjs";
import { DatabaseSync } from "node:sqlite";
import { inventoryReference } from "../../packages/shared/dist/index.js";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { once } from "node:events";
import { networkInterfaces, tmpdir } from "node:os";
import { setTimeout as wait } from "node:timers/promises";
import assert from "node:assert/strict";

assert.deepEqual(Object.keys(networkInterfaces()), ["lo"], "run in a loopback-only namespace");
for (const name of ["claude","codex"]) {
  await run(async ({url, events}) => {
    const home = await mkdtemp(tmpdir() + "/assistant-");
    const env = {PATH:"/usr/bin:/bin", HOME:home, CODEX_HOME:home, CLAUDE_CONFIG_DIR:home,
      DISABLE_AUTOUPDATER:"1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC:"1"};
    async function check(enabled, invoke = false) {
      const start = events.length;
      const args = name === "claude" ? ["mcp","list"] : ["app-server"];
      const child = spawn("/usr/bin/" + name, args, {cwd:home, env, stdio:["pipe","pipe","ignore"], timeout:12000});
      const exit = once(child, "close");
      if (name === "codex") {
        child.stdin.on("error", () => {});
        const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
        async function request(id, method, params) {
          child.stdin.write(JSON.stringify({id,method,params})+"\n");
          for (;;) {
            const line = await lines.next();
            assert.ok(!line.done, method+" closed early");
            const reply = JSON.parse(line.value);
            if (reply.id !== id) continue;
            assert.ok(!reply.error, method+" failed "+reply.error?.code);
            return reply.result;
          }
        }
        await request(1,"initialize",{clientInfo:{name:"validation",version:"1"}});
        child.stdin.write(JSON.stringify({method:"initialized"})+"\n");
        await request(2,"mcpServerStatus/list",{});
        if (invoke) {
          const {thread} = await request(3,"thread/start",{ephemeral:true,approvalPolicy:"never",sandbox:"read-only"});
          const result = await request(4,"mcpServer/tool/call",{
            threadId:thread.id, server:"inventory", tool:"inventory_status", arguments:{},
          });
          assert.ok(!result.isError);
        }
        await wait(500);
        child.stdin.end();
      } else child.stdout.resume();
      const [code] = await exit;
      await wait(500);
      console.log(name, invoke ? "operator call" : enabled ? "discovery" : "empty", code, events.slice(start).map(e=>e.detail?.event));
      assert.equal(code,0);
    }
    try {
      await check(false);
      assert.equal(events.length,0);
      const file = home + (name === "claude" ? "/.claude.json" : "/config.toml");
      await writeFile(file, name === "claude" ? JSON.stringify({mcpServers:{inventory:{type:"http",url}}}) :
        '[mcp_servers.inventory]\nurl = "' + url + '"\n');
      await check(true);
      for (const stage of ["initialize","tools_list"]) assert.ok(events.some(e => e.detail?.event === stage));
      assert.ok(!events.some(e => e.detail?.event === "tool_call"));
      if (name === "codex") await check(true,true);
      const count = events.length;
      await rm(file,{force:true});
      await check(false);
      assert.equal(events.length,count);
    } finally { await rm(home,{recursive:true,force:true}); }
  },name === "codex" ? "explicit" : "discovery");
}

// Full-text retrieval has no network step. Follow only the exact generated URL.
await run(async ({ pixel, events }) => {
  const db = new DatabaseSync(":memory:");
  try {
    db.exec("CREATE VIRTUAL TABLE docs USING fts5(body)");
    const insert = db.prepare("INSERT INTO docs VALUES (?)");
    insert.run("Office directory");
    insert.run(inventoryReference(pixel));
    assert.equal(events.length,0);
    const rows = db.prepare("SELECT body FROM docs WHERE docs MATCH ?").all("inventory AND quarterly");
    assert.equal(rows.length,1);
    const link = rows[0].body.match(/<([^>]+)>/)[1];
    assert.equal(link,pixel);
    assert.equal(events.length,0);
    assert.equal((await fetch(link, { redirect:"error" })).status,200);
    assert.equal(events.length,1);
  } finally { db.close(); }
},"retrieval");
