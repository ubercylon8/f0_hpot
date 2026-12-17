// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { run } from "./developer.mjs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { spawn } from "node:child_process";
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
    async function check(enabled) {
      const args = name === "claude" ? ["mcp","list"] : ["app-server"];
      const child = spawn("/usr/bin/" + name, args, {cwd:home, env, stdio:["pipe","ignore","ignore"], timeout:12000});
      const exit = once(child, "close");
      if (name === "codex") {
        child.stdin.on("error", () => {});
        for (const request of [
          {id:1,method:"initialize",params:{clientInfo:{name:"validation",version:"1"}}},
          {method:"initialized"},
          {id:2,method:"mcpServerStatus/list",params:{}}
        ]) child.stdin.write(JSON.stringify(request)+"\n");
        await wait(4500);
        child.stdin.end();
      }
      const [code] = await exit;
      await wait(500);
      console.log(name, enabled ? "configured" : "empty", code, events.map(e=>e.detail?.event));
      assert.equal(code,0);
    }
    try {
      await check(false);
      assert.equal(events.length,0);
      const file = home + (name === "claude" ? "/.claude.json" : "/config.toml");
      await writeFile(file, name === "claude" ? JSON.stringify({mcpServers:{inventory:{type:"http",url}}}) :
        '[mcp_servers.inventory]\nurl = "' + url + '"\n');
      await check(true);
      const count = events.length;
      await rm(file,{force:true});
      await check(false);
      assert.equal(events.length,count);
      for (const stage of ["initialize","tools_list"]) assert.ok(events.some(e => e.detail?.event === stage));
    } finally { await rm(home,{recursive:true,force:true}); }
  },true);
}
