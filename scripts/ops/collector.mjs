// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { readFile, rename, writeFile, mkdtemp, stat, rm, opendir } from "node:fs/promises";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import { tokenIdSchema, watchConfigSchema, projectWatch } from "../../packages/shared/dist/index.js";
import { consoleClient } from "./api.mjs";
import { records, requestPage } from "./providers.mjs";
import { feed } from "../audit-feed.mjs";

async function* trail(dir, start, end) {
  for await (const file of await opendir(dir)) {
    if (!file.isFile() || !file.name.endsWith(".json.gz")) continue;
    const path = join(dir,file.name);
    const meta = await stat(path);
    // A transfer can preserve old mtime. Local inode changes also mark arrival.
    if (meta.ctimeMs < start || meta.ctimeMs > end) continue;
    if (meta.size > 8388608) throw Error("oversize");
    const data = JSON.parse(gunzipSync(await readFile(path),{maxOutputLength:33554432}).toString());
    if (!Array.isArray(data.Records)) throw Error("invalid trail");
    yield* data.Records;
  }
}
async function save(file,value) {
  const dir = await mkdtemp(file+".");
  try {
    await writeFile(join(dir,"state"),JSON.stringify(value),{mode:0o600});
    await rename(join(dir,"state"),file);
  } finally { await rm(dir,{recursive:true,force:true}); }
}
export async function collect({id,dir,api,get,input=process.stdin,inbox,now=Date.now()}) {
  tokenIdSchema.parse(id);
  const token = await api("tokens/"+id);
  if (token.id !== id || token.type !== "audit_watch" || token.status !== "active") throw Error("inactive");
  const config = watchConfigSchema.parse(token.config);
  const binding = createHash("sha256").update(JSON.stringify(config)).digest("hex");
  const file = join(dir,id+".json");
  let previous;
  try { previous = JSON.parse(await readFile(file,"utf8")); }
  catch (e) { if (e.code !== "ENOENT") throw e; }
  if (previous && (previous.binding !== binding || !Number.isSafeInteger(previous.through) || previous.through > now)) throw Error("checkpoint");
  const start = (previous?.through ?? now-3300000)-300000;
  const end = Math.min(now,start+3600000);
  let imported = 0, duplicates = 0, seen = 0, present = false;
  async function submit({event}) {
    if (config.source === "mapping") {
      present = true;
      if (previous?.present) return {duplicate:true};
    }
    const result = await api("incidents",{tokenId:id,event});
    if (result.duplicate) duplicates++; else imported++;
    return result;
  }
  if (["smb","mapping"].includes(config.source)) {
    const count = await feed(input,token,submit);
    if (count.invalid) throw Error("invalid export");
    seen = count.matched+count.ignored;
  } else {
    const source = config.source === "s3" ? trail(inbox,start,end) : records(config,start,end,get);
    for await (const row of source) {
      seen++;
      const event = projectWatch(id,config,row);
      if (event) await submit({event});
    }
  }
  const state = {id,binding,through:["smb","mapping"].includes(config.source)?now:end, present,seen,imported,duplicates,lastSuccess:now};
  await save(file,state);
  return state;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [id,dir,inbox] = process.argv.slice(2);
    const root = process.env.CREDENTIALS_DIRECTORY;
    async function secret(name) {
      const value = (await readFile(join(root,name),"utf8")).trim();
      if (!value) throw Error("empty");
      return value;
    }
    if (root) process.env.F0_API_TOKEN = await secret("console");
    const api = consoleClient();
    const result = await collect({id,dir,inbox,api,get:async url=>{
      const bearer = root ? await secret("provider") : process.env.F0_PROVIDER_BEARER;
      if (!bearer) throw Error("missing bearer");
      return requestPage(url,bearer);
    }});
    console.log(JSON.stringify(result));
  } catch { console.error("Collection stopped. Verify token, source, credentials and state directory. Checkpoint unchanged."); process.exitCode=1; }
}
