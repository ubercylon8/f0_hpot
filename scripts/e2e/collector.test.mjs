// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { test } from "node:test";
import assert from "node:assert/strict";
import { collect } from "../ops/collector.mjs";
import { records, requestPage } from "../ops/providers.mjs";
import { mkdtemp, rm, readFile, writeFile, utimes } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

test("bounded retry, fail closed on bad cursor or bearer redirect", async () => {
  let count=0;
  const page=await requestPage("https://example.invalid","fixture",async (_,opts)=>{
    assert.equal(opts.redirect,"error");
    if (!count++) return new Response("",{status:429,headers:{"retry-after":"2"}});
    return Response.json({value:[]});
  },ms=>assert.equal(ms,2000));
  assert.deepEqual(page.data.value,[]);
  await assert.rejects(Array.fromAsync(records({source:"entra"},0,1,async()=>({data:{value:[],"@odata.nextLink":"https://example.invalid/"}}))),/unexpected/);
  await assert.rejects(Array.fromAsync(records({source:"slack"},0,1,async()=>({data:{ok:false}}))));
});

for (const source of ["entra","saml","slack","drive","m365"]) test("two pages "+source,async()=>{
  let pages=0;
  const scope="00000000-0000-0000-0000-000000000000";
  const result=await Array.fromAsync(records({source,scope},0,1,async url=>{
    if (url.pathname.includes("/audit/blob")) return {data:[{CreationTime:"2026-01-01T00:00:00"}]};
    const more=++pages===1;
    const next=more?url.href+"&next=1":null;
    if (source==="m365") return {data:[{contentUri:url.origin+"/api/v1.0/"+scope+"/activity/feed/audit/blob"}],next};
    if (source==="drive") return {data:{items:[{}],nextPageToken:more?"two":null}};
    if (source==="slack") return {data:{entries:[{}],response_metadata:{next_cursor:more?"two":null}}};
    return {data:{value:[{}],"@odata.nextLink":next}};
  }));
  assert.equal(result.length,2);
  if (source==="m365") assert.ok(result[0].CreationTime.endsWith("Z"));
  if (source==="saml") assert.equal(result[0].directoryId,scope);
});

test("mapping reconnect, private fields and restart after failure",async t=>{
  const dir=await mkdtemp(join(tmpdir(),"watch-"));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const id="abc23456",resource="\\\\host\\test", scope="lab";
  const row={Computer:scope,RemotePath:resource,LocalPath:"Q:",TimeCreated:new Date().toISOString(),Status:"OK",actor:"private"};
  let calls=0;
  const api=async (path,body)=>{
    if (!body) return {id,status:"active",type:"audit_watch",config:{source:"mapping",scope,resource}};
    assert.ok(!JSON.stringify(body).includes("private"));
    if (++calls===1) throw Error("offline");
    return {duplicate:false};
  };
  const run=(input=[JSON.stringify(row)])=>collect({dir,id,api,input});
  await assert.rejects(run(),/offline/);
  await assert.rejects(readFile(join(dir,id+".json")),/ENOENT/);
  assert.equal((await run()).imported,1);
  assert.equal((await run()).imported,0);
  await run([]);
  assert.equal((await run()).imported,1);
  assert.equal(calls,3);
});

test("gzip CloudTrail export only submits scoped reads",async t=>{
  const dir=await mkdtemp(join(tmpdir(),"trail-"));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const id="abc23456";
  await writeFile(join(dir,"data.json.gz"),gzipSync(JSON.stringify({Records:[{},{
    eventSource:"s3.amazonaws.com",eventName:"GetObject",recipientAccountId:"account",requestParameters:{bucketName:"test"},eventTime:new Date().toISOString()}]})));
  await utimes(join(dir,"data.json.gz"), new Date(0), new Date(0));
  const result=await collect({dir,id,inbox:dir,now:Date.now()+1000,api:async(_,body)=>body?{duplicate:false}:
    {id,type:"audit_watch",status:"active",config:{source:"s3",resource:"test",scope:"account"}}});
  assert.equal(result.imported,1);
});

test("long retry delay leaves work for the next poll", async () => {
  await assert.rejects(requestPage("https://example.invalid","fixture",
    async () => new Response("", { status: 429, headers: { "retry-after":"120" } })), /retry later/);
});
