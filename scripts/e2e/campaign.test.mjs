// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import {test} from "node:test";
import assert from "node:assert/strict";
import {preview, apply, refresh, csv} from "../ops/campaign.mjs";

const agent = "agt_0123456789abcdef";
const plan = {tag:"campaign-lab",owner:"ops",pack:"Knowledge base",expires:"2099-01-01T00:00:00.000Z",
  hosts:[{agent,directory:"/home/lab/fixtures"}]};
const host = {id:agent,hostname:"lab",platform:"linux/amd64",version:"1",status:"online",
  approval:"approved",sensors:[],lastSeenAt:null,hostWrites:{state:"ok",entries:0}};
const token = "abc23456", deployment = "cmp_abcdefgh2345";
const api = async path => path.startsWith("tokens?") ? {tokens:[]} : host;

test("approval binds the eligible hosts and no queue response is retried blindly",async()=>{
  const state=await preview(api,plan,"console");
  assert.equal(state.rows[0].status,"ready");
  const writes=[];
  const act=async path=>{
    writes.push(path);
    if(path==="tokens") return {id:token};
    throw Error("timeout");
  };
  await assert.rejects(apply(act,state,"stale",async()=>{}));
  assert.equal(writes.length,0);
  await apply(act,state,state.approval,async()=>{});
  assert.equal(state.rows[0].status,"inspect-queue");
  await assert.rejects(apply(act,state,state.approval,async()=>{}));
  assert.equal(writes.length,2);
});

test("preview refuses unsafe paths, duplicate hosts and pending approval",async()=>{
  await assert.rejects(preview(api,{...plan,hosts:[...plan.hosts,...plan.hosts]},"console"));
  assert.equal((await preview(api,{...plan,hosts:[{agent,directory:"/etc/cron.d"}]},"console")).rows[0].status,"ineligible");
  const pending=path=>path.startsWith("tokens?")?api(path):{...host,approval:"pending"};
  assert.equal((await preview(pending,plan,"console")).rows[0].status,"ineligible");
});

test("retirement preserves existing files, rejects changed bindings and escapes CSV cells",async()=>{
  const state=await preview(api,plan,"console");
  Object.assign(state.rows[0],{token,deployment});
  let placement="other";
  const fetch=async path=>{
    if(path==="tokens/"+token) return {type:"web_bug",tags:[plan.tag],placement,status:"paused"};
    if(path.endsWith("/deployments")) return [{id:deployment,tokenId:token,targetDir:plan.hosts[0].directory,status:"done",note:"already_present"}];
    throw Error("unexpected write");
  };
  await refresh(fetch,state,true);
  assert.equal(state.rows[0].status,"inspect-binding");
  placement=agent;
  await refresh(fetch,state,true);
  assert.equal(state.rows[0].status,"preserved");
  assert.ok(!csv([{agent:"=formula"}]).includes("="));
});
