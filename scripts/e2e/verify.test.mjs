// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import test from "node:test";
import assert from "node:assert/strict";
import { verify } from "../ops/verify.mjs";

for (const state of ["sent","missing","missed"]) test("validation " + state, async () => {
  const hits = [], checks = [];
  const api = async path => {
    if (path.endsWith("/checks")) return checks.push(path);
    if (path.endsWith("/incidents")) return hits;
    if (path.includes("deliveries")) return [{incidentId:state === "sent" ? "hit" : "other",kind:"incident",status:"sent"}];
    return {status:"active",checks:[{client:"lab",outcome:"fixture"}]};
  };
  const result = await verify(api,{token:"abc23456",stage:"http",severity:"medium",client:"lab",channel:"ch1",timeout:0},
    () => hits.push({id:"hit",tokenId:"abc23456",receivedAt:new Date().toISOString(),severity:state === "missed" ? "low":"medium",event:{kind:"http"}}));
  assert.equal(checks.length,1);
  assert.equal(result.passed,state === "sent");
  assert.equal(result.regression,state === "missed");
});
