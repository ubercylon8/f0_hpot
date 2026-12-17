// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { expect, test } from "vitest";
import type { Incident } from "../api.js";
import { clientEvidence } from "./client-evidence.js";

const row = {token:"t",type:"mcp_config"};
function hit(stage:string, severity:Incident["severity"]="medium"):Incident {
  return { acknowledged:false, seenAt:"2026-12-17T00:00:00Z", id:stage, tokenId:"t", receivedAt:"2026-12-17T00:00:00Z", severity,
    event:{kind:"http",detail:{event:stage,extra:"private"}} };
}
test("counts discovery separately and ties a fixture to its exact call",()=>{
  const report = clientEvidence(row,[hit("initialize"),hit("tools_list"),hit("tool_call","high"),
    {...hit("tool_call","high"),tokenId:"another"}],[
    {client:"private",incidentId:"tool_call",outcome:"fixture",checkedAt:"now"},
    {client:"private",incidentId:null,outcome:"missed",checkedAt:"later"},
  ]);
  expect(report.counts).toHaveLength(3);
  expect(report.events.map(e=>e.checks)).toEqual([[],[],["fixture"]]);
  expect(report.unlinked).toEqual([{outcome:"missed",checkedAt:"later"}]);
  expect(JSON.stringify(report)).not.toContain("private");
});
test("does not promote unrelated, agent-reported or low severity activity",()=>{
  const hits = [hit("tool_call","low"),hit("marker_matched","high"),{...hit("tool_call","high"),agentId:"agent"}];
  expect(clientEvidence(row,hits,[]).counts).toEqual([["Other activity",3]]);
  expect(clientEvidence({...row,type:"api_bearer"},hits,[]).counts).toContainEqual(["Synthetic API marker matched",1]);
});
