// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { expect, test } from "vitest";
import { timeline } from "./investigate.js";
import type { TokenRow, Incident } from "../api.js";
function row(id:string, placement:string, minute:number, tag="pack") {
  return {token:{id,placement,tags:[tag]} as TokenRow,hits:[{tokenId:id, id, receivedAt:new Date(minute*60000).toISOString(),
    event:{kind:"http",sourceIp:"127.0.0.1",detail:{event:"tool_call",secret:"omitted"}}} as unknown as Incident]};
}
test("placement plus time, never IP alone, links evidence and leaves details out", () => {
  const a=row("a","one",1);
  const result=timeline([row("b","one",16),a,row("c","one",2,"other")],"pack");
  expect(result.rows.map(r=>r.token)).toEqual(["a","b"]);
  expect(result.overlap).toBe(true);
  expect(JSON.stringify(result)).not.toContain("omitted");
  expect(timeline([a,row("b","two",2)],"pack").overlap).toBe(false);
  expect(timeline([a,row("b","one",17)],"pack").overlap).toBe(false);
});
