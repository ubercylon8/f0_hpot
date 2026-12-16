// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { expect, it } from "vitest";
import spec from "../../../../../docs/openapi.json";
import { collection, example, languages, operations, search } from "./contract.js";

const ops = operations(spec);

it("indexes the installed contract and combines terms across method, route and permission", () => {
  expect(ops).toHaveLength(Object.values(spec.paths).flatMap(row => Object.keys(row)).length);
  expect(search(ops, "workflow PATCH incidents:triage")).toHaveLength(1);
  expect(search(ops, "no-such-route")).toEqual([]);
});

it("exports only key-capable requests and keeps secrets out of the collection", () => {
  const result = collection(ops, "https://console.example.test");
  expect(result.variable[1]?.value).toBe("");
  const rows = result.item.flatMap(g => g.item);
  expect(rows.length).toBe(ops.filter(op => op.permission).length);
  expect(rows.every(r => !r.request.url.raw.includes("/internal/"))).toBe(true);
  expect(rows.find(r => r.request.url.raw.endsWith("/workflow"))?.request.url.variable).toEqual([{ key: "id", value: "" }]);
});

it("builds file-backed examples, saves PDF bytes and omits bearer examples for service-only routes", () => {
  for (const lang of languages) {
    expect(example(search(ops, "PATCH workflow")[0]!, lang)).toContain("request.json");
    expect(example(search(ops, "executive.pdf")[0]!, lang)).toContain("executive.pdf");
    expect(example(search(ops, "internal/gateway-status")[0]!, lang)).toBe("");
  }
});
