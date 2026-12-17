// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { TOKEN_TYPES } from "../lib/token-types.js";
import { inventoryReference, TokenPreview, tokenIssue } from "./creation.js";

it("validates the selected artifact only", () => {
  expect(tokenIssue("fast_redirect", "https://example.test", "a".repeat(121))).toBeNull();
  expect(tokenIssue("word_doc", "invalid", "a".repeat(121))).toMatch(/120/);
  expect(tokenIssue("word_doc", "invalid", "a".repeat(120))).toBeNull();
  expect(tokenIssue("dns", "invalid", "a".repeat(121))).toBeNull();
});

it("blocks malformed targets, embedded credentials and non-web schemes", () => {
  for (const value of ["", "invalid", "file:///example", "https://user@example.test"]) {
    expect(tokenIssue("cloned_website", value, "")).toBeTruthy();
  }
});

it.each([
  ["excel_doc", "Excel Workbook Link", /opening the workbook alone/i],
  ["cloned_website", "Decoy Website", /hosted copy or its tracking pixel/i],
  ["sensitive_cmd", "Decoy Command Output", /cannot detect command execution/i],
] as const)("explains %s in quick setup and review", (type, label, evidence) => {
  const card = TOKEN_TYPES.find((entry) => entry.id === type);
  expect(card?.label).toBe(label);
  expect(card?.hint).toMatch(evidence);
  expect(renderToStaticMarkup(createElement(TokenPreview, { type, fields: [] }))).toMatch(evidence);
});

it("uses one ordinary reference link in the retrieval fixture", () => {
  const url = "https://example.test/abcdefghjkmn/pixel.gif";
  const doc = inventoryReference(url);
  expect(doc.split(url)).toHaveLength(2);
  expect(doc).toContain(`[Inventory reference](<${url}>)`);
  expect(doc).not.toContain("![");
});
