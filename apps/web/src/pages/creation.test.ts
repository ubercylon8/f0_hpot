// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { expect, it } from "vitest";
import { tokenIssue } from "./creation.js";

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
