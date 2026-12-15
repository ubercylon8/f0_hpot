// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { HOST_PATH_REFUSAL_WORDS, HOST_WRITE_REFUSAL_WORDS, breadcrumbRefusedByApi } from "./host-writes.js";

describe("the deny-list words", () => {
  it("name the cloud tools' configuration the console never writes", () => {
    for (const words of [HOST_PATH_REFUSAL_WORDS.denied, HOST_WRITE_REFUSAL_WORDS.denied]) {
      for (const place of [".aws/config", ".aws/cli", ".azure/config", ".azure/cliextensions"]) expect(words).toContain(place);
    }
  });
});

describe("breadcrumbRefusedByApi", () => {
  it("knows the API's own refusals of a delivery, a paused or revoked cloud token's among them", () => {
    for (const text of [
      "its cloud token is paused: its key is not planted until the token is active again (a file already planted stays planted, and watched)",
      "its cloud token is revoked: its key is not planted until the token is active again (a file already planted stays planted, and watched)",
      "refused by the host path rules: denied",
      "no file is stored for this breadcrumb: retire it and plant a new one",
      "the stored file does not open: retire this breadcrumb and plant a new one",
    ]) {
      expect(breadcrumbRefusedByApi(text), text).toBe(true);
    }
  });

  it("an agent's refusal is the agent's", () => {
    expect(breadcrumbRefusedByApi("path refused (exists_not_ours): a file is at /home/alice/x that this agent did not create")).toBe(false);
    expect(breadcrumbRefusedByApi("not_ours: x")).toBe(false);
    expect(breadcrumbRefusedByApi("")).toBe(false);
  });
});
