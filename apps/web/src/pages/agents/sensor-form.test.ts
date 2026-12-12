// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// A sensor save refused because a decoy file names a cloud token a
// breadcrumb holds (409 cloud_token_in_use) is shown at that file's token.

import { describe, expect, it } from "vitest";
import { ApiError } from "../../api.js";
import { placeRefusal, placedSaveRefusal, type SensorRowState } from "./sensor-form.js";

const row: SensorRowState = {
  kind: "smb",
  enabled: true,
  port: "",
  path: "",
  label: "",
  token_id: "",
  persona: "",
  domain: "",
  hostname: "",
  banner: "",
  stored: {},
  share: "files",
  files: [
    { name: "notes.txt", text: "x" },
    { name: "plan.docx", token_id: "abcdefabcdef" },
  ],
  advanced: false,
};

describe("a sensor save's refusals", () => {
  it("a 409 cloud_token_in_use is placed like a 400, at the file's token", () => {
    const message =
      'sensor "smb" file "plan.docx": a breadcrumb already carries the key of cloud token abcdefabcdef (planted now, or at some time before): a key is planted in one place only; make a new cloud token for this file';
    const err = new ApiError(409, message, "cloud_token_in_use");
    expect(placedSaveRefusal(err)).toBe(true);
    expect(placeRefusal(err.detail, [row])).toEqual({ row: 0, field: "file.1.token", message });
  });

  it("other answers are not placed: a 409 of another code, a 500, a plain error", () => {
    expect(placedSaveRefusal(new ApiError(409, "x", "agent_too_old"))).toBe(false);
    expect(placedSaveRefusal(new ApiError(500, "x", "internal"))).toBe(false);
    expect(placedSaveRefusal(new Error("x"))).toBe(false);
    expect(placedSaveRefusal(new ApiError(400, "x", "Bad Request"))).toBe(true);
    expect(placedSaveRefusal(new ApiError(409, "x", "breadcrumb_path"))).toBe(true);
  });
});
