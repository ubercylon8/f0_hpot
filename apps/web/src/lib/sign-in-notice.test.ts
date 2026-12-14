// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { expect, it, vi } from "vitest";
import { takeSignInNotice } from "./sign-in-notice";

function read(search: string) {
  const replaceState = vi.fn();
  const notice = takeSignInNotice({ pathname: "/settings", search: "?q=1&" + search, hash: "#people" }, { replaceState });
  expect(replaceState).toHaveBeenCalledTimes(1);
  expect(replaceState).toHaveBeenCalledWith(null, "", "/settings?q=1#people");
  return notice;
}

it("takes the fixed sentence and removes both parameters", () => {
  expect(read("sign_in_error=disabled&step_up=ok")).toEqual({
    kind: "error", code: "disabled", sentence: "Your account is disabled in f0_hpot. Ask an administrator.",
  });
});
it.each(["sign_in_error=unknown", "sign_in_error=<script>", "sign_in_error=constructor", "step_up=no"])(
  "discards %s", search => expect(read(search)).toBeNull(),
);
it("recognises only successful confirmation", () => {
  expect(read("step_up=ok")).toEqual({ kind: "stepped_up" });
});
it("leaves an ordinary address alone", () => {
  const replaceState = vi.fn();
  expect(takeSignInNotice(new URL("https://example.com/"), { replaceState })).toBeNull();
  expect(replaceState).not.toHaveBeenCalled();
});
