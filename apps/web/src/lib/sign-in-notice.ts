// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { signInErrorCodeSchema, type SignInErrorCode } from "@f0/deception-shared";

const sentences: Record<SignInErrorCode, string> = {
  provider_error: "The identity provider could not complete the sign-in. Try again.",
  expired: "That sign-in attempt expired or was already used. Start again.",
  no_role: "Your account has no role in f0_hpot. Ask an administrator to grant one at the identity provider.",
  disabled: "Your account is disabled in f0_hpot. Ask an administrator.",
  step_up_stale: "The identity provider did not confirm a fresh sign-in, so nothing was confirmed. Try again.",
  step_up_mismatch: "The confirmation came from a different account, so nothing was confirmed.",
};

export type SignInNotice =
  | { kind: "error"; code: SignInErrorCode; sentence: string }
  | { kind: "stepped_up" };

export function takeSignInNotice(
  loc: Pick<Location, "pathname" | "search" | "hash">,
  history: Pick<History, "replaceState">,
): SignInNotice | null {
  const params = new URLSearchParams(loc.search);
  if (!params.has("sign_in_error") && !params.has("step_up")) return null;
  const error = params.get("sign_in_error");
  const confirmed = params.get("step_up") === "ok";
  params.delete("sign_in_error");
  params.delete("step_up");
  const query = params.toString();
  history.replaceState("state" in history ? history.state : null, "",
    loc.pathname + (query ? "?" + query : "") + loc.hash);
  if (error === null) return confirmed ? { kind: "stepped_up" } : null;
  const code = signInErrorCodeSchema.safeParse(error);
  return code.success ? { kind: "error", code: code.data, sentence: sentences[code.data] } : null;
}
