// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, StepUpRequiredError, UnauthorizedError } from "../api.js";
import { stepUpQuestion, withStepUp } from "./step-up.js";

afterEach(() => {
  vi.restoreAllMocks();
});

const refused = () => new StepUpRequiredError("Confirm your access key to continue.");

/** A run that is refused for a step-up `times` times, then answers "revealed". */
function runRefused(times: number) {
  let left = times;
  return vi.fn(async () => {
    if (left > 0) {
      left--;
      throw refused();
    }
    return "revealed";
  });
}

describe("withStepUp", () => {
  it("runs once when no step-up is asked for", async () => {
    const stepUp = vi.spyOn(api, "stepUp").mockResolvedValue();
    const ask = vi.fn(async () => "f0k_typed");
    const run = runRefused(0);
    await expect(withStepUp(run, ask)).resolves.toBe("revealed");
    expect(run).toHaveBeenCalledTimes(1);
    expect(ask).not.toHaveBeenCalled();
    expect(stepUp).not.toHaveBeenCalled();
  });

  it("asks for the key, confirms it with the key typed, and runs once more", async () => {
    const stepUp = vi.spyOn(api, "stepUp").mockResolvedValue();
    const ask = vi.fn(async () => "f0k_typed");
    const run = runRefused(1);
    await expect(withStepUp(run, ask)).resolves.toBe("revealed");
    expect(ask).toHaveBeenCalledTimes(1);
    expect(stepUp).toHaveBeenCalledTimes(1);
    expect(stepUp).toHaveBeenCalledWith("f0k_typed");
    expect(run).toHaveBeenCalledTimes(2);
  });

  it("rethrows the refusal when the dialog is cancelled, sending nothing", async () => {
    const stepUp = vi.spyOn(api, "stepUp").mockResolvedValue();
    const run = runRefused(1);
    await expect(withStepUp(run, async () => null)).rejects.toBeInstanceOf(StepUpRequiredError);
    expect(stepUp).not.toHaveBeenCalled();
    expect(run).toHaveBeenCalledTimes(1);
  });

  it("does not loop: a second refusal after a confirmed key is thrown", async () => {
    vi.spyOn(api, "stepUp").mockResolvedValue();
    const ask = vi.fn(async () => "f0k_typed");
    const run = runRefused(5);
    await expect(withStepUp(run, ask)).rejects.toBeInstanceOf(StepUpRequiredError);
    expect(run).toHaveBeenCalledTimes(2);
    expect(ask).toHaveBeenCalledTimes(1);
  });

  it("any other failure passes through without asking", async () => {
    const stepUp = vi.spyOn(api, "stepUp").mockResolvedValue();
    const ask = vi.fn(async () => "f0k_typed");
    const failure = new ApiError(429, "rate_limited", "rate_limited");
    await expect(withStepUp(async () => Promise.reject(failure), ask)).rejects.toBe(failure);
    expect(ask).not.toHaveBeenCalled();
    expect(stepUp).not.toHaveBeenCalled();
  });

  it("a key the API refuses is asked for again, with the API's words, until it is right or cancelled", async () => {
    const wrong = new Error("That is not the key this session was signed in with.");
    const stepUp = vi.spyOn(api, "stepUp").mockRejectedValueOnce(wrong).mockResolvedValueOnce();
    const ask = vi.fn<(failure?: string) => Promise<string | null>>();
    ask.mockResolvedValueOnce("f0k_wrong").mockResolvedValueOnce("f0k_right");
    const run = runRefused(1);
    await expect(withStepUp(run, ask)).resolves.toBe("revealed");
    expect(ask.mock.calls).toEqual([[], [wrong.message]]);
    expect(stepUp.mock.calls).toEqual([["f0k_wrong"], ["f0k_right"]]);
    expect(run).toHaveBeenCalledTimes(2);

    // Cancelled after a refused key: the step-up refusal, and no run.
    vi.spyOn(api, "stepUp").mockRejectedValue(wrong);
    const cancel = vi.fn<(failure?: string) => Promise<string | null>>();
    cancel.mockResolvedValueOnce("f0k_wrong").mockResolvedValueOnce(null);
    const again = runRefused(1);
    await expect(withStepUp(again, cancel)).rejects.toBeInstanceOf(StepUpRequiredError);
    expect(again).toHaveBeenCalledTimes(1);
  });

  it("a session gone meanwhile is not asked again: the sign-in screen takes over", async () => {
    const gone = new UnauthorizedError();
    vi.spyOn(api, "stepUp").mockRejectedValue(gone);
    const ask = vi.fn(async () => "f0k_typed");
    await expect(withStepUp(runRefused(1), ask)).rejects.toBe(gone);
    expect(ask).toHaveBeenCalledTimes(1);
  });
});

// Minting a key from a session asks for step-up too (the API's POST
// /auth/keys declares it): the keys page runs api.createAuthKey through
// withStepUp with the dialog's ask. Here through the real request path,
// with fetch answering as the API does.
describe("creating an access key", () => {
  const input = { label: "laptop", role: "analyst" as const };
  const created = { id: "key_1", label: "laptop", role: "analyst", expiresAt: null, key: "f0k_new" };
  const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const stepUpRequired = () => json(401, { error: "step_up_required", message: "Confirm your access key to continue." });

  /** fetch answering each POST /auth/keys from `mints` in turn, and every step-up with 204. */
  function stubApi(mints: (() => Response)[]) {
    const calls: { url: string; body: unknown }[] = [];
    let mint = 0;
    const fetch = vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, body: init?.body === undefined ? undefined : JSON.parse(String(init.body)) });
      if (url === "/api/v1/auth/step-up") return new Response(null, { status: 204 });
      const answer = mints[mint++];
      if (answer === undefined) throw new Error("unexpected request");
      return answer();
    });
    vi.stubGlobal("fetch", fetch);
    return calls;
  }

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("a stale session is asked for its key, and the key is minted on the one retry", async () => {
    const calls = stubApi([stepUpRequired, () => json(201, created)]);
    const ask = vi.fn(async () => "f0k_mine");
    await expect(withStepUp(() => api.createAuthKey(input), ask)).resolves.toEqual(created);
    expect(ask).toHaveBeenCalledTimes(1);
    expect(calls).toEqual([
      { url: "/api/v1/auth/keys", body: input },
      { url: "/api/v1/auth/step-up", body: { key: "f0k_mine" } },
      { url: "/api/v1/auth/keys", body: input },
    ]);
  });

  it("a cancelled dialog mints nothing and sends nothing more", async () => {
    const calls = stubApi([stepUpRequired]);
    await expect(withStepUp(() => api.createAuthKey(input), async () => null)).rejects.toBeInstanceOf(StepUpRequiredError);
    expect(calls).toEqual([{ url: "/api/v1/auth/keys", body: input }]);
  });

  it("a second refusal after a confirmed key is given back to the page, not looped", async () => {
    const calls = stubApi([stepUpRequired, stepUpRequired]);
    const ask = vi.fn(async () => "f0k_mine");
    await expect(withStepUp(() => api.createAuthKey(input), ask)).rejects.toBeInstanceOf(StepUpRequiredError);
    expect(ask).toHaveBeenCalledTimes(1);
    expect(calls.filter((c) => c.url === "/api/v1/auth/keys")).toHaveLength(2);
  });
});

describe("stepUpQuestion", () => {
  it("names the action the key is asked for", () => {
    expect(stepUpQuestion("reveal")).toBe(
      "Revealing a secret needs your access key when this session last confirmed it more than 5 minutes ago. " +
        "The key is sent once and not kept.",
    );
    expect(stepUpQuestion("create_key")).toMatch(/^Creating an access key needs your access key /);
    expect(stepUpQuestion("reenroll")).toMatch(
      /^Allowing a re-enrollment \(the next enrollment receives this agent's key and the breadcrumbs it holds\) needs your access key /,
    );
    expect(stepUpQuestion("approve")).toMatch(
      /^Approving an agent \(it then receives its sensors, and the breadcrumbs it holds\) needs your access key /,
    );
  });
});

it("names the same action without asking a provider user for a key", () => {
  expect(stepUpQuestion("reveal", "user")).toContain("Revealing a secret");
  expect(stepUpQuestion("reveal", "user")).not.toContain("access key");
});
