// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, StepUpRequiredError, UnauthorizedError } from "../api.js";
import { withStepUp } from "./step-up.js";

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
