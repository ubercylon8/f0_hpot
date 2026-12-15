// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { api, StepUpRequiredError, UnauthorizedError } from "../api.js";

/** What a step-up is asked for: a reveal, creating a key, allowing a re-enrollment, approving an agent. */
export type StepUpAction = "reveal" | "create_key" | "reenroll" | "approve";

const STEP_UP_ACTIONS: Readonly<Record<StepUpAction, string>> = {
  reveal: "Revealing a secret",
  create_key: "Creating an access key",
  reenroll: "Allowing a re-enrollment (the next enrollment receives this agent's key and the breadcrumbs it holds)",
  approve: "Approving an agent (it then receives its sensors, and the breadcrumbs it holds)",
};

/** The step-up dialog's question, naming the action it is asked for. */
export function stepUpQuestion(action: StepUpAction, kind: "key" | "user" = "key"): string {
  if (kind === "user") return `${STEP_UP_ACTIONS[action]} needs a sign-in confirmed within the last 5 minutes.`;
  return (
    `${STEP_UP_ACTIONS[action]} needs your access key when this session last confirmed it more than 5 minutes ago. ` +
    "The key is sent once and not kept."
  );
}

/**
 * Run a reveal; when the API refuses it for a step-up (the session last
 * confirmed its key more than 5 minutes ago), ask for the key, confirm it
 * with POST /auth/step-up, and run the reveal once more.
 *
 * `ask` opens the dialog (components/StepUpDialog.tsx) and answers the key
 * typed, or null when it is cancelled: the refusal is then thrown as it
 * came. A key the API does not accept (not the session's, too many tries)
 * is asked for again with the API's words in `failure`, until one is
 * accepted or the dialog is cancelled. A session that has ended meanwhile
 * is not asked again: its UnauthorizedError is thrown and the sign-in
 * screen takes over. A second refusal after a confirmed key is thrown, not
 * answered by asking again. The key is passed straight to the API and
 * kept nowhere here.
 */
export async function withStepUp<T>(
  run: () => Promise<T>,
  ask: (failure?: string) => Promise<string | null>,
): Promise<T> {
  try {
    return await run();
  } catch (err) {
    if (!(err instanceof StepUpRequiredError)) throw err;
    let failure: string | undefined;
    for (;;) {
      const key = await (failure === undefined ? ask() : ask(failure));
      if (key === null) throw err;
      try {
        await api.stepUp(key);
        break;
      } catch (refused) {
        if (refused instanceof UnauthorizedError) throw refused;
        failure = refused instanceof Error ? refused.message : String(refused);
      }
    }
    return run();
  }
}
