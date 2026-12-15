// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { api, StepUpRequiredError } from "@/api";
import * as auth from "@/lib/auth-config";
import { SessionProvider } from "@/lib/session";
import { withStepUp } from "@/lib/step-up";
import { useStepUp } from "./StepUpDialog";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

function open(kind: "key" | "user", providerName: string | null = null) {
  const refusal = new StepUpRequiredError();
  const rejected = vi.fn();
  const go = vi.spyOn(auth, "navigateToProvider").mockImplementation(() => {});
  const confirm = vi.spyOn(api, "stepUp").mockResolvedValue();
  vi.spyOn(auth, "useAuthConfig").mockReturnValue({
    state: "ready", reload: vi.fn(), config: { oidc: { enabled: true, providerName }, keySignIn: true },
  });
  function Reveal() {
    const { ask, dialog } = useStepUp("reveal");
    return <><button onClick={() => void withStepUp(async () => { throw refusal; }, ask).catch(rejected)}>Reveal</button>{dialog}</>;
  }
  history.replaceState(null, "", "/incidents?group=1");
  render(<SessionProvider me={{ kind, id: "1", role: "admin", label: "Example", permissions: [],
    sessionExpiresAt: null, expiresAt: null }} onChange={vi.fn()}><Reveal /></SessionProvider>);
  fireEvent.click(screen.getByText("Reveal"));
  return { go, refused: refusal, rejected, confirm };
}

it("asks a user at the provider and leaves the action pending", async () => {
  const { go, rejected, confirm } = open("user", "<img>\u202e");
  const dialog = await screen.findByRole("dialog");
  expect(dialog.querySelector("input,img")).toBeNull();
  expect(dialog.textContent).toContain("You will confirm with <img>U+202E and come back to this page.");
  fireEvent.click(screen.getByTestId("step-up-provider"));
  expect(go).toHaveBeenCalledWith("/api/v1/auth/oidc/step-up?returnTo=%2Fincidents%3Fgroup%3D1");
  await Promise.resolve();
  expect(rejected).not.toHaveBeenCalled();
  expect(confirm).not.toHaveBeenCalled();
});

it("cancels with the original refusal even if the provider name is missing", async () => {
  const { rejected, refused, go } = open("user");
  expect((await screen.findByRole("dialog")).textContent).toContain("your identity provider");
  fireEvent.click(screen.getByText("Cancel"));
  await vi.waitFor(() => expect(rejected).toHaveBeenCalledWith(refused));
  expect(go).not.toHaveBeenCalled();
});

it("still asks key sessions for the key", async () => {
  open("key");
  await screen.findByLabelText("access key");
  expect(screen.queryByTestId("step-up-provider")).toBeNull();
});
