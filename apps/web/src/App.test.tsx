// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import * as client from "./api";
import App from "./App";

vi.mock("@/components/layout/AppShell", () => ({ AppShell: () => <div>signed in</div> }));
vi.mock("@/components/ui/sonner", () => ({ Toaster: () => null }));
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

it("retries both checks at boot, then retries failed options once after session success", async () => {
  const load = vi.spyOn(client, "getAuthConfig").mockRejectedValue(new Error("offline"));
  let finish!: () => void;
  const pending = new Promise<void>(resolve => { finish = resolve; });
  const me = vi.spyOn(client.api, "getMe").mockRejectedValueOnce(new Error("offline"))
    .mockImplementation(async () => {
      await pending;
      return { kind: "env_admin", role: "admin", id: "admin", label: "admin", permissions: [],
        expiresAt: null, sessionExpiresAt: null };
    });
  render(<App />);
  fireEvent.click(await screen.findByText("retry"));
  await waitFor(() => expect(load).toHaveBeenCalledTimes(2));
  expect(me).toHaveBeenCalledTimes(2);
  finish();
  await screen.findByText("signed in");
  await waitFor(() => expect(load).toHaveBeenCalledTimes(3));
});
