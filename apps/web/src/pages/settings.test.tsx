// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { toast } from "sonner";
import { ROLE_PERMISSIONS, type UserRow } from "@f0/deception-shared";
import * as client from "@/api";
import * as auth from "@/lib/auth-config";
import { SessionProvider } from "@/lib/session";
import { NewKeyRevealProvider } from "@/components/NewKeyReveal";
import { SettingsPage } from "./settings";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

const self: UserRow = { id: "usr_23456789abcd", name: "Example", email: null, role: "admin",
  createdAt: new Date(0).toISOString(), lastSignInAt: null, disabledAt: null };
const other: UserRow = { ...self, id: "usr_23456789abce", name: "<img>\u202e", email: "a\u200b@example.com", role: "viewer" };

function setup(role: "admin" | "operator", enabled: boolean, users = [self, other]) {
  vi.spyOn(auth, "useAuthConfig").mockReturnValue({ state: "ready", reload: vi.fn(), config: {
    oidc: { enabled, providerName: null }, keySignIn: true,
  } });
  const list = vi.spyOn(client, "listUsers").mockResolvedValue(users);
  vi.spyOn(client.api, "getStatus").mockImplementation(() => new Promise(() => {}));
  vi.spyOn(client.api, "listAuthKeys").mockResolvedValue([]);
  render(<NewKeyRevealProvider onSignedIn={vi.fn()}>
    <SessionProvider me={{ id: self.id, label: "Example", kind: "user", role,
      permissions: [...ROLE_PERMISSIONS[role]], expiresAt: null, sessionExpiresAt: null }} onChange={vi.fn()}>
      <SettingsPage />
    </SessionProvider>
  </NewKeyRevealProvider>);
  return list;
}

it.each([["operator", true], ["admin", false]] as const)("hides People for %s with OIDC %s", async (role, enabled) => {
  const list = setup(role, enabled);
  await screen.findByText(/No access keys/);
  expect(screen.queryByTestId("people-card")).toBeNull();
  expect(list).not.toHaveBeenCalled();
});

it("explains an empty list", async () => {
  setup("admin", true, []);
  await screen.findByText("No one has signed in through the identity provider yet.");
});

it("isolates display fields, marks the caller, confirms changes and refreshes the list", async () => {
  const disable = vi.spyOn(client, "disableUser").mockResolvedValue();
  const enable = vi.spyOn(client, "enableUser").mockResolvedValue();
  const list = setup("admin", true);
  const own = (await screen.findByText("you")).closest("tr")!;
  expect(within(own).queryByText("Disable")).toBeNull();
  const card = screen.getByTestId("people-card");
  expect(card.querySelector("img")).toBeNull();
  expect(card.textContent).toContain("<img>U+202E");
  expect(card.textContent).toContain("aU+200B@example.com");
  list.mockResolvedValueOnce([self, { ...other, disabledAt: new Date().toISOString() }]);
  fireEvent.click(screen.getByText("Disable"));
  expect(disable).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("confirm Disable"));
  await screen.findByText(/disabled since/);
  expect(disable).toHaveBeenCalledWith(other.id);
  fireEvent.click(screen.getByText("Enable"));
  fireEvent.click(screen.getByText("confirm Enable"));
  await screen.findByText("Disable");
  expect(enable).toHaveBeenCalledWith(other.id);
  expect(list).toHaveBeenCalledTimes(3);
});

it("reports the count after ending sessions", async () => {
  const end = vi.spyOn(client, "endUserSessions").mockResolvedValue(2);
  const toastSpy = vi.spyOn(toast, "success").mockReturnValue(1);
  const list = setup("admin", true, [other]);
  fireEvent.click(await screen.findByText("End sessions"));
  expect(end).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("confirm End sessions"));
  await waitFor(() => expect(toastSpy).toHaveBeenCalledWith("Ended 2 sessions."));
  expect(end).toHaveBeenCalledWith(other.id);
  // The reload runs in an effect, after the render that follows the toast.
  await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
});
