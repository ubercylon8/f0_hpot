// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
// @vitest-environment jsdom

import { StrictMode } from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { toast } from "sonner";
import * as auth from "@/lib/auth-config";
import * as api from "@/api";
import { LoginView } from "./LoginView";

afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

function view() {
  const onSuccess = vi.fn();
  render(<StrictMode><auth.AuthConfigProvider><LoginView onSuccess={onSuccess} /></auth.AuthConfigProvider></StrictMode>);
  return onSuccess;
}

it("waits on the wordmark, loads once and safely renders the provider alongside the form", async () => {
  const name = "<img src=x onerror=alert(1)>";
  const load = vi.spyOn(api, "getAuthConfig").mockResolvedValue({ oidc: { enabled: true, providerName: name }, keySignIn: true });
  const go = vi.spyOn(auth, "navigateToProvider").mockImplementation(() => {});
  history.replaceState(null, "", "/incidents?q=1#hash");
  view();
  expect(document.body.textContent).toContain("f0_hpot");
  expect(document.querySelector("input,button,a")).toBeNull();
  const button = await screen.findByTestId("oidc-sign-in");
  expect(button.textContent).toBe("Sign in with " + name);
  expect(button.querySelector("img")).toBeNull();
  expect(screen.getByLabelText("access key")).toBeTruthy();
  fireEvent.click(button);
  expect(go).toHaveBeenCalledWith("/api/v1/auth/oidc/login?returnTo=%2Fincidents%3Fq%3D1");
  expect(load).toHaveBeenCalledTimes(1);
});

it("offers emergency access and shows a fixed sign-in error above the provider button", async () => {
  vi.spyOn(api, "getAuthConfig").mockResolvedValue({ oidc: { enabled: true, providerName: "Provider" }, keySignIn: false });
  const sentence = "Your account is disabled in f0_hpot. Ask an administrator.";
  render(<auth.AuthConfigProvider><LoginView onSuccess={vi.fn()} notice={{ kind: "error", code: "disabled", sentence }} /></auth.AuthConfigProvider>);
  const toggle = await screen.findByTestId("admin-token-toggle");
  expect(screen.getByRole("alert").textContent).toBe(sentence);
  expect(screen.getByTestId("sign-in-error").compareDocumentPosition(screen.getByTestId("oidc-sign-in")) &
    Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(document.querySelector("input")).toBeNull();
  expect(toggle.textContent).toBe("Use the admin token");
  fireEvent.click(toggle);
  expect(screen.getByLabelText("Admin token")).toBeTruthy();
});

it("keeps the existing form when disabled", async () => {
  vi.spyOn(api, "getAuthConfig").mockResolvedValue({ oidc: { enabled: false, providerName: null }, keySignIn: true });
  view();
  await screen.findByLabelText("access key");
  expect(screen.queryByTestId("oidc-sign-in")).toBeNull();
});

it.each(["failed", "timeout"])("still signs in by key when config is %s", async reason => {
  vi.spyOn(api, "getAuthConfig").mockRejectedValue(new Error(reason));
  const login = vi.spyOn(api, "login").mockResolvedValue();
  const done = view();
  await screen.findByText("Could not read the sign-in options. Try again; a key or the admin token may still work.");
  fireEvent.change(screen.getByLabelText("access key"), { target: { value: "fixture" } });
  fireEvent.click(screen.getByRole("button", { name: "sign in" }));
  await waitFor(() => expect(done).toHaveBeenCalledOnce());
  expect(login).toHaveBeenCalledWith("fixture");
});

it("announces confirmation only once after sign-in", () => {
  const show = vi.spyOn(toast, "success").mockReturnValue(1);
  render(<StrictMode><auth.SignInFeedback notice={{ kind: "stepped_up" }} /></StrictMode>);
  expect(show).toHaveBeenCalledExactlyOnceWith("Confirmed. You can repeat the action for the next 5 minutes.");
});

it("recovers the provider button without reloading the page", async () => {
  const load = vi.spyOn(api, "getAuthConfig").mockRejectedValueOnce(new Error("offline"))
    .mockResolvedValue({ oidc: { enabled: true, providerName: "Example" }, keySignIn: false });
  view();
  const retry = await screen.findByTestId("sign-in-options-retry");
  expect(retry.textContent).toBe("Try again");
  expect(screen.getByLabelText("access key")).toBeTruthy();
  fireEvent.click(retry);
  expect(await screen.findByTestId("oidc-sign-in")).toBeTruthy();
  expect(load).toHaveBeenCalledTimes(2);
});

it("coalesces reload calls during a pending request", async () => {
  const load = vi.spyOn(api, "getAuthConfig").mockReturnValue(new Promise(() => {}));
  let retry!: () => void;
  function Reader() {
    retry = auth.useAuthConfig().reload;
    return null;
  }
  render(<auth.AuthConfigProvider><Reader /></auth.AuthConfigProvider>);
  retry();
  retry();
  expect(load).toHaveBeenCalledOnce();
});
