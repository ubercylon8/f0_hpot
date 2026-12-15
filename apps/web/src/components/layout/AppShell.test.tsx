// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
// @vitest-environment jsdom

import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";
import { api, type ServerStatus } from "@/api";
import { SessionProvider } from "@/lib/session";
import { AppShell } from "./AppShell";

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

async function shell(achillesUrl?: string | null) {
  const read = vi.spyOn(api, "getStatus").mockResolvedValue({
    authOpenMode: true, ...(achillesUrl === undefined ? {} : { achillesUrl }),
  } as ServerStatus);
  render(<MemoryRouter>
    <SessionProvider me={{ kind: "user", label: "Example\u202e", role: "admin", permissions: ["read", "keys:manage"],
      id: "usr_23456789abcd", expiresAt: null, sessionExpiresAt: null }} onChange={vi.fn()}>
      <AppShell />
    </SessionProvider>
  </MemoryRouter>);
  await screen.findByTestId("banner-open-mode");
  expect(read).toHaveBeenCalledTimes(1);
}

it("shows the person's label and role and links to the configured console", async () => {
  const url = "https://achilles.example.com";
  await shell(url);
  expect(screen.getByTestId("signed-in-as").textContent).toBe("ExampleU+202Eadmin");
  const link = screen.getByTestId("suite-link");
  expect(link.textContent).toBe("f0_csv");
  expect(link.getAttribute("href")).toBe(url);
  expect(link.getAttribute("rel")).toBe("noopener noreferrer");
  expect(link.title).toBe("Open f0_csv (ProjectAchilles)");
});

it.each([null, undefined, "javascript:alert(1)", "not a URL", "//example.com", "https://a:b@example.com"])(
  "omits the link for %s", async (url) => {
    await shell(url);
    expect(screen.queryByTestId("suite-link")).toBeNull();
  },
);
