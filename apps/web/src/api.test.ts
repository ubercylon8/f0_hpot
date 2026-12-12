// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// downloadCloudFile: a cloud decoy's module or credentials file goes from a
// no-store fetch to a Blob, a link clicked once, and an object URL revoked
// at once, so nothing of it stays reachable from the page.

import { afterEach, describe, expect, it, vi } from "vitest";
import { downloadCloudFile } from "./api.js";

interface FakeLink {
  href: string;
  download: string;
  click: ReturnType<typeof vi.fn>;
}

function stubPage(disposition: string | null) {
  const link: FakeLink = { href: "", download: "", click: vi.fn() };
  vi.stubGlobal("document", { createElement: vi.fn(() => link) });
  const fetch = vi.fn(
    async () => new Response("file body", { status: 200, headers: disposition !== null ? { "content-disposition": disposition } : {} }),
  );
  vi.stubGlobal("fetch", fetch);
  const create = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:e2e-object-url");
  const revoke = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
  return { link, fetch, create, revoke };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("downloadCloudFile", () => {
  it("fetches no-store, clicks one link to the object URL, and revokes that URL", async () => {
    const { link, fetch, create, revoke } = stubPage('attachment; filename="main.tf"');
    await expect(downloadCloudFile("abcdefabcdef", "module")).resolves.toBe("main.tf");
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/tokens/abcdefabcdef/cloud/module");
    expect(init.cache).toBe("no-store");
    expect(create).toHaveBeenCalledTimes(1);
    expect(link.href).toBe("blob:e2e-object-url");
    expect(link.download).toBe("main.tf");
    expect(link.click).toHaveBeenCalledTimes(1);
    expect(revoke).toHaveBeenCalledWith("blob:e2e-object-url");
  });

  it("a name the API did not give plainly is replaced by the file's own", async () => {
    const { link, revoke } = stubPage('attachment; filename="../x y"');
    await expect(downloadCloudFile("abcdefabcdef", "credentials")).resolves.toBe("credentials");
    expect(link.download).toBe("credentials");
    expect(revoke).toHaveBeenCalledWith("blob:e2e-object-url");
  });
});
