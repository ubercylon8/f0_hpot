// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// downloadCloudFile: a cloud decoy's module or credentials file goes from a
// no-store fetch to a Blob, a link clicked once, and an object URL revoked
// at once, so nothing of it stays reachable from the page.

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  api,
  ApiError,
  downloadCloudFile,
  errorText,
  setUnauthorizedHandler,
  StepUpRequiredError,
  UnauthorizedError,
} from "./api.js";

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
  setUnauthorizedHandler(null);
});

/** `fetch` answering every request with `status` and `body` (JSON when an object). */
function stubAnswer(status: number, body: unknown = null) {
  const fetch = vi.fn(async () =>
    body === null
      ? new Response(null, { status })
      : new Response(typeof body === "string" ? body : JSON.stringify(body), {
          status,
          headers: { "content-type": "application/json" },
        }),
  );
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

// A reveal refused for a step-up must not send the console to the sign-in
// screen: the page asks for the key and tries again (lib/step-up.ts).
describe("a 401 from the API", () => {
  it("step_up_required throws StepUpRequiredError, without the unauthorized handler", async () => {
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    stubAnswer(401, { error: "step_up_required", message: "Confirm your access key to continue." });
    const refused = api.revealIncident("inc_abc");
    await expect(refused).rejects.toBeInstanceOf(StepUpRequiredError);
    await expect(refused).rejects.toThrow("Confirm your access key to continue.");
    stubAnswer(401, { error: "step_up_required" });
    await expect(downloadCloudFile("abcdefabcdef", "module")).rejects.toBeInstanceOf(StepUpRequiredError);
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("any other 401 calls the unauthorized handler, as before", async () => {
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    for (const body of [{ statusCode: 401, error: "Unauthorized", message: "authentication required" }, null, "not json"]) {
      stubAnswer(401, body);
      await expect(api.revealIncident("inc_abc")).rejects.toBeInstanceOf(UnauthorizedError);
    }
    expect(onUnauthorized).toHaveBeenCalledTimes(3);
  });
});

describe("stepUp", () => {
  it("posts the key once, in the body, and resolves on 204", async () => {
    const fetch = stubAnswer(204);
    await expect(api.stepUp("f0k_typed")).resolves.toBeUndefined();
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/auth/step-up");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ key: "f0k_typed" });
    expect(url).not.toContain("f0k_typed");
  });

  it("says a wrong key and too many attempts in words, and a lost session goes to sign-in", async () => {
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    stubAnswer(401, { error: "step_up_failed", message: "from the server" });
    await expect(api.stepUp("f0k_wrong")).rejects.toThrow("That is not the key this session was signed in with.");
    stubAnswer(429, { error: "Too Many Requests" });
    await expect(api.stepUp("f0k_wrong")).rejects.toThrow("Too many attempts. Wait a minute and try again.");
    expect(onUnauthorized).not.toHaveBeenCalled();
    stubAnswer(401, { error: "Unauthorized", message: "authentication required" });
    await expect(api.stepUp("f0k_any")).rejects.toBeInstanceOf(UnauthorizedError);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });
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

describe("organisation and triage reads", () => {
  it("asks for a token page with every tag repeated, and reads only the shape it knows", async () => {
    const fetch = stubAnswer(200, { tokens: [], nextCursor: null, total: 0, extra: "dropped" });
    await expect(api.listTokensPage({ tag: ["db", "prod"], q: "vault", limit: "100" })).resolves.toEqual({
      tokens: [],
      nextCursor: null,
      total: 0,
    });
    const [url] = fetch.mock.calls[0] as unknown as [string];
    expect(url).toBe("/api/v1/tokens?tag=db&tag=prod&q=vault&limit=100");
    stubAnswer(200, [{ id: "abcdefabcdef" }]);
    await expect(api.listTokensPage({ limit: "100" })).rejects.toThrow("The server's answer was not understood.");
  });

  it("leaves empty filters out of the incident group query", async () => {
    const fetch = stubAnswer(200, { groups: [], nextCursor: null });
    await api.listIncidentGroups({ severity: undefined, q: "", suppressed: "exclude", limit: "50" });
    const [url] = fetch.mock.calls[0] as unknown as [string];
    expect(url).toBe("/api/v1/incident-groups?suppressed=exclude&limit=50");
  });

  // An ack without `through` acknowledges every hit of the group, unseen ones
  // included: the bound must reach the body.
  it("acknowledges a group only up to the time it is given", async () => {
    const through = "2027-03-01T12:00:00.000Z";
    let fetch = stubAnswer(200, { ok: true, acknowledged: 2, unacknowledgedCount: 0 });
    await api.ackIncidentGroup("grp_abc123def456", through);
    let [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/incident-groups/grp_abc123def456/ack");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ through });

    fetch = stubAnswer(200, { ok: true, acknowledged: 5 });
    await api.bulkAckIncidentGroups(["grp_abc123def456", "grp_def456abc123"], through);
    [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/incident-groups/bulk-ack");
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ ids: ["grp_abc123def456", "grp_def456abc123"], through });
  });

  it("words any failure as the API said it, without the status", async () => {
    stubAnswer(400, { error: "Bad Request", message: "notes: Too big: expected string to have <=4000 characters" });
    const err = await api.setIncidentGroupNotes("grp_abc123def456", "n").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).message).toMatch(/^400: /);
    expect(errorText(err)).toBe("notes: Too big: expected string to have <=4000 characters");
    expect(errorText(new Error("network down"))).toBe("network down");
    expect(errorText("odd")).toBe("odd");
  });

  it("shows a refusal in the API's own words", async () => {
    stubAnswer(400, { error: "too_many_tags", message: "1 token(s) would have more than 16 tags (abcdefabcdef); nothing was changed" });
    await expect(api.bulkTagTokens(["abcdefabcdef"], ["x"], [])).rejects.toMatchObject({
      status: 400,
      code: "too_many_tags",
      detail: "1 token(s) would have more than 16 tags (abcdefabcdef); nothing was changed",
    });
  });
});
