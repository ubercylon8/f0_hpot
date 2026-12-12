/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { randomBytes } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import { suggestBreadcrumbPath } from "@f0/deception-shared";
import { buildServer } from "./server.js";
import { agentFixture, bearer, type AgentFixture } from "./test-helpers.js";
import { checkRenderInput, type RenderInput } from "./breadcrumbs/render.js";
import { generatePassword } from "./breadcrumbs/wording.js";
import { renderRefusalMessage } from "./routes/breadcrumbs.js";

// A plant the templates refuse answers 400 render_refused, its message
// starting with the field checkRenderInput named; when that field is the
// target host the console did not give (the target agent's reported name),
// the message says to give one.

const ENV = ["F0_ADMIN_TOKEN", "F0_MASTER_KEY"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];
const ADMIN = "a".repeat(24);
const open: FastifyInstance[] = [];

beforeEach(() => {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
});
afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const base: Omit<RenderInput, "password"> = {
  kind: "script",
  platform: "unix",
  seed: "0123456789abcdef0123456789abcdef",
  username: "svc_backup",
  domain: null,
  targetHost: "files01.lab.test",
  targetPort: 445,
  targetKind: "smb",
  targetShare: "files",
};
/** A password the templates take, drawn as the route draws one. */
function usablePassword(): string {
  for (let i = 0; i < 100; i++) {
    const password = generatePassword();
    if (checkRenderInput({ ...base, password }) === null) return password;
  }
  throw new Error(`no usable password: ${checkRenderInput({ ...base, password: generatePassword() })}`);
}
const valid: RenderInput = { ...base, password: usablePassword() };

describe("renderRefusalMessage", () => {
  // One input per field checkRenderInput can name, each refused for it.
  const refused: [string, Partial<RenderInput>][] = [
    ["kind", { kind: "postit" as never }],
    ["platform", { platform: "plan9" as never }],
    ["seed", { seed: "XYZ" }],
    ["username", { username: "-x" }],
    ["domain", { domain: "a b" }],
    ["password", { password: "x" }],
    ["targetHost", { targetHost: "srv$(id)" }],
    ["targetHost", { targetHost: "[2001:db8::1]" }],
    ["targetPort", { targetPort: 0 }],
    ["targetPort", { platform: "windows", targetPort: 4450 }],
    ["targetKind", { kind: "rdp_file", targetKind: "smb" }],
    ["targetShare", { targetShare: "a/b" }],
    ["targetShare", { targetShare: null }],
  ];

  it("checkRenderInput takes the valid input", () => {
    expect(checkRenderInput(valid)).toBeNull();
  });

  it.each(refused)("names %s, and asks for a target host only when the agent's own was refused", (field, change) => {
    const refusal = checkRenderInput({ ...valid, ...change });
    expect(refusal, field).not.toBeNull();
    expect(refusal!.startsWith(`${field}: `), refusal!).toBe(true);
    const given = renderRefusalMessage(refusal!, false);
    const fromAgent = renderRefusalMessage(refusal!, true);
    expect(given).toBe(refusal);
    expect(fromAgent.startsWith(`${field}: `)).toBe(true);
    if (field === "targetHost") {
      expect(fromAgent).toBe(`${refusal}: the target agent's reported host name cannot be written into the file; give targetHost`);
    } else {
      expect(fromAgent).toBe(refusal);
    }
  });
});

describe("POST /api/v1/agents/:id/breadcrumbs refused by the templates", () => {
  async function setup() {
    const built = buildServer({ dbPath: ":memory:" });
    open.push(built.app);
    await built.app.ready();
    const admin = bearer(ADMIN);
    const heartbeat = async (agent: AgentFixture) => {
      const res = await built.app.inject({
        method: "POST",
        url: "/api/v1/agent/heartbeat",
        headers: bearer(agent.agentKey),
        payload: { agent_id: agent.agentId, host_writes: { state: "ok", entries: 0 } },
      });
      expect(res.statusCode, res.body).toBe(200);
    };
    const sensors = async (agent: AgentFixture, list: unknown[]): Promise<string[]> => {
      const put = await built.app.inject({ method: "PUT", url: `/api/v1/agents/${agent.agentId}/sensors`, headers: admin, payload: { sensors: list } });
      expect(put.statusCode, put.body).toBe(200);
      const got = await built.app.inject({ method: "GET", url: "/api/v1/agents", headers: admin });
      const row = (got.json() as { id: string; sensors: { config: Record<string, unknown> }[] }[]).find((a) => a.id === agent.agentId);
      return (row?.sensors ?? []).map((s) => s.config["token_id"] as string);
    };
    let seq = 0;
    const plant = (on: AgentFixture, platform: "unix" | "windows", body: Record<string, unknown>) => {
      seq += 1;
      const kind = body["kind"] as "script" | "rdp_file";
      return built.app.inject({
        method: "POST",
        url: `/api/v1/agents/${on.agentId}/breadcrumbs`,
        headers: admin,
        payload: { path: suggestBreadcrumbPath(platform, kind, seq).replace("<user>", `user${seq}`), ...body },
      });
    };
    return { app: built.app, admin, heartbeat, sensors, plant };
  }

  it("names the field; asks for a target host only when the agent's own name was refused", async () => {
    const s = await setup();
    const linux = await agentFixture(s.app, { hostname: "ws01", admin: s.admin });
    const windows = await agentFixture(s.app, { hostname: "ws02", platform: "windows/amd64", admin: s.admin });
    await s.heartbeat(linux);
    await s.heartbeat(windows);
    const odd = await agentFixture(s.app, { hostname: "srv$(id)", admin: s.admin });
    const [oddRdp] = await s.sensors(odd, [{ kind: "rdp", enabled: true, config: {} }]);
    const good = await agentFixture(s.app, { hostname: "srv02", admin: s.admin });
    const [rdp, smb4450] = await s.sensors(good, [
      { kind: "rdp", enabled: true, config: {} },
      { kind: "smb", enabled: true, config: { share: "files", port: 4450 } },
    ]);

    const fromAgent = await s.plant(linux, "unix", { kind: "rdp_file", target: { agentId: odd.agentId, tokenId: oddRdp } });
    expect(fromAgent.statusCode, fromAgent.body).toBe(400);
    expect(fromAgent.json()).toMatchObject({ error: "render_refused" });
    expect(fromAgent.json().message).toMatch(/^targetHost: .*: the target agent's reported host name cannot be written into the file; give targetHost$/);

    const given = await s.plant(linux, "unix", { kind: "rdp_file", target: { agentId: good.agentId, tokenId: rdp }, targetHost: "[2001:db8::1]" });
    expect(given.statusCode, given.body).toBe(400);
    expect(given.json().message).toBe("targetHost: an rdp target cannot be written as an IPv6 address");

    const port = await s.plant(windows, "windows", { kind: "script", target: { agentId: good.agentId, tokenId: smb4450 } });
    expect(port.statusCode, port.body).toBe(400);
    expect(port.json().message).toBe("targetPort: a Windows script reaches a share on port 445 only");
  });
});
