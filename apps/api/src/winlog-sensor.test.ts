// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { randomBytes, randomInt } from "node:crypto";
import type Database from "better-sqlite3";
import { and, eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { winlogConfigStoredSchema, WINLOG_MAX_ACCOUNTS } from "@f0/deception-shared";
import type { Db } from "./db/index.js";
import { agentTokens, auditLog, incidents } from "./db/schema.js";
import { checkRenderInput, renderBreadcrumb, type RenderInput } from "./breadcrumbs/render.js";
import { buildServer } from "./server.js";
import { agentEvent, agentFixture, bearer, type AgentFixture } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_OPEN_MODE", "F0_ENROLLMENT_TOKEN", "F0_MASTER_KEY"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

const ADMIN = "a".repeat(24);
const open: FastifyInstance[] = [];

beforeEach(() => {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  delete process.env.F0_INTERNAL_SECRET;
  delete process.env.F0_OPEN_MODE;
  delete process.env.F0_MASTER_KEY;
});

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

const clientOf = (db: Db) => (db as unknown as { $client: Database.Database }).$client;

interface Stack {
  app: FastifyInstance;
  db: Db;
  admin: Record<string, string>;
  win: AgentFixture;
  linux: AgentFixture;
}

async function setup(): Promise<Stack> {
  const built = buildServer({ dbPath: ":memory:" });
  open.push(built.app);
  await built.app.ready();
  const admin = bearer(ADMIN);
  const win = await agentFixture(built.app, { hostname: "dc01", platform: "windows/amd64", admin });
  const linux = await agentFixture(built.app, { hostname: "lx01", platform: "linux/amd64", admin });
  return { app: built.app, db: built.db, admin, win, linux };
}

const save = (s: Stack, agent: AgentFixture, sensors: unknown[]): Promise<LightMyRequestResponse> =>
  s.app.inject({ method: "PUT", url: `/api/v1/agents/${agent.agentId}/sensors`, headers: s.admin, payload: { sensors } });

async function mkToken(s: Stack, type: string, config?: Record<string, unknown>): Promise<string> {
  const res = await s.app.inject({
    method: "POST",
    url: "/api/v1/tokens",
    headers: s.admin,
    payload: { type, memo: "m", ...(config === undefined ? {} : { config }) },
  });
  expect(res.statusCode, res.body).toBe(201);
  return (res.json() as { id: string }).id;
}

const KERB = { sam_account_name: "svc-backup", kind: "kerberoast", spn: "MSSQLSvc/db01.example.test:1433" };
const COMPUTER = { sam_account_name: "WS-OLD01", kind: "computer", dns_host_name: "ws-old01.example.test" };
const ADMINLIKE = { sam_account_name: "adm-helpdesk", kind: "admin_lookalike" };

const mkAd = (s: Stack, config: Record<string, unknown> = KERB) => mkToken(s, "ad_account", config);
const winlog = (tokens: string[], enabled = true, extra: Record<string, unknown> = {}) => ({
  kind: "winlog",
  enabled,
  config: { tokens, ...extra },
});

async function stored(s: Stack, agent: AgentFixture) {
  const res = await s.app.inject({ method: "GET", url: "/api/v1/agents", headers: s.admin });
  expect(res.statusCode).toBe(200);
  return (res.json() as { id: string; sensors: { kind: string; enabled: boolean; config: Record<string, unknown> }[] }[]).find(
    (a) => a.id === agent.agentId,
  )!.sensors;
}

const code = (res: LightMyRequestResponse) => (res.json() as { error?: string }).error;
const message = (res: LightMyRequestResponse) => (res.json() as { message?: string }).message ?? "";
const sensorRows = (s: Stack, agent: AgentFixture) =>
  (clientOf(s.db).prepare("SELECT count(*) AS n FROM agent_sensors WHERE agent_id = ?").get(agent.agentId) as { n: number }).n;

describe("winlog sensor save", () => {
  it("refuses an enabled winlog on a non-Windows agent, accepts a disabled one", async () => {
    const s = await setup();
    const t = await mkAd(s);
    const refused = await save(s, s.linux, [winlog([t])]);
    expect(refused.statusCode).toBe(400);
    expect(code(refused)).toBe("winlog_windows_only");
    expect(message(refused)).toMatch(/Windows/);
    expect(sensorRows(s, s.linux)).toBe(0);
    expect((await save(s, s.linux, [winlog([t], false)])).statusCode).toBe(200);
    expect((await save(s, s.linux, [winlog([], false)])).statusCode).toBe(200);
  });

  it("an enabled winlog needs at least one token, a disabled one may have none", async () => {
    const s = await setup();
    const empty = await save(s, s.win, [winlog([])]);
    expect(empty.statusCode).toBe(400);
    expect(message(empty)).toMatch(/tokens/);
    expect((await save(s, s.win, [winlog([], false)])).statusCode).toBe(200);
    expect((await save(s, s.win, [{ kind: "winlog", enabled: true, config: {} }])).statusCode).toBe(400);
    const tooMany = Array.from({ length: WINLOG_MAX_ACCOUNTS + 1 }, () => "x");
    expect((await save(s, s.win, [winlog(tooMany, false)])).statusCode).toBe(400);
  });

  it("stores tokens, accounts and the sensor's own honeypot token, and binds every token", async () => {
    const s = await setup();
    const k = await mkAd(s);
    const c = await mkAd(s, COMPUTER);
    const a = await mkAd(s, ADMINLIKE);
    // An `accounts` sent by a client is not believed.
    const res = await save(s, s.win, [winlog([k, c, a], true, { accounts: [{ token_id: k, sam: "evil", kind: "asrep" }] })]);
    expect(res.statusCode, res.body).toBe(200);
    const [sensor] = await stored(s, s.win);
    const config = winlogConfigStoredSchema.extend({}).passthrough().parse(sensor!.config);
    expect(config.tokens).toEqual([k, c, a]);
    expect(config.accounts).toEqual([
      { token_id: k, sam: "svc-backup", kind: "kerberoast" },
      { token_id: c, sam: "WS-OLD01$", kind: "computer" },
      { token_id: a, sam: "adm-helpdesk", kind: "admin_lookalike" },
    ]);
    const own = config["token_id"];
    expect(typeof own).toBe("string");
    const type = clientOf(s.db).prepare("SELECT type FROM tokens WHERE id = ?").get(own) as { type: string };
    expect(type.type).toBe("honeypot");
    for (const id of [k, c, a, own as string]) {
      const bound = s.db
        .select()
        .from(agentTokens)
        .where(and(eq(agentTokens.agentId, s.win.agentId), eq(agentTokens.tokenId, id)))
        .get();
      expect(bound, id).toBeDefined();
    }
  });

  it("refuses a token that does not exist, is not an ad_account, or is not active, and names it", async () => {
    const s = await setup();
    const good = await mkAd(s);
    const doc = await mkToken(s, "web_bug");
    const paused = await mkAd(s, ADMINLIKE);
    const p = await s.app.inject({
      method: "PATCH",
      url: `/api/v1/tokens/${paused}/status`,
      headers: s.admin,
      payload: { status: "paused" },
    });
    expect(p.statusCode).toBe(200);
    const missing = "2".repeat(16);
    for (const bad of [missing, doc, paused]) {
      const res = await save(s, s.win, [winlog([good, bad])]);
      expect(res.statusCode, bad).toBe(400);
      expect(code(res), bad).toBe("winlog_token_invalid");
      expect(message(res), bad).toContain(bad);
    }
    expect(message(await save(s, s.win, [winlog([doc])]))).toMatch(/ad_account/);
    expect(message(await save(s, s.win, [winlog([paused])]))).toMatch(/paused/);
    // Nothing was written by any of the refusals.
    expect(sensorRows(s, s.win)).toBe(0);
    expect((clientOf(s.db).prepare("SELECT count(*) AS n FROM tokens WHERE type = 'honeypot'").get() as { n: number }).n).toBe(0);
  });

  it("refuses a duplicate token id", async () => {
    const s = await setup();
    const t = await mkAd(s);
    const res = await save(s, s.win, [winlog([t, t])]);
    expect(res.statusCode).toBe(400);
    expect(code(res)).toBe("winlog_token_invalid");
    expect(message(res)).toContain(t);
  });

  it("a token that went paused after a save is refused at the next save", async () => {
    const s = await setup();
    const t = await mkAd(s);
    expect((await save(s, s.win, [winlog([t])])).statusCode).toBe(200);
    await s.app.inject({ method: "PATCH", url: `/api/v1/tokens/${t}/status`, headers: s.admin, payload: { status: "paused" } });
    const again = await save(s, s.win, [winlog([t])]);
    expect(again.statusCode).toBe(400);
    expect(code(again)).toBe("winlog_token_invalid");
  });

  it("at most one enabled winlog sensor per agent", async () => {
    const s = await setup();
    const a = await mkAd(s);
    const b = await mkAd(s, ADMINLIKE);
    const two = await save(s, s.win, [winlog([a]), winlog([b])]);
    expect(two.statusCode).toBe(400);
    expect(code(two)).toBe("winlog_one_per_agent");
    expect((await save(s, s.win, [winlog([a]), winlog([b], false)])).statusCode).toBe(200);
    expect((await save(s, s.win, [winlog([a], false), winlog([b], false)])).statusCode).toBe(200);
  });

  it("a sensor of another kind cannot name an ad_account as its token_id", async () => {
    const s = await setup();
    const t = await mkAd(s);
    for (const kind of ["ssh", "smb", "winlog"]) {
      const config = kind === "winlog" ? { tokens: [t], token_id: t } : { token_id: t };
      const res = await save(s, s.win, [{ kind, enabled: true, config }]);
      expect(res.statusCode, kind).toBe(400);
      expect(code(res), kind).toBe("winlog_token_invalid");
    }
  });

  it("keeps its own token across saves when the console sends the stored config back", async () => {
    const s = await setup();
    const t = await mkAd(s);
    expect((await save(s, s.win, [winlog([t])])).statusCode).toBe(200);
    const [first] = await stored(s, s.win);
    expect((await save(s, s.win, [{ kind: "winlog", enabled: true, config: first!.config }])).statusCode).toBe(200);
    const [second] = await stored(s, s.win);
    expect(second!.config["token_id"]).toBe(first!.config["token_id"]);
    expect(second!.config["accounts"]).toEqual(first!.config["accounts"]);
  });

  it("the audit detail records the token count, not the accounts", async () => {
    const s = await setup();
    const ids = [await mkAd(s), await mkAd(s, ADMINLIKE)];
    expect((await save(s, s.win, [winlog(ids)])).statusCode).toBe(200);
    const row = s.db.select().from(auditLog).all().filter((r) => r.action === "agent.sensors_set").at(-1)!;
    const text = JSON.stringify(row);
    expect(text).toContain('winlog_tokens');
    expect(text).not.toContain("svc-backup");
    expect(text).not.toContain("adm-helpdesk");
    expect(row.detail).toMatchObject({ winlog_tokens: 2 });
  });
});

describe("a winlog config is rebuilt, never copied", () => {
  it("drops any key but tokens and token_id, and accounts hold only what the tokens' own configs say", async () => {
    const s = await setup();
    const t = await mkAd(s);
    const res = await save(s, s.win, [
      winlog([t], true, {
        accounts: [{ token_id: t, sam: "caller-text", kind: "asrep" }],
        sam: "caller-text",
        path: "/x",
        banner: "caller-text",
      }),
    ]);
    expect(res.statusCode, res.body).toBe(200);
    const [sensor] = await stored(s, s.win);
    expect(Object.keys(sensor!.config).sort()).toEqual(["accounts", "token_id", "tokens"]);
    expect(JSON.stringify(sensor!.config)).not.toContain("caller-text");
    expect(sensor!.config["accounts"]).toEqual([{ token_id: t, sam: "svc-backup", kind: "kerberoast" }]);
  });
});

describe("ad_account is not deployable", () => {
  it("a deployment of an ad_account token to a host is refused", async () => {
    const s = await setup();
    const t = await mkAd(s);
    const res = await s.app.inject({
      method: "POST",
      url: `/api/v1/agents/${s.win.agentId}/deploy`,
      headers: s.admin,
      payload: { token_id: t, target_dir: "C:\\Users\\Public" },
    });
    expect(res.statusCode).toBe(400);
    expect(code(res)).toBe("directory_token_not_deployable");
    expect(message(res)).not.toBe("");
  });
});

describe("agent-reported incidents on an ad_account token", () => {
  it("a bound token's critical report is stored as high; an unbound one is 422 token_not_assigned", async () => {
    const s = await setup();
    const t = await mkAd(s);
    const unbound = await s.win.report({
      tokenId: t,
      severity: "critical",
      event: agentEvent(t, { sensor: "winlog", event: "logon_succeeded" }),
    });
    expect(unbound.statusCode).toBe(422);
    expect(unbound.json()).toMatchObject({ error: "token_not_assigned" });
    expect((await save(s, s.win, [winlog([t])])).statusCode).toBe(200);
    const res = await s.win.report({
      tokenId: t,
      severity: "critical",
      eventId: randomBytes(8).toString("hex"),
      event: agentEvent(t, { sensor: "winlog", event: "logon_succeeded" }),
    });
    expect(res.statusCode, res.body).toBe(201);
    const rows = s.db.select().from(incidents).where(eq(incidents.tokenId, t)).all();
    expect(rows).toHaveLength(1);
    expect(rows[0]!.severity).toBe("high");
  });
});

describe("every sensor kind saves disabled on linux", () => {
  it("includes winlog", async () => {
    const s = await setup();
    const res = await save(s, s.linux, [{ kind: "winlog", enabled: false, config: { port: 2222, path: "/srv/decoy", label: "decoy" } }]);
    expect(res.statusCode, res.body).toBe(200);
  });
});

describe("a breadcrumb never points at a winlog sensor", () => {
  it("is refused with the target_invalid refusal of the route, enabled or not", async () => {
    const s = await setup();
    const t = await mkAd(s);
    expect((await save(s, s.win, [winlog([t])])).statusCode).toBe(200);
    const [sensor] = await stored(s, s.win);
    const own = sensor!.config["token_id"] as string;
    const hb = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(s.win.agentKey),
      payload: { agent_id: s.win.agentId, host_writes: { state: "ok", entries: 0 } },
    });
    expect(hb.statusCode).toBe(200);
    const rnd = randomInt(100000);
    for (const kind of ["credentials_note", "script", "ssh_config", "rdp_file"]) {
      const res = await s.app.inject({
        method: "POST",
        url: `/api/v1/agents/${s.win.agentId}/breadcrumbs`,
        headers: s.admin,
        payload: {
          kind,
          path: `C:\\Users\\alice\\Documents\\notes${rnd}.txt`,
          target: { agentId: s.win.agentId, tokenId: own },
        },
      });
      expect(res.statusCode, `${kind}: ${res.body}`).toBe(400);
      expect(code(res), kind).toBe("target_invalid");
      expect(message(res), kind).toContain("winlog");
    }
    expect((clientOf(s.db).prepare("SELECT count(*) AS n FROM breadcrumbs").get() as { n: number }).n).toBe(0);
  });
});

describe("the renderer has nothing for a winlog target", () => {
  const input: RenderInput = {
    kind: "credentials_note",
    platform: "unix",
    seed: "0123456789abcdef0123456789abcdef",
    username: "alice",
    domain: null,
    password: "Zq7mK2vPx9Lw",
    targetHost: "srv01.example.test",
    targetPort: 22,
    targetKind: "winlog",
    targetShare: null,
  };
  it("refuses it in the checks, so a render throws", () => {
    expect(checkRenderInput(input)).toMatch(/targetKind/);
    expect(() => renderBreadcrumb(input)).toThrow(/targetKind/);
  });
});

describe("binding follows the saved set", () => {
  const report = (s: Stack, agent: AgentFixture, t: string) =>
    agent.report({
      tokenId: t,
      severity: "critical",
      eventId: randomBytes(8).toString("hex"),
      event: agentEvent(t, { sensor: "winlog", event: "logon_succeeded" }),
    });

  it("a disabled winlog binds nothing", async () => {
    const s = await setup();
    const t = await mkAd(s);
    expect((await save(s, s.linux, [winlog([t], false)])).statusCode).toBe(200);
    expect((await report(s, s.linux, t)).statusCode).toBe(422);
  });

  it("bound while listed by an enabled winlog; unbound by a save that drops it, disables it or removes the sensor; others keep theirs", async () => {
    const s = await setup();
    const t = await mkAd(s);
    const u = await mkAd(s, ADMINLIKE);
    const other = await mkToken(s, "web_bug");
    // The agent's binding of a non-ad_account token is left alone.
    await s.win.assign(other);
    expect((await save(s, s.win, [winlog([t, u]), { kind: "ssh", enabled: true, config: { token_id: other } }])).statusCode).toBe(200);
    expect((await save(s, s.linux, [winlog([t], false)])).statusCode).toBe(200);
    const ok = await report(s, s.win, t);
    expect(ok.statusCode, ok.body).toBe(201);
    expect(s.db.select().from(incidents).where(eq(incidents.tokenId, t)).all()[0]!.severity).toBe("high");

    for (const sensors of [
      () => [winlog([u]), { kind: "ssh", enabled: true, config: { token_id: other } }],
      () => [winlog([t, u], false), { kind: "ssh", enabled: true, config: { token_id: other } }],
      () => [{ kind: "ssh", enabled: true, config: { token_id: other } }],
    ]) {
      expect((await save(s, s.win, sensors())).statusCode).toBe(200);
      expect((await report(s, s.win, t)).statusCode).toBe(422);
      expect((await report(s, s.linux, t)).statusCode).toBe(422);
      const kept = s.db
        .select()
        .from(agentTokens)
        .where(and(eq(agentTokens.agentId, s.win.agentId), eq(agentTokens.tokenId, other)))
        .get();
      expect(kept).toBeDefined();
      // Re-adding binds again.
      expect((await save(s, s.win, [winlog([t, u]), { kind: "ssh", enabled: true, config: { token_id: other } }])).statusCode).toBe(200);
      expect((await report(s, s.win, t)).statusCode).toBe(201);
    }
  });

  it("a second agent listing the token keeps reporting when the first drops it", async () => {
    const s = await setup();
    const second = await agentFixture(s.app, { hostname: "dc02", platform: "windows/amd64", admin: s.admin });
    const t = await mkAd(s);
    expect((await save(s, s.win, [winlog([t])])).statusCode).toBe(200);
    expect((await save(s, second, [winlog([t])])).statusCode).toBe(200);
    expect((await save(s, s.win, [])).statusCode).toBe(200);
    expect((await report(s, s.win, t)).statusCode).toBe(422);
    expect((await report(s, second, t)).statusCode).toBe(201);
  });
});

describe("more refusals", () => {
  it("a decoy file of an smb or ssh sensor cannot name an ad_account token", async () => {
    const s = await setup();
    const t = await mkAd(s);
    for (const kind of ["smb", "ssh"]) {
      const res = await save(s, s.win, [{ kind, enabled: true, config: { files: [{ name: "run.ps1", token_id: t }] } }]);
      expect(res.statusCode, kind).toBe(400);
      expect(code(res), kind).toBe("winlog_token_invalid");
      expect(message(res), kind).toContain(t);
    }
  });

  it("re-sending a stored config whose listed token was paused since is refused, naming the token", async () => {
    const s = await setup();
    const t = await mkAd(s);
    expect((await save(s, s.win, [winlog([t])])).statusCode).toBe(200);
    const [stored1] = await stored(s, s.win);
    await s.app.inject({ method: "PATCH", url: `/api/v1/tokens/${t}/status`, headers: s.admin, payload: { status: "paused" } });
    const res = await save(s, s.win, [{ kind: "winlog", enabled: true, config: stored1!.config }]);
    expect(res.statusCode).toBe(400);
    expect(code(res)).toBe("winlog_token_invalid");
    expect(message(res)).toContain(t);
    expect(message(res)).toMatch(/paused/);
  });
});

describe("two listed accounts with one name", () => {
  it("are refused, naming both tokens and the name (case folded, computer with its $)", async () => {
    const s = await setup();
    const cases: [Record<string, unknown>, Record<string, unknown>, string][] = [
      [{ ...ADMINLIKE, sam_account_name: "svc_sql" }, { ...ADMINLIKE, sam_account_name: "SVC_SQL" }, "svc_sql"],
      [ADMINLIKE, ADMINLIKE, "adm-helpdesk"],
      [COMPUTER, { ...COMPUTER, sam_account_name: "ws-old01" }, "WS-OLD01$"],
    ];
    for (const [one, two, name] of cases) {
      const a = await mkAd(s, one);
      const b = await mkAd(s, two);
      const res = await save(s, s.win, [winlog([a, b])]);
      expect(res.statusCode, name).toBe(400);
      expect(code(res), name).toBe("winlog_token_invalid");
      expect(message(res), name).toContain(a);
      expect(message(res), name).toContain(b);
      expect(message(res).toLowerCase(), name).toContain(name.toLowerCase());
    }
    // A computer and a user of the same base name differ (the computer's has the $).
    const u = await mkAd(s, { ...ADMINLIKE, sam_account_name: "ws-old01" });
    const c = await mkAd(s, COMPUTER);
    expect((await save(s, s.win, [winlog([u, c])])).statusCode).toBe(200);
  });
});
