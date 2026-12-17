// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { afterEach, describe, expect, it } from "vitest";
import { desc, eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import type Database from "better-sqlite3";
import { MAX_REMOVALS, HOST_WRITE_MAX_ENTRIES } from "@f0/deception-shared";
import { createDb, migrate, type Db } from "./db/index.js";
import { agentDeployments, agents, agentSensors, auditLog } from "./db/schema.js";
import { newId } from "./ids.js";
import { hostPathRefusal } from "./routes/agents.js";
import { buildServer } from "./server.js";
import { endCampaigns } from "./campaigns.js";
import { agentFixture, bearer, putSensors, type AgentFixture } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);

const open: FastifyInstance[] = [];

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

interface DeploymentRow {
  id: string;
  status: string;
  error: string | null;
  note: string | null;
  targetDir: string;
}

async function setup() {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = "i".repeat(24);
  process.env.F0_ENROLLMENT_TOKEN = "e".repeat(24);
  delete process.env.F0_OPEN_MODE;
  const built = buildServer({ dbPath: ":memory:" });
  open.push(built.app);
  await built.app.ready();
  const { app, db } = built;
  const admin = bearer(ADMIN);
  const HOST_WRITES_OK = { state: "ok", entries: 0 };
  /** An agent of this release: it has reported a host-write record. `old`: one of a release before them. */
  const agent = async (platform = "linux/amd64", opts: { old?: boolean } = {}) => {
    const a = await agentFixture(app, { admin, platform });
    if (!opts.old) {
      const res = await beat(a, {});
      expect(res.statusCode).toBe(200);
    }
    return a;
  };

  const mkToken = async (type = "web_bug") => {
    const res = await app.inject({ method: "POST", url: "/api/v1/tokens", headers: admin, payload: { type, memo: "t" } });
    expect(res.statusCode).toBe(201);
    return res.json<{ id: string }>().id;
  };
  const deploy = (a: AgentFixture, tokenId: string, targetDir: string) =>
    app.inject({
      method: "POST",
      url: `/api/v1/agents/${a.agentId}/deploy`,
      headers: admin,
      payload: { token_id: tokenId, target_dir: targetDir },
    });
  const deployments = async (a: AgentFixture) => {
    const res = await app.inject({ method: "GET", url: `/api/v1/agents/${a.agentId}/deployments`, headers: admin });
    expect(res.statusCode).toBe(200);
    return res.json<DeploymentRow[]>();
  };
  const save = (a: AgentFixture, sensors: unknown[]) =>
    putSensors(app, admin, a.agentId, sensors);
  /** A heartbeat; it reports host_writes ok unless `extra` names host_writes (undefined: none, as an older release). */
  function beat(a: AgentFixture, extra: Record<string, unknown> = {}) {
    return app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(a.agentKey),
      payload: { agent_id: a.agentId, ...("host_writes" in extra ? {} : { host_writes: HOST_WRITES_OK }), ...extra },
    });
  }
  const listed = async (a: AgentFixture) => {
    const res = await app.inject({ method: "GET", url: "/api/v1/agents", headers: admin });
    expect(res.statusCode).toBe(200);
    return res.json<{ id: string; hostWrites: unknown; sensors: { kind: string; config: Record<string, unknown> }[] }[]>()
      .find((x) => x.id === a.agentId)!;
  };
  const lastAudit = (action: string) =>
    db.select().from(auditLog).where(eq(auditLog.action, action)).orderBy(desc(auditLog.id)).get();
  /** A pending deployment written straight into the table, as one queued by an earlier release. */
  const queueDirectly = (a: AgentFixture, tokenId: string, targetDir: string, filename = "notes.url") => {
    const id = newId("dep");
    db.insert(agentDeployments)
      .values({
        id,
        agentId: a.agentId,
        tokenId,
        kind: "shortcut",
        targetDir,
        filename,
        url: "https://example.com/x",
        createdAt: new Date().toISOString(),
      })
      .run();
    return id;
  };
  return { app, db, admin, agent, mkToken, deploy, deployments, save, beat, listed, lastAudit, queueDirectly };
}

const body = (res: LightMyRequestResponse) => res.json<{ error?: string; reason?: string; message: string }>();

describe("hostPathRefusal", () => {
  it("accepts a path the rules accept for the agent's platform", () => {
    expect(hostPathRefusal("linux/amd64", "/home/alice/notes.txt")).toBeNull();
    expect(hostPathRefusal("windows/amd64", "C:\\Users\\alice\\notes.txt")).toBeNull();
    expect(hostPathRefusal("darwin/arm64", "/Users/alice/notes.txt")).toBeNull();
  });

  it("refuses a path with 400 path_refused, the reason and a message that does not repeat the path", () => {
    const r = hostPathRefusal("linux/amd64", "/etc/<b>cron</b>");
    expect(r?.status).toBe(400);
    expect(r?.body.error).toBe("path_refused");
    expect(r?.body.reason).toBe("denied");
    expect(r?.body.message).toContain("denied");
    expect(r?.body.message).not.toContain("<b>");
  });

  it("refuses with 409 platform_unknown when the platform maps to no rule set", () => {
    for (const platform of ["unknown", "", "plan9/amd64", "linux", "linux/", "/amd64"]) {
      const r = hostPathRefusal(platform, "/home/alice/notes.txt");
      expect(r?.status, platform).toBe(409);
      expect(r?.body.error).toBe("platform_unknown");
      expect(r?.body.reason).toBeUndefined();
      expect(r?.body.message).toMatch(/platform/);
    }
  });
});

describe("deployments", () => {
  it("attributes manual retirement and refuses inconsistent or closed campaigns", async () => {
    const s = await setup();
    const a = await s.agent();
    const expires = new Date(Date.now() + 600000).toISOString();
    const campaign = { agent:a.agentId, tag:"campaign-manual", directory:"/home/lab", pack:"Knowledge base", expires };
    const create = (extra: Record<string,unknown>) => s.app.inject({ method:"POST", url:"/api/v1/tokens", headers:s.admin,
      payload:{ type:"web_bug", owner:"Lab", placement:a.agentId, tags:[campaign.tag], reviewAt:expires, campaign, ...extra } });
    expect((await create({type:"mcp_config"})).statusCode).toBe(400);
    expect((await create({reviewAt:null})).statusCode).toBe(400);
    expect((await create({campaign:{...campaign,expires:expires.replace(/\.\d+Z$/, "Z")}})).statusCode).toBe(400);
    const token = (await create({})).json().id;
    const deployment = await s.app.inject({method:"POST", url:"/api/v1/agents/"+a.agentId+"/deploy",headers:s.admin,
      payload:{campaign:true,token_id:token,target_dir:campaign.directory}});
    expect(deployment.statusCode).toBe(201);
    const retire = () => s.app.inject({method:"POST",url:"/api/v1/campaigns/retire",headers:s.admin,payload:{tag:campaign.tag}});
    expect((await retire()).statusCode).toBe(200);
    expect((await retire()).statusCode).toBe(200);
    for (const action of ["campaign.retire","token.status","agent.deployment.retire"]) {
      expect(s.lastAudit(action)?.actorKind).toBe("env_admin");
    }
    expect((await create({})).statusCode).toBe(400);
  });
  it("expires the recorded placement, never another token with the tag", async () => {
    const s = await setup();
    const a = await s.agent();
    const expires = new Date(Date.now() + 600000).toISOString();
    const assignment = { agent:a.agentId, tag:"campaign-test", directory:"/home/lab", pack:"Knowledge base", expires };
    const metadata = { type:"web_bug", owner:"Lab", placement:a.agentId, tags:[assignment.tag], reviewAt:expires };
    const create = (campaign?: typeof assignment) => s.app.inject({method:"POST", url:"/api/v1/tokens",
      headers:s.admin, payload:{...metadata,campaign}});
    const unrelated = (await create()).json().id;
    const active = await create(assignment);
    expect(active.statusCode).toBe(201);
    const token = active.json().id;
    expect((await create(assignment)).statusCode).toBe(400);
    const queue = (dir: string) => s.app.inject({method:"POST",url:"/api/v1/agents/"+a.agentId+"/deploy",
      headers:s.admin,payload:{campaign:true,token_id:token,target_dir:dir}});
    expect((await queue("/home/elsewhere")).statusCode).toBe(400);
    const deploy = await queue(assignment.directory);
    expect(deploy.statusCode).toBe(201);
    expect((await queue(assignment.directory)).statusCode).toBe(400);
    const list = () => s.app.inject({url:"/api/v1/campaigns",headers:s.admin});
    expect((await list()).json()).toMatchObject([{token,ended:false,state:"pending",status:"active"}]);
    expect(endCampaigns(s.db, Date.parse(expires)-1)).toBe(0);
    expect(endCampaigns(s.db, Date.parse(expires))).toBe(1);
    expect(endCampaigns(s.db, Date.parse(expires))).toBe(0);
    expect((await list()).json()).toMatchObject([{token,ended:true,state:"retiring",status:"paused"}]);
    expect((await s.app.inject({url:"/api/v1/tokens/"+unrelated,headers:s.admin})).json().status).toBe("active");
    const reply = (await s.beat(a)).json();
    expect(reply.deployments).toEqual([]);
    expect(reply.removals).toMatchObject([{id:deploy.json().id}]);
  });
  it.each(["removed", "changed", "not_ours", "missing", "refused"])("scopes campaign retirement and records %s", async outcome => {
    const s = await setup();
    const a = await s.agent();
    const other = await s.agent();
    const token = await s.mkToken();
    const path = "/api/v1/agents/" + a.agentId + "/deploy";
    const res = await s.app.inject({ method: "POST", url: path, headers: s.admin,
      payload: { campaign: true, token_id: token, target_dir: "/home/alice" } });
    expect(res.statusCode).toBe(201);
    const { id, filename } = res.json();
    expect(filename.startsWith(id + "-")).toBe(true);
    const retire = (agentId: string) => s.app.inject({ method:"POST",
      url:"/api/v1/agents/"+agentId+"/deployments/retire", headers:s.admin, payload:{deploymentId:id} });
    expect((await retire(a.agentId)).statusCode).toBe(409);
    await s.beat(a, { deployment_results: [{id,ok:true}] });
    expect((await retire(other.agentId)).statusCode).toBe(404);
    const replies = await Promise.all([retire(a.agentId), retire(a.agentId)]);
    for (const reply of replies) {
      expect(reply.statusCode).toBe(200);
      expect(reply.json()).toEqual({ ok: true });
    }
    expect((await s.beat(a, { host_writes: undefined })).json().removals).toEqual([]);
    await s.beat(other,{removal_results:[{id,outcome:"removed"}]});
    expect((await s.beat(a)).json().removals).toEqual([{id,path:"/home/alice/"+filename}]);
    expect((await s.beat(a,{removal_results:[{id,outcome}]})).json().removals).toEqual([]);
    expect(await s.deployments(a)).toMatchObject([{status:["removed","missing"].includes(outcome)?"retired":"retire_refused"}]);
  });

  it("refuses a deployment under a denied directory and queues nothing", async () => {
    const s = await setup();
    const a = await s.agent();
    const token = await s.mkToken();
    const res = await s.deploy(a, token, "/etc/cron.d");
    expect(res.statusCode).toBe(400);
    expect(body(res)).toMatchObject({ error: "path_refused", reason: "denied" });
    expect(body(res).message).toContain("denied");
    expect(await s.deployments(a)).toEqual([]);
    expect(s.lastAudit("agent.deploy")).toMatchObject({
      outcome: "error",
      targetId: a.agentId,
      detail: { status: 400, error: "path_refused", reason: "denied" },
    });
    // The relative form is refused too, by its own reason.
    const relative = await s.deploy(a, token, "tmp/x");
    expect(body(relative)).toMatchObject({ error: "path_refused", reason: "not_absolute" });
    expect(await s.deployments(a)).toEqual([]);
  });

  it("refuses a Windows deployment by the Windows rules", async () => {
    const s = await setup();
    const a = await s.agent("windows/amd64");
    const token = await s.mkToken();
    const refused = await s.deploy(a, token, "C:\\Windows\\Temp");
    expect(refused.statusCode).toBe(400);
    expect(body(refused)).toMatchObject({ error: "path_refused", reason: "denied" });
    const queued = await s.deploy(a, token, "C:\\Users\\alice\\Desktop");
    expect(queued.statusCode).toBe(201);
    expect((await s.deployments(a)).map((d) => d.targetDir)).toEqual(["C:\\Users\\alice\\Desktop"]);
    // A Unix path on a Windows agent is not absolute there.
    expect(body(await s.deploy(a, token, "/home/alice"))).toMatchObject({ reason: "not_absolute" });
  });

  it("checks the file name the deployment writes, not only the directory", async () => {
    const s = await setup();
    const a = await s.agent();
    const token = await s.mkToken();
    // The shortcut is <token id>.url: under ~/.ssh it sits beside, not in
    // place of, authorized_keys. A trailing separator on the directory is
    // dropped when the name is joined to it.
    expect((await s.deploy(a, token, "/home/alice/.ssh")).statusCode).toBe(201);
    expect((await s.deploy(a, token, "/home/alice/")).statusCode).toBe(201);
    // An uploaded image keeps the file name the operator gave it.
    const image = await s.mkToken("custom_image");
    const upload = await s.app.inject({
      method: "POST",
      url: `/api/v1/tokens/${image}/image`,
      headers: s.admin,
      payload: { data: Buffer.from("not really a png").toString("base64"), contentType: "image/png", filename: "authorized_keys" },
    });
    expect(upload.statusCode).toBe(200);
    expect(body(await s.deploy(a, image, "/home/alice/.ssh"))).toMatchObject({ error: "path_refused", reason: "denied" });
    expect(body(await s.deploy(a, image, "/home/alice/.ssh")).message).toContain(".ssh/authorized_keys");
    expect((await s.deploy(a, image, "/home/alice/Documents")).statusCode).toBe(201);
  });

  it("refuses a deployment to an agent of unknown platform", async () => {
    const s = await setup();
    const a = await s.agent("unknown");
    const token = await s.mkToken();
    const res = await s.deploy(a, token, "/home/alice");
    expect(res.statusCode).toBe(409);
    expect(body(res).error).toBe("platform_unknown");
    expect(body(res).message).toMatch(/platform/);
    expect(await s.deployments(a)).toEqual([]);
    expect(s.lastAudit("agent.deploy")).toMatchObject({ outcome: "error", detail: { status: 409, error: "platform_unknown" } });
  });

  it("fails a pending deployment queued before the rules, instead of sending it", async () => {
    const s = await setup();
    const a = await s.agent();
    const token = await s.mkToken();
    const old = s.queueDirectly(a, token, "/etc");
    const good = s.queueDirectly(a, token, "/home/alice");
    const res = await s.beat(a);
    expect(res.statusCode).toBe(200);
    expect(res.json<{ deployments: { id: string }[] }>().deployments.map((d) => d.id)).toEqual([good]);
    const rows = await s.deployments(a);
    expect(rows.find((d) => d.id === old)).toMatchObject({
      status: "failed",
      error: "refused by the host path rules: denied",
    });
    expect(rows.find((d) => d.id === good)?.status).toBe("pending");
    // Not sent on a later beat either.
    const again = await s.beat(a);
    expect(again.json<{ deployments: { id: string }[] }>().deployments.map((d) => d.id)).toEqual([good]);
  });

  it("checks a pending deployment's directory joined with its file name at delivery", async () => {
    const s = await setup();
    const a = await s.agent();
    const token = await s.mkToken();
    const keys = s.queueDirectly(a, token, "/home/alice/.ssh", "authorized_keys");
    const beside = s.queueDirectly(a, token, "/home/alice/.ssh", "notes.url");
    const res = await s.beat(a);
    expect(res.json<{ deployments: { id: string }[] }>().deployments.map((d) => d.id)).toEqual([beside]);
    expect((await s.deployments(a)).find((d) => d.id === keys)).toMatchObject({
      status: "failed",
      error: "refused by the host path rules: denied",
    });
  });

  it("refuses a Windows deployment to a bare drive, which the agent would join relative to that drive", async () => {
    const s = await setup();
    const a = await s.agent("windows/amd64");
    const token = await s.mkToken();
    for (const dir of ["C:", "c:", "D:"]) {
      const res = await s.deploy(a, token, dir);
      expect(res.statusCode, dir).toBe(400);
      expect(body(res), dir).toMatchObject({ error: "path_refused", reason: "not_absolute" });
    }
    expect(body(await s.deploy(a, token, "\\\\srv02\\share"))).toMatchObject({ reason: "unc" });
    expect(await s.deployments(a)).toEqual([]);
    // A drive's root is absolute.
    expect((await s.deploy(a, token, "D:\\")).statusCode).toBe(201);
    // Queued before the rules: refused at delivery the same way.
    const bare = s.queueDirectly(a, token, "C:");
    await s.beat(a);
    expect((await s.deployments(a)).find((d) => d.id === bare)).toMatchObject({
      status: "failed",
      error: "refused by the host path rules: not_absolute",
    });
  });

  it("fails a pending deployment of an agent whose platform no rule covers", async () => {
    const s = await setup();
    const a = await s.agent("plan9/386");
    const token = await s.mkToken();
    const id = s.queueDirectly(a, token, "/home/alice");
    const res = await s.beat(a);
    expect(res.json<{ deployments: unknown[] }>().deployments).toEqual([]);
    expect((await s.deployments(a)).find((d) => d.id === id)).toMatchObject({
      status: "failed",
      error: "refused by the host path rules: platform_unknown",
    });
  });

  it("keeps the note of a deployment that was already present", async () => {
    const s = await setup();
    const a = await s.agent();
    const token = await s.mkToken();
    const id = body(await s.deploy(a, token, "/home/alice")) as unknown as { id: string };
    const failed = body(await s.deploy(a, token, "/home/bob")) as unknown as { id: string };
    const note = "already_present: the file was there with these bytes; it was not written";
    const res = await s.beat(a, {
      deployment_results: [
        { id: id.id, ok: true, note },
        // A failure's note is not kept: the error says what happened.
        { id: failed.id, ok: false, error: "path refused (exists_not_ours): …", note: "ignored" },
      ],
    });
    expect(res.statusCode).toBe(200);
    const rows = await s.deployments(a);
    expect(rows.find((d) => d.id === id.id)).toMatchObject({ status: "done", note, error: null });
    expect(rows.find((d) => d.id === failed.id)).toMatchObject({ status: "failed", note: null });
  });

  it("refuses a note over 200 characters and cleans the one it keeps", async () => {
    const s = await setup();
    const a = await s.agent();
    const token = await s.mkToken();
    const dep = body(await s.deploy(a, token, "/home/alice")) as unknown as { id: string };
    const long = await s.beat(a, { deployment_results: [{ id: dep.id, ok: true, note: "n".repeat(201) }] });
    expect(long.statusCode).toBe(400);
    expect(body(long).message).toContain("deployment_results.0.note");
    expect((await s.deployments(a))[0]?.status).toBe("pending");
    await s.beat(a, { deployment_results: [{ id: dep.id, ok: true, note: "already_present:\u0000\u202e<b>x</b>\nsecond" }] });
    expect((await s.deployments(a))[0]?.note).toBe("already_present:  <b>x</b> second");
  });
});

describe("planted_credential paths", () => {
  it("refuses a planted_credential path the rules refuse", async () => {
    const s = await setup();
    const a = await s.agent();
    const res = await s.save(a, [{ kind: "planted_credential", config: { path: "/usr/x", label: "aws" } }]);
    expect(res.statusCode).toBe(400);
    expect(body(res)).toMatchObject({ error: "path_refused", reason: "denied" });
    expect(body(res).message).toMatch(/^sensors\.0\.config\.path: .*denied/);
    expect(s.lastAudit("agent.sensors_set")).toMatchObject({
      outcome: "error",
      detail: { status: 400, path_refused: { sensor: 0, reason: "denied" } },
    });
    expect((await s.listed(a)).sensors).toEqual([]);
    // file_watch only reads its paths: they are not checked.
    const watch = await s.save(a, [{ kind: "file_watch", config: { path: "/etc/shadow" } }]);
    expect(watch.statusCode).toBe(200);
    const ok = await s.save(a, [
      { kind: "file_watch", config: { path: "/etc/shadow" } },
      { kind: "planted_credential", config: { path: "/home/alice/.aws/credentials", label: "aws" } },
    ]);
    expect(ok.statusCode).toBe(200);
  });

  it("checks a disabled planted_credential sensor too", async () => {
    const s = await setup();
    const a = await s.agent();
    const res = await s.save(a, [
      { kind: "ssh", config: {} },
      { kind: "planted_credential", enabled: false, config: { path: "/etc/x" } },
    ]);
    expect(res.statusCode).toBe(400);
    expect(body(res)).toMatchObject({ error: "path_refused", reason: "denied" });
    expect(body(res).message).toMatch(/^sensors\.1\.config\.path: /);
    expect((await s.listed(a)).sensors).toEqual([]);
  });

  it("refuses a planted_credential sensor without a path, or with a path that is not a string", async () => {
    const s = await setup();
    const a = await s.agent();
    for (const config of [{}, { path: 42 }, { path: ["/home/alice/x"] }]) {
      const res = await s.save(a, [{ kind: "ssh", config: {} }, { kind: "planted_credential", config }]);
      expect(res.statusCode).toBe(400);
      expect(body(res).message).toMatch(/^sensors\.1\.config\.path: /);
    }
  });

  it("refuses a planted_credential sensor on an agent of unknown platform", async () => {
    const s = await setup();
    const a = await s.agent("unknown");
    const res = await s.save(a, [{ kind: "planted_credential", config: { path: "/home/alice/x" } }]);
    expect(res.statusCode).toBe(409);
    expect(body(res).error).toBe("platform_unknown");
    expect(body(res).message).toMatch(/^sensors\.0\.config\.path: /);
    // The other kinds still save on such an agent.
    expect((await s.save(a, [{ kind: "ssh", config: {} }])).statusCode).toBe(200);
  });

  it("names the stored entry the rules now refuse when an unrelated sensor of the set is saved", async () => {
    const s = await setup();
    const a = await s.agent();
    expect((await s.save(a, [{ kind: "ssh", config: { banner: "SSH-2.0-OpenSSH_9.6" } }])).statusCode).toBe(200);
    // Saved by a release before the rules: written straight into the table.
    s.db.insert(agentSensors)
      .values({
        id: newId("sns"),
        agentId: a.agentId,
        kind: "planted_credential",
        enabled: true,
        config: { path: "/etc/aws-credentials", label: "aws" },
        createdAt: new Date(Date.now() + 1000).toISOString(),
      })
      .run();
    const before = (await s.listed(a)).sensors;
    // The console sends the whole set back with the banner changed.
    const resent = before.map((x, i) =>
      i === 0 ? { kind: x.kind, config: { ...x.config, banner: "SSH-2.0-OpenSSH_9.7" } } : { kind: x.kind, config: x.config },
    );
    const res = await s.save(a, resent);
    expect(res.statusCode).toBe(400);
    expect(body(res).message).toMatch(/^sensors\.1\.config\.path: .*\(denied\).*under \/etc/);
    expect(body(res).message).toMatch(/planted_credential/);
    // Nothing changed.
    expect((await s.listed(a)).sensors).toEqual(before);
    // Fixing that entry (or dropping it) lets the save through.
    const fixed = resent.map((x, i) => (i === 1 ? { ...x, config: { ...x.config, path: "/home/alice/.aws/credentials" } } : x));
    expect((await s.save(a, fixed)).statusCode).toBe(200);
  });
});

describe("re-enrollment", () => {
  it("takes the platform and version of the re-enrolling agent, so its rules apply, and audits a platform change", async () => {
    const s = await setup();
    const enroll = (platform: string, version: string) =>
      s.app.inject({
        method: "POST",
        url: "/api/v1/agent/enroll",
        payload: { enrollment_token: process.env.F0_ENROLLMENT_TOKEN, hostname: "ws01", platform, version },
      });
    const first = await enroll("linux/amd64", "1.0.0");
    expect(first.statusCode).toBe(201);
    const { agent_id: id, agent_key: firstKey } = first.json<{ agent_id: string; agent_key: string }>();
    // A release with host-write records (deployments go to no other).
    const reported = { state: "ok", entries: 0 };
    await s.app.inject({ method: "POST", url: "/api/v1/agent/heartbeat", headers: bearer(firstKey), payload: { agent_id: id, host_writes: reported } });
    const token = await s.mkToken();
    const path = "/Users/alice/Library/LaunchAgents";
    const deploy = () =>
      s.app.inject({
        method: "POST",
        url: `/api/v1/agents/${id}/deploy`,
        headers: s.admin,
        payload: { token_id: token, target_dir: path },
      });
    // Not denied by the Linux rules.
    expect((await deploy()).statusCode).toBe(201);

    expect((await s.app.inject({ method: "POST", url: `/api/v1/agents/${id}/reenroll`, headers: s.admin })).statusCode).toBe(200);
    const again = await enroll("darwin/arm64", "1.1.0");
    expect(again.statusCode).toBe(200);
    expect(again.json<{ agent_id: string }>().agent_id).toBe(id);
    const listed = (await s.app.inject({ method: "GET", url: "/api/v1/agents", headers: s.admin }))
      .json<{ id: string; platform: string; version: string }[]>()
      .find((x) => x.id === id);
    expect(listed).toMatchObject({ platform: "darwin/arm64", version: "1.1.0" });
    expect(body(await deploy())).toMatchObject({ error: "path_refused", reason: "denied" });
    // The pending deployment queued under the Linux rules is failed at delivery.
    const key = again.json<{ agent_key: string }>().agent_key;
    const beat = await s.app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(key),
      payload: { agent_id: id, host_writes: reported },
    });
    expect(beat.json<{ deployments: unknown[] }>().deployments).toEqual([]);
    expect((await s.deployments({ agentId: id } as AgentFixture))[0]?.error).toMatch(/^refused by the host path rules/);
    expect(s.lastAudit("agent.enroll")?.detail).toEqual({
      reenrolled: true,
      approval: "approved",
      platform: { from: "linux/amd64", to: "darwin/arm64" },
    });

    // The same platform again: no change recorded.
    await s.app.inject({ method: "POST", url: `/api/v1/agents/${id}/reenroll`, headers: s.admin });
    expect((await enroll("darwin/arm64", "1.2.0")).statusCode).toBe(200);
    expect(s.lastAudit("agent.enroll")?.detail).toEqual({ reenrolled: true, approval: "approved" });
  });
});

describe("the host-write state", () => {
  it("stores the host-write state an agent reports and shows it", async () => {
    const s = await setup();
    const a = await s.agent();
    const quiet = await s.agent();
    const state = { state: "unreadable", entries: 3, error: "the manifest could not be read" };
    expect((await s.beat(a, { host_writes: state })).statusCode).toBe(200);
    expect((await s.listed(a)).hostWrites).toEqual(state);
    expect((await s.beat(quiet, { host_writes: undefined })).statusCode).toBe(200);
    expect((await s.listed(quiet)).hostWrites).toBeNull();
    // Without an error, none is shown.
    await s.beat(a, { host_writes: { state: "ok", entries: 0 } });
    expect((await s.listed(a)).hostWrites).toEqual({ state: "ok", entries: 0 });
  });

  it("forgets the state when the agent stops reporting one (a release before host-write records)", async () => {
    const s = await setup();
    const a = await s.agent();
    await s.beat(a, { host_writes: { state: "ok", entries: 2 } });
    expect((await s.listed(a)).hostWrites).toEqual({ state: "ok", entries: 2 });
    await s.beat(a, { host_writes: undefined });
    expect((await s.listed(a)).hostWrites).toBeNull();
  });

  it("refuses a heartbeat whose host-write state is malformed", async () => {
    const s = await setup();
    const a = await s.agent(undefined, { old: true });
    const cases: [Record<string, unknown>, string][] = [
      [{ host_writes: { state: "ok", entries: HOST_WRITE_MAX_ENTRIES + 1 } }, "host_writes.entries"],
      [{ host_writes: { state: "ok", entries: -1 } }, "host_writes.entries"],
      [{ host_writes: { state: "ok", entries: 1.5 } }, "host_writes.entries"],
      [{ host_writes: { state: "broken", entries: 0 } }, "host_writes.state"],
      [{ host_writes: { state: "unreadable", entries: 0, error: "e".repeat(501) } }, "host_writes.error"],
      [{ host_writes: "ok" }, "host_writes"],
    ];
    for (const [extra, field] of cases) {
      const res = await s.beat(a, extra);
      expect(res.statusCode, field).toBe(400);
      expect(body(res).message).toContain(field);
    }
    // Nothing of a refused heartbeat is applied.
    expect((await s.listed(a)).hostWrites).toBeNull();
  });

  it("caps and cleans the error text it stores", async () => {
    const s = await setup();
    const a = await s.agent();
    const error = `<img src=x onerror=alert(1)>\u0007\u2028line\r\n${"é".repeat(460)}`;
    expect((await s.beat(a, { host_writes: { state: "unavailable", entries: 0, error } })).statusCode).toBe(200);
    const shown = (await s.listed(a)).hostWrites as { error: string };
    // Markup is kept as text (the console renders it inertly); controls and separators are spaces.
    expect(shown.error.startsWith("<img src=x onerror=alert(1)>  line")).toBe(true);
    expect(shown.error).not.toMatch(/[\u0000-\u001f\u2028]/);
    expect([...shown.error].length).toBeLessThanOrEqual(500);
    const stored = s.db.select({ hostWrites: agents.hostWrites }).from(agents).where(eq(agents.id, a.agentId)).get();
    expect(Buffer.byteLength(stored?.hostWrites ?? "")).toBeLessThan(2048);
  });

  it("shows null for a stored state that is not one (a damaged row)", async () => {
    const s = await setup();
    const a = await s.agent();
    const client = (s.db as unknown as { $client: Database.Database }).$client;
    for (const raw of ['{"state":"ok","entries":9999}', "not json {", '"ok"']) {
      client.prepare("UPDATE agents SET host_writes = ? WHERE id = ?").run(raw, a.agentId);
      expect((await s.listed(a)).hostWrites, raw).toBeNull();
    }
  });

  it("accepts removal results within their bounds and refuses them beyond", async () => {
    const s = await setup();
    const a = await s.agent();
    const result = (i: number) => ({ id: `brc_${i}`, outcome: "not_ours", error: "path refused (in_use): …" });
    const within = Array.from({ length: MAX_REMOVALS }, (_, i) => result(i));
    expect((await s.beat(a, { removal_results: within })).statusCode).toBe(200);
    const cases: [Record<string, unknown>, string][] = [
      [{ removal_results: [...within, result(MAX_REMOVALS)] }, "removal_results"],
      [{ removal_results: [{ id: "", outcome: "removed" }] }, "removal_results.0.id"],
      [{ removal_results: [{ id: "x".repeat(65), outcome: "removed" }] }, "removal_results.0.id"],
      [{ removal_results: [{ id: "x", outcome: "deleted" }] }, "removal_results.0.outcome"],
      [{ removal_results: [{ id: "x", outcome: "refused", error: "e".repeat(501) }] }, "removal_results.0.error"],
    ];
    for (const [extra, field] of cases) {
      const res = await s.beat(a, extra);
      expect(res.statusCode, field).toBe(400);
      expect(body(res).message).toContain(field);
    }
  });
});

describe("the migration", () => {
  const client = (db: Db) => (db as unknown as { $client: Database.Database }).$client;
  const columns = (c: Database.Database, table: string) =>
    (c.pragma(`table_info(${table})`) as { name: string }[]).map((x) => x.name);

  it("adds host_writes and note to a populated database, keeps its rows, and runs again without change", () => {
    const db = createDb(":memory:");
    migrate(db);
    const c = client(db);
    // The schema before this change: taking the additions away leaves what an older database has.
    c.exec("ALTER TABLE agents DROP COLUMN host_writes");
    c.exec("ALTER TABLE agent_deployments DROP COLUMN note");
    expect(columns(c, "agents")).not.toContain("host_writes");
    expect(columns(c, "agent_deployments")).not.toContain("note");
    const at = "2026-12-01T00:00:00.000Z";
    c.prepare("INSERT INTO agents (id, agent_key_hash, hostname, platform, created_at) VALUES ('agt_a', 'h', 'ws01', 'linux/amd64', ?)").run(at);
    c.prepare(
      "INSERT INTO agent_deployments (id, agent_id, token_id, kind, target_dir, filename, status, created_at) VALUES ('dep_1', 'agt_a', 't', 'shortcut', '/etc', 'x.url', 'done', ?)",
    ).run(at);

    migrate(db);
    expect(columns(c, "agents")).toContain("host_writes");
    expect(columns(c, "agent_deployments")).toContain("note");
    expect(c.prepare("SELECT id, hostname, host_writes FROM agents").all()).toEqual([
      { id: "agt_a", hostname: "ws01", host_writes: null },
    ]);
    expect(c.prepare("SELECT id, status, note FROM agent_deployments").all()).toEqual([
      { id: "dep_1", status: "done", note: null },
    ]);

    c.prepare("UPDATE agents SET host_writes = ?").run('{"state":"ok","entries":1}');
    migrate(db);
    expect(c.prepare("SELECT host_writes FROM agents").get()).toEqual({ host_writes: '{"state":"ok","entries":1}' });
    expect(columns(c, "agents").filter((x) => x === "host_writes")).toHaveLength(1);
  });
});

describe("an agent of a release before host-write records", () => {
  // Such an agent writes a deployment over an existing file, 0644, creating its
  // directory anywhere; a planted file it writes only where nothing is, but it
  // creates its directories anywhere and follows a link at its path. The
  // console sends it no deployment and no new or changed planted file.
  const OK = { state: "ok", entries: 0 };

  it("is refused a deployment, 409 agent_too_old, until it reports a host-write record", async () => {
    const s = await setup();
    const a = await s.agent(undefined, { old: true });
    const token = await s.mkToken();
    const res = await s.deploy(a, token, "/home/alice");
    expect(res.statusCode).toBe(409);
    expect(body(res)).toMatchObject({ error: "agent_too_old" });
    expect(body(res).message).toBe(
      "this agent has not reported a host-write record: it is of an earlier release (which writes a " +
        "deployment's file over an existing one, readable by every user, and creates its directory anywhere), " +
        "or it has not sent a heartbeat since it was enrolled; a deployment is accepted once it reports one: " +
        "upgrade it, or wait for its first heartbeat",
    );
    expect(await s.deployments(a)).toEqual([]);
    expect(s.lastAudit("agent.deploy")).toMatchObject({ outcome: "error", detail: { error: "agent_too_old", status: 409 } });
    expect((await s.beat(a, { host_writes: OK })).statusCode).toBe(200);
    expect((await s.deploy(a, token, "/home/alice")).statusCode).toBe(201);
  });

  it("fails the deployments queued for it before the API was upgraded, with one audit row, and sends none", async () => {
    const s = await setup();
    const a = await s.agent(undefined, { old: true });
    const token = await s.mkToken();
    const queued = [s.queueDirectly(a, token, "/home/alice"), s.queueDirectly(a, token, "/home/bob")];
    const res = await s.beat(a, { host_writes: undefined });
    expect(res.statusCode).toBe(200);
    expect(res.json<{ deployments: unknown[] }>().deployments).toEqual([]);
    const rows = await s.deployments(a);
    for (const id of queued) {
      expect(rows.find((d) => d.id === id)).toMatchObject({
        status: "failed",
        error:
          "agent_too_old: this agent's heartbeat carries no host-write record: it is of an earlier release " +
          "(which writes a deployment's file over an existing one, readable by every user, and creates its " +
          "directory anywhere); upgrade the agent, then deploy again",
      });
    }
    const audits = () => s.db.select().from(auditLog).where(eq(auditLog.action, "agent.deploy")).all();
    expect(audits()).toHaveLength(1);
    expect(audits()[0]).toMatchObject({
      actorKind: "system",
      outcome: "error",
      targetId: a.agentId,
      detail: { error: "agent_too_old", deployments: [...queued].sort(), failed: 2 },
    });
    await s.beat(a, { host_writes: undefined });
    expect(audits()).toHaveLength(1);
    // Once upgraded, a deployment queued then is sent.
    await s.beat(a, { host_writes: OK });
    const later = s.queueDirectly(a, token, "/home/carol");
    const sent = await s.beat(a, { host_writes: OK });
    expect(sent.json<{ deployments: { id: string }[] }>().deployments.map((d) => d.id)).toEqual([later]);
  });

  it("is refused a new or changed planted_credential sensor; one saved before is kept and still delivered", async () => {
    const s = await setup();
    const a = await s.agent(undefined, { old: true });
    const planted = { kind: "planted_credential", config: { path: "/home/alice/.aws/credentials", label: "aws" } };
    const res = await s.save(a, [{ kind: "ssh", config: {} }, planted]);
    expect(res.statusCode).toBe(409);
    expect(body(res)).toMatchObject({ error: "agent_too_old" });
    expect(body(res).message).toBe(
      "sensors.1: this agent has not reported a host-write record: it is of an earlier release (which " +
        "creates a planted file's directories anywhere and writes the file through a link at its path), or it " +
        "has not sent a heartbeat since it was enrolled; a new or changed planted_credential sensor is " +
        "accepted once it reports one: upgrade it, or wait for its first heartbeat",
    );
    // Reading sensors write nothing: a file_watch is saved.
    expect((await s.save(a, [{ kind: "file_watch", config: { path: "/home/alice/.aws/credentials" } }])).statusCode).toBe(200);
    // One saved by a release before this rule: written straight into the table.
    s.db.insert(agentSensors)
      .values({
        id: newId("sns"),
        agentId: a.agentId,
        kind: "planted_credential",
        enabled: true,
        config: { path: "/home/alice/notes.txt", label: "notes" },
        createdAt: new Date(Date.now() + 1000).toISOString(),
      })
      .run();
    const delivered = await s.beat(a, { host_writes: undefined });
    expect(delivered.json<{ sensors: { kind: string }[] }>().sensors.map((x) => x.kind)).toContain("planted_credential");
    // The console sends it back unchanged with the rest: saved.
    const before = (await s.listed(a)).sensors.map((x) => ({ kind: x.kind, config: x.config }));
    expect((await s.save(a, [...before, { kind: "ssh", config: {} }])).statusCode).toBe(200);
    // Changed (another path, another content or label): refused.
    for (const change of [{ path: "/home/alice/notes2.txt" }, { content: "x" }, { label: "other" }]) {
      const now = (await s.listed(a)).sensors.map((x) => ({ kind: x.kind, config: x.kind === "planted_credential" ? { ...x.config, ...change } : x.config }));
      const refused = await s.save(a, now);
      expect(refused.statusCode, JSON.stringify(change)).toBe(409);
      expect(body(refused)).toMatchObject({ error: "agent_too_old" });
    }
    // Disabled, it is saved (that release runs no disabled sensor); enabling it is refused.
    expect((await s.save(a, [{ ...planted, enabled: false }])).statusCode).toBe(200);
    expect((await s.save(a, [{ ...planted, enabled: true }])).statusCode).toBe(409);
    // Upgraded: saved.
    await s.beat(a, { host_writes: OK });
    expect((await s.save(a, [planted])).statusCode).toBe(200);
  });
});
