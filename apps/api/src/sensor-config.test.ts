// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { createHash, randomBytes, randomInt } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { and, desc, eq } from "drizzle-orm";
import type Database from "better-sqlite3";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { AUDIT_DETAIL_MAX_BYTES } from "./audit.js";
import {
  DECOY_FILE_LIMITS,
  MAX_HEARTBEAT_ANSWER_BYTES,
  deliveredDecoyFileSchema,
  sensorKindSchema,
  type UndeliveredFile,
} from "@f0/deception-shared";
import { agentDeployments, agentTokens, auditLog, tokenFiles, tokens } from "./db/schema.js";
import { newId, newTokenId } from "./ids.js";
import { cachedDecoyVersion, forgetDecoyHash, hasCachedDecoyHash, stampModified, sweepDecoyHashes } from "./decoy-files.js";
import { SEALED_PREFIX } from "./sealing.js";
import { buildDeployment } from "./routes/agents.js";
import { buildServer } from "./server.js";
import { agentEvent, agentFixture, bearer, putSensors } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN", "F0_OPEN_MODE", "F0_MASTER_KEY"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const DAY = 86_400_000;
const BUDGET = DECOY_FILE_LIMITS.maxAgentArtifactBytes;

const open: FastifyInstance[] = [];

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

interface StoredSensor {
  id: string;
  kind: string;
  undelivered?: UndeliveredFile[];
  config: Record<string, unknown> & { files?: Record<string, unknown>[] };
}

async function setup() {
  process.env.F0_ADMIN_TOKEN = ADMIN;
  process.env.F0_INTERNAL_SECRET = "i".repeat(24);
  process.env.F0_ENROLLMENT_TOKEN = "e".repeat(24);
  delete process.env.F0_OPEN_MODE;
  const built = buildServer({ dbPath: ":memory:" });
  open.push(built.app);
  // What request loggers warn, for the tests that check what is logged.
  const warnings: string[] = [];
  built.app.addHook("onRequest", async (req) => {
    const warn = req.log.warn.bind(req.log);
    req.log.warn = ((...args: unknown[]) => {
      warnings.push(args.map(String).join(" "));
      return (warn as (...a: unknown[]) => void)(...args);
    }) as typeof req.log.warn;
  });
  await built.app.ready();
  const { app, db } = built;
  const admin = bearer(ADMIN);
  const fixture = await agentFixture(app, { admin });
  // An agent of this release: it reports a host-write record on every beat
  // (deployments go to no other), and its first beat lists the decoy files it
  // holds (none).
  const HOST_WRITES_OK = { state: "ok", entries: 0 };
  const reportedHostWrites = await app.inject({
    method: "POST",
    url: "/api/v1/agent/heartbeat",
    headers: bearer(fixture.agentKey),
    payload: { agent_id: fixture.agentId, host_writes: HOST_WRITES_OK, decoy_have: [] },
  });
  expect(reportedHostWrites.statusCode).toBe(200);

  const save = (sensors: unknown[], agentId = fixture.agentId): Promise<LightMyRequestResponse> =>
    putSensors(app, admin, agentId, sensors);
  const stored = async (): Promise<StoredSensor[]> => {
    const res = await app.inject({ method: "GET", url: "/api/v1/agents", headers: admin });
    expect(res.statusCode).toBe(200);
    return res.json<{ id: string; sensors: StoredSensor[] }[]>().find((a) => a.id === fixture.agentId)!.sensors;
  };
  const beatRaw = () =>
    app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(fixture.agentKey),
      payload: { agent_id: fixture.agentId, host_writes: HOST_WRITES_OK },
    });
  /** A heartbeat with more fields, `decoy_have` say. */
  const beatWith = (extra: Record<string, unknown>) =>
    app.inject({
      method: "POST",
      url: "/api/v1/agent/heartbeat",
      headers: bearer(fixture.agentKey),
      payload: { agent_id: fixture.agentId, host_writes: HOST_WRITES_OK, ...extra },
    });
  const beat = async () => {
    const res = await beatRaw();
    expect(res.statusCode).toBe(200);
    return res.json<{ sensors: StoredSensor[] }>();
  };
  const mkToken = async (type: string) => {
    const res = await app.inject({ method: "POST", url: "/api/v1/tokens", headers: admin, payload: { type, memo: "t" } });
    expect(res.statusCode).toBe(201);
    return res.json<{ id: string }>().id;
  };
  const revoke = async (tokenId: string) => {
    const res = await app.inject({ method: "DELETE", url: `/api/v1/tokens/${tokenId}`, headers: admin });
    expect(res.statusCode).toBe(200);
  };
  /** A custom_image token whose image is `size` random bytes (or `bytes`), uploaded as `encode` gives them. */
  const image = async (
    size: number,
    tokenId?: string,
    bytes: Buffer = randomBytes(size),
    encode = (b: Buffer) => b.toString("base64"),
  ) => {
    const id = tokenId ?? (await mkToken("custom_image"));
    const res = await app.inject({
      method: "POST",
      url: `/api/v1/tokens/${id}/image`,
      headers: admin,
      payload: { data: encode(bytes), contentType: "image/png", filename: "photo.png" },
    });
    expect(res.statusCode).toBe(200);
    return id;
  };
  const fileData = (tokenId: string, idx: number) =>
    db
      .select({ data: tokenFiles.data })
      .from(tokenFiles)
      .where(and(eq(tokenFiles.tokenId, tokenId), eq(tokenFiles.idx, idx)))
      .get()?.data;
  const deploy = (tokenId: string) =>
    app.inject({
      method: "POST",
      url: `/api/v1/agents/${fixture.agentId}/deploy`,
      headers: admin,
      payload: { token_id: tokenId, target_dir: "/srv/share" },
    });
  return { app, db, admin, fixture, warnings, save, stored, beat, beatRaw, beatWith, mkToken, revoke, image, fileData, deploy };
}

const message = (res: LightMyRequestResponse) => res.json<{ message: string }>().message;
/** The hex SHA-256 of the bytes a base64 string holds. */
const sha256Of = (b64: string | undefined) => createHash("sha256").update(Buffer.from(b64 ?? "", "base64")).digest("hex");

describe("sensor configuration checks", () => {
  it("refuses a banner that is not 1 to 200 printable ASCII characters", async () => {
    const { save } = await setup();
    for (const banner of ["SSH-2.0-OpenSSH_9.6\r\nX", "é", "", "a".repeat(201)]) {
      const res = await save([{ kind: "ssh", config: { banner } }]);
      expect(res.statusCode, JSON.stringify(banner)).toBe(400);
      expect(message(res)).toBe("sensors.0.config.banner: banner must be 1 to 200 printable ASCII characters");
    }
    expect((await save([{ kind: "ssh", config: { banner: "a".repeat(200) } }])).statusCode).toBe(200);
  });

  it("refuses 17 files, 8193 bytes of text, a bad file name and a bad share name", async () => {
    const { save } = await setup();
    const file = (i: number) => ({ name: `f${i}.txt`, text: "x" });
    const cases: [Record<string, unknown>, string][] = [
      [{ files: Array.from({ length: 17 }, (_, i) => file(i)) }, "files"],
      [{ files: [{ name: "big.txt", text: "a".repeat(8193) }] }, "files"],
      [{ files: [{ name: "a/b.txt", text: "x" }] }, "files"],
      [{ files: [{ name: "NUL.txt", text: "x" }] }, "files"],
      [{ share: "IPC$" }, "share"],
      [{ share: "a b" }, "share"],
    ];
    for (const [config, field] of cases) {
      const res = await save([{ kind: "smb", config }]);
      expect(res.statusCode, JSON.stringify(config).slice(0, 80)).toBe(400);
      expect(message(res)).toContain(field);
    }
    expect((await save([{ kind: "smb", config: { share: "Finance", files: [file(1)] } }])).statusCode).toBe(200);
  });

  it("takes files and share on smb and ssh only", async () => {
    const { save } = await setup();
    const files = [{ name: "notes.txt", text: "hi" }];
    for (const kind of sensorKindSchema.options) {
      const serves = kind === "smb" || kind === "ssh";
      for (const [key, value] of [
        ["files", files],
        ["share", "Finance"],
      ] as const) {
        const res = await save([{ kind, config: { [key]: value } }]);
        expect(res.statusCode, `${kind} ${key}`).toBe(serves ? 200 : 400);
        if (!serves) expect(message(res)).toBe(`sensors.0.config.${key}: only an smb or ssh sensor takes ${key}`);
      }
    }
  });

  it("names the field without echoing a large value", async () => {
    const { save } = await setup();
    const big = "k".repeat(100_000);
    for (const config of [
      { files: [{ name: "a.txt", text: "x", [big]: 1 }] },
      { banner: big },
      { share: big },
      { files: [{ name: big, text: "x" }] },
    ]) {
      const res = await save([{ kind: "smb", config }]);
      expect(res.statusCode).toBe(400);
      expect(res.body.length).toBeLessThan(1000);
    }
    const res = await save([{ kind: "ssh", config: { token_id: big } }]);
    expect(res.statusCode).toBe(400);
    expect(res.body.length).toBeLessThan(1000);
  });

  it("keeps the configuration keys it does not know, on any kind", async () => {
    const { save, stored, beat } = await setup();
    const config = { banner: "SSH-2.0-OpenSSH_9.6", port: 2222, extra: { nested: [1, "two"] } };
    expect((await save([{ kind: "http_login", config }])).statusCode).toBe(200);
    expect((await stored())[0]?.config).toMatchObject(config);
    expect((await beat()).sensors[0]?.config).toMatchObject(config);
  });

  it("refuses a file whose token is unknown, revoked or has no file, naming both", async () => {
    const { save, stored, mkToken, revoke } = await setup();
    expect((await save([{ kind: "smb", config: { share: "Finance" } }])).statusCode).toBe(200);
    const before = await stored();

    const unknown = "zz" + "q".repeat(20);
    let res = await save([{ kind: "smb", config: { files: [{ name: "x.docx", token_id: unknown }] } }]);
    expect(res.statusCode).toBe(400);
    expect(message(res)).toContain('file "x.docx"');
    expect(message(res)).toContain(unknown);
    expect(message(res)).toContain("not found");

    const revoked = await mkToken("word_doc");
    await revoke(revoked);
    res = await save([{ kind: "smb", config: { files: [{ name: "x.docx", token_id: revoked }] } }]);
    expect(res.statusCode).toBe(400);
    expect(message(res)).toContain(`sensor "smb" file "x.docx": token ${revoked} is revoked`);

    for (const type of ["honeypot", "web_bug"]) {
      const none = await mkToken(type);
      res = await save([{ kind: "ssh", config: { files: [{ name: "x.docx", token_id: none }] } }]);
      expect(res.statusCode).toBe(400);
      expect(message(res)).toContain(`sensor "ssh" file "x.docx": token ${none} has no file to plant`);
    }

    expect(await stored()).toEqual(before);
  });

  it("refuses a token file over 256 KiB", async () => {
    const { save, image } = await setup();
    const fits = await image(DECOY_FILE_LIMITS.maxArtifactBytes);
    const over = await image(DECOY_FILE_LIMITS.maxArtifactBytes + 1);
    expect((await save([{ kind: "smb", config: { files: [{ name: "a.png", token_id: fits }] } }])).statusCode).toBe(200);
    const res = await save([{ kind: "smb", config: { files: [{ name: "a.png", token_id: over }] } }]);
    expect(res.statusCode).toBe(400);
    expect(message(res)).toContain(`token ${over} is larger than 262144 bytes`);
  });

  it("refuses token files over the agent's budget, across sensors", async () => {
    const { save, image } = await setup();
    const per = DECOY_FILE_LIMITS.maxArtifactBytes;
    const count = BUDGET / per;
    expect(count).toBe(16);
    const tokens = await Promise.all(Array.from({ length: count + 1 }, () => image(per)));
    const files = (ids: string[]) => ids.map((token_id, i) => ({ name: `p${i}.png`, token_id }));
    const full = { kind: "smb", config: { files: files(tokens.slice(0, count)) } };
    expect((await save([full])).statusCode).toBe(200);
    const res = await save([full, { kind: "ssh", config: { files: files(tokens.slice(count)) } }]);
    expect(res.statusCode).toBe(400);
    expect(message(res)).toContain(`sensor "ssh" file "p0.png"`);
    expect(message(res)).toContain(String(BUDGET));
  });

  it("a save over the 1 MiB request limit is refused whole", async () => {
    const { save, stored } = await setup();
    expect((await save([{ kind: "smb", config: { share: "Finance" } }])).statusCode).toBe(200);
    const before = await stored();
    const text = "a".repeat(DECOY_FILE_LIMITS.maxInlineBytes);
    const sensor = {
      kind: "smb",
      config: { files: Array.from({ length: DECOY_FILE_LIMITS.maxFiles }, (_, i) => ({ name: `f${i}.txt`, text })) },
    };
    const res = await save(Array.from({ length: 64 }, () => sensor));
    expect(res.statusCode).toBe(413);
    expect(await stored()).toEqual(before);
  });
});

describe("what is stored", () => {
  it("stores the reference and not the bytes, and does not bind the token to the agent", async () => {
    const { db, fixture, save, stored, beat, mkToken } = await setup();
    const doc = await mkToken("word_doc");
    expect((await save([{ kind: "smb", config: { files: [{ name: "Q3-forecast.docx", token_id: doc }] } }])).statusCode).toBe(200);
    const [file] = (await stored())[0]?.config.files ?? [];
    expect(file).toEqual({ name: "Q3-forecast.docx", token_id: doc, modified: expect.any(String) });
    const bound = db
      .select()
      .from(agentTokens)
      .where(and(eq(agentTokens.agentId, fixture.agentId), eq(agentTokens.tokenId, doc)))
      .get();
    expect(bound).toBeUndefined();
    // The agent cannot raise incidents on the file's token...
    const report = await fixture.report({ tokenId: doc, event: agentEvent(doc) });
    expect(report.statusCode).toBe(422);
    expect(report.json<{ error: string }>().error).toBe("token_not_assigned");
    // ...and is still given its file.
    expect((await beat()).sensors[0]?.config.files?.[0]?.["artifact_of"]).toBe(doc);
  });

  it("stamps modified once and keeps it across saves", async () => {
    const { save, stored } = await setup();
    const t0 = Date.now();
    const files = [
      { name: "notes.txt", text: "hi" },
      { name: "todo.txt", text: "x" },
    ];
    expect((await save([{ kind: "ssh", config: { files } }])).statusCode).toBe(200);
    const first = (await stored())[0]!;
    const times = (first.config.files ?? []).map((f) => f["modified"] as string);
    expect(times).toHaveLength(2);
    for (const t of times) {
      expect(t).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
      const ms = Date.parse(t);
      expect(ms).toBeLessThanOrEqual(t0 + 1000 - DAY);
      expect(ms).toBeGreaterThanOrEqual(t0 - 182 * DAY);
    }
    expect(times[0]).not.toBe(times[1]);

    expect((await save([{ kind: first.kind, config: first.config }])).statusCode).toBe(200);
    const again = (await stored())[0]!;
    expect((again.config.files ?? []).map((f) => f["modified"])).toEqual(times);
  });

  it("derives a time from the sensor's token and the name", () => {
    const now = new Date("2026-06-15T12:00:00.000Z");
    const [a, b] = stampModified([{ name: "a.txt", text: "x" }, { name: "b.txt", text: "x" }], "tok", now);
    const [a2] = stampModified([{ name: "a.txt", text: "y" }], "tok", now);
    const [a3] = stampModified([{ name: "a.txt", text: "x" }], "other", now);
    expect(a?.modified).toBe(a2?.modified);
    expect(a?.modified).not.toBe(b?.modified);
    expect(a?.modified).not.toBe(a3?.modified);
    const kept = stampModified([{ name: "c.txt", text: "x", modified: "2020-01-02T03:04:05Z" }], "tok", now);
    expect(kept[0]?.modified).toBe("2020-01-02T03:04:05Z");
  });

  it("takes the time of day from 32 bits of the hash: any second of the day, not only the first 65,536", () => {
    const now = new Date("2026-06-15T12:00:00.000Z");
    const late: number[] = [];
    for (let i = 0; i < 64; i++) {
      const name = `f${i}.txt`;
      const sum = createHash("sha256").update(`tok\0${name}`).digest();
      const days = 1 + (sum.readUInt32BE(0) % 180);
      const seconds = sum.readUInt32BE(4) % 86_400;
      const want = new Date(now.getTime() - days * DAY - seconds * 1000).toISOString().replace(/\.000Z$/, "Z");
      expect(stampModified([{ name, text: "x" }], "tok", now)[0]?.modified).toBe(want);
      if (seconds > 65_535) late.push(seconds);
    }
    expect(late.length).toBeGreaterThan(0);
  });

  it("records counts, not content, in the audit row", async () => {
    const { db, save, mkToken } = await setup();
    const doc = await mkToken("word_doc");
    const secret = "do-not-audit-this-text";
    expect(
      (
        await save([
          { kind: "smb", config: { share: "Finance", files: [{ name: "a.txt", text: secret }, { name: "b.docx", token_id: doc }] } },
          { kind: "ssh", config: {} },
        ])
      ).statusCode,
    ).toBe(200);
    const row = db.select().from(auditLog).where(eq(auditLog.action, "agent.sensors_set")).orderBy(desc(auditLog.id)).get();
    expect(row?.detail).toEqual({
      sensors: 2,
      kinds: ["smb", "ssh"],
      files: 2,
      token_files: 1,
      token_ids: [doc],
      version: { from: 0, to: 1 },
      kept: 0,
      changed: 0,
      added: 2,
      removed: 0,
    });
    expect(JSON.stringify(row)).not.toContain(secret);
  });

  it("lists the token ids once each, within the audit detail's size", async () => {
    const { db, save, mkToken } = await setup();
    const one = await mkToken("aws_keys");
    const shared = [{ name: "a.ini", token_id: one }];
    expect((await save([{ kind: "smb", config: { files: shared } }, { kind: "ssh", config: { files: shared } }])).statusCode).toBe(200);
    const last = () =>
      db.select().from(auditLog).where(eq(auditLog.action, "agent.sensors_set")).orderBy(desc(auditLog.id)).get()
        ?.detail as Record<string, unknown> | undefined;
    expect(last()?.["token_ids"]).toEqual([one]);

    // 20 sensors of 16 files, each its own token: more ids than 4 KiB holds.
    // Written to the database: creating 320 through the API meets its rate limit.
    const createdAt = new Date().toISOString();
    const ids = Array.from({ length: 320 }, () => newTokenId());
    for (const id of ids) {
      db.insert(tokens).values({ id, type: "aws_keys", memo: null, status: "active", config: {}, createdAt }).run();
      db.insert(tokenFiles)
        .values({ id: newId("file"), tokenId: id, idx: 1, filename: "credentials", contentType: "text/plain", data: "eA==", createdAt })
        .run();
    }
    const sensors = Array.from({ length: 20 }, (_, i) => ({
      kind: "ssh",
      // Each on a port of its own: two on one port are refused (port_clash).
      config: { port: 20000 + i, files: ids.slice(i * 16, i * 16 + 16).map((token_id, j) => ({ name: `c${j}.ini`, token_id })) },
    }));
    expect((await save(sensors)).statusCode).toBe(200);
    const detail = last()!;
    expect(detail["truncated"]).toBeUndefined();
    expect(detail["token_files"]).toBe(320);
    const listed = detail["token_ids"] as string[];
    expect(listed.length).toBeGreaterThan(0);
    expect(listed.length + (detail["token_ids_omitted"] as number)).toBe(320);
    expect(listed).toEqual(ids.slice(0, listed.length));
    expect(Buffer.byteLength(JSON.stringify(detail))).toBeLessThanOrEqual(AUDIT_DETAIL_MAX_BYTES);
  });
});

describe("delivery to the agent", () => {
  it("delivers a token's file in the heartbeat", async () => {
    const { save, beatWith, beatRaw, mkToken, fileData } = await setup();
    const doc = await mkToken("word_doc");
    const res = await save([
      {
        kind: "smb",
        config: { share: "Finance", files: [{ name: "Q3-forecast.docx", token_id: doc }, { name: "notes.txt", text: "hi" }] },
      },
    ]);
    expect(res.statusCode).toBe(200);
    const config = (await beatWith({ decoy_have: [] })).json<{ sensors: StoredSensor[] }>().sensors[0]!.config;
    expect(config["share"]).toBe("Finance");
    expect(config.files).toEqual([
      {
        name: "Q3-forecast.docx",
        modified: expect.any(String),
        data: fileData(doc, 0),
        artifact_of: doc,
        sha256: sha256Of(fileData(doc, 0)),
      },
      { name: "notes.txt", modified: expect.any(String), text: "hi" },
    ]);
    expect(config.files?.[0]).not.toHaveProperty("token_id");
    for (const f of config.files ?? []) expect(deliveredDecoyFileSchema.safeParse(f).success).toBe(true);
    // What the agent's ParseDecoyFiles reads: a JSON array of objects.
    const raw = JSON.parse((await beatRaw()).body) as { sensors: { config: { files: unknown } }[] };
    const files = raw.sensors[0]?.config.files;
    expect(Array.isArray(files)).toBe(true);
    for (const f of files as unknown[]) expect(typeof f === "object" && f !== null && !Array.isArray(f)).toBe(true);
  });


  it("leaves out a file whose token was revoked after the save", async () => {
    const { save, beat, mkToken, revoke } = await setup();
    const doc = await mkToken("word_doc");
    const config = {
      share: "Finance",
      port: 4450,
      files: [{ name: "a.docx", token_id: doc }, { name: "notes.txt", text: "hi" }],
    };
    expect((await save([{ kind: "smb", config }])).statusCode).toBe(200);
    await revoke(doc);
    const delivered = (await beat()).sensors[0]!.config;
    expect(delivered.files).toEqual([{ name: "notes.txt", modified: expect.any(String), text: "hi" }]);
    expect(delivered["share"]).toBe("Finance");
    expect(delivered["port"]).toBe(4450);
  });

  it("leaves out a file whose image grew past 256 KiB after the save, and keeps the agent's budget", async () => {
    const { save, beat, image } = await setup();
    const per = DECOY_FILE_LIMITS.maxArtifactBytes;
    const small = await Promise.all(Array.from({ length: 17 }, () => image(1024)));
    const files = (ids: string[]) => ids.map((token_id, i) => ({ name: `p${i}.png`, token_id }));
    expect(
      (
        await save([
          { kind: "smb", config: { files: files(small.slice(0, 16)) } },
          { kind: "ssh", config: { files: files(small.slice(16)) } },
        ])
      ).statusCode,
    ).toBe(200);
    // Each image now at the limit: 17 of them are over the budget, so the last is left out.
    for (const id of small) await image(per, id);
    let sensors = (await beat()).sensors;
    expect(sensors[0]?.config.files).toHaveLength(16);
    expect(sensors[1]?.config.files).toEqual([]);
    // One over the per-file limit is left out on its own.
    await image(per + 1, small[0]);
    sensors = (await beat()).sensors;
    expect(sensors[0]?.config.files?.map((f) => f["name"])).not.toContain("p0.png");
    expect(sensors[0]?.config.files).toHaveLength(15);
    expect(sensors[1]?.config.files).toHaveLength(1);
  });
});

describe("files left out", () => {
  it("delivers an image uploaded as unpadded base64 padded, with the same bytes", async () => {
    const { save, beatWith, image } = await setup();
    const bytes = randomBytes(1000); // 1000 = 3 x 333 + 1: two padding characters
    const id = await image(bytes.length, undefined, bytes, (b) => b.toString("base64").replace(/=+$/, ""));
    expect((await save([{ kind: "smb", config: { files: [{ name: "p.png", token_id: id }] } }])).statusCode).toBe(200);
    const data = String((await beatWith({ decoy_have: [] })).json<{ sensors: StoredSensor[] }>().sensors[0]?.config.files?.[0]?.["data"]);
    expect(data).toBe(bytes.toString("base64"));
    expect(data.endsWith("==")).toBe(true);
    expect(Buffer.from(data, "base64").equals(bytes)).toBe(true);
  });

  it("leaves out a file whose token no longer exists, and says so", async () => {
    const { app, admin, save, beat, stored, mkToken } = await setup();
    const doc = await mkToken("word_doc");
    const files = [{ name: "a.docx", token_id: doc }, { name: "notes.txt", text: "hi" }];
    expect((await save([{ kind: "smb", config: { files } }])).statusCode).toBe(200);
    const gone = await app.inject({ method: "DELETE", url: `/api/v1/tokens/${doc}?hard=true`, headers: admin });
    expect(gone.statusCode).toBe(200);
    expect((await beat()).sensors[0]?.config.files?.map((f) => f["name"])).toEqual(["notes.txt"]);
    expect((await stored())[0]?.undelivered).toEqual([{ name: "a.docx", reason: "token_missing" }]);
  });

  it("shows what is not delivered and why, and logs each change once", async () => {
    const { save, beat, stored, mkToken, revoke, warnings } = await setup();
    const a = await mkToken("word_doc");
    const b = await mkToken("word_doc");
    const files = [{ name: "a.docx", token_id: a }, { name: "b.docx", token_id: b }];
    expect((await save([{ kind: "smb", config: { files } }])).statusCode).toBe(200);
    expect((await stored())[0]?.undelivered).toEqual([]);
    const logged = () => warnings.filter((w) => w.includes("decoy files not delivered"));

    await revoke(a);
    expect((await stored())[0]?.undelivered).toEqual([{ name: "a.docx", reason: "token_inactive" }]);
    for (let i = 0; i < 3; i++) await beat();
    expect(logged()).toHaveLength(1);
    expect(logged()[0]).toContain('file "a.docx": token_inactive');

    await revoke(b);
    for (let i = 0; i < 3; i++) await beat();
    expect(logged()).toHaveLength(2);
    expect(logged()[1]).toContain('file "b.docx": token_inactive');
    // Nothing of a file's content is logged.
    expect(warnings.join("\n")).not.toContain("UEsDB");
  });

  it("leaves out the same files on every beat, in the order the sensors were saved", async () => {
    const { save, beatWith, stored, image } = await setup();
    const per = DECOY_FILE_LIMITS.maxArtifactBytes;
    // 17 sensors of one file each: once every image is at the limit, the last saved is over the budget.
    const ids = await Promise.all(Array.from({ length: 17 }, () => image(1024)));
    const sensors = ids.map((token_id, i) => ({ kind: "ssh", config: { port: 2200 + i, files: [{ name: "p.png", token_id }] } }));
    expect((await save(sensors)).statusCode).toBe(200);
    for (const id of ids) await image(per, id);

    const leftOut = async () =>
      (await beatWith({ decoy_have: [] }))
        .json<{ sensors: StoredSensor[] }>()
        .sensors.filter((s) => (s.config.files ?? []).length === 0)
        .map((s) => s.config["port"]);
    const first = await leftOut();
    expect(first).toEqual([2216]);
    for (let i = 0; i < 3; i++) expect(await leftOut()).toEqual(first);
    const listed = await stored();
    expect(listed.map((s) => s.config["port"])).toEqual(sensors.map((s) => s.config.port));
    expect(listed.filter((s) => (s.undelivered ?? []).length > 0).map((s) => [s.config["port"], s.undelivered])).toEqual([
      [2216, [{ name: "p.png", reason: "over_budget" }]],
    ]);
  });
});

describe("decoy files the agent holds", () => {
  type Files = Record<string, unknown>[];
  const filesOf = (res: LightMyRequestResponse, sensor = 0): Files => {
    expect(res.statusCode).toBe(200);
    return res.json<{ sensors: StoredSensor[] }>().sensors[sensor]?.config.files ?? [];
  };

  it("sends a token file's sha256 always and its data only when the agent does not list the hash", async () => {
    const { save, beatWith, image, fileData } = await setup();
    const id = await image(5000);
    expect((await save([{ kind: "smb", config: { files: [{ name: "p.png", token_id: id }, { name: "n.txt", text: "hi" }] } }])).statusCode).toBe(200);
    const sha256 = sha256Of(fileData(id, 0));

    const [first, text] = filesOf(await beatWith({ decoy_have: [] }));
    expect(first).toEqual({ name: "p.png", modified: expect.any(String), artifact_of: id, sha256, data: expect.any(String) });
    expect(sha256Of(String(first?.["data"]))).toBe(sha256);
    expect(text).toEqual({ name: "n.txt", modified: expect.any(String), text: "hi" });

    for (let i = 0; i < 3; i++) {
      const [held, again] = filesOf(await beatWith({ decoy_have: [sha256] }));
      expect(held).toEqual({ name: "p.png", modified: first?.["modified"], artifact_of: id, sha256 });
      expect(again).toEqual(text);
      expect(deliveredDecoyFileSchema.safeParse(held).success).toBe(true);
    }

    // A changed file is sent again, under its new hash.
    await image(6000, id);
    const changed = sha256Of(fileData(id, 0));
    expect(changed).not.toBe(sha256);
    const [fresh] = filesOf(await beatWith({ decoy_have: [sha256] }));
    expect(fresh?.["sha256"]).toBe(changed);
    expect(sha256Of(String(fresh?.["data"]))).toBe(changed);
    const [heldAgain] = filesOf(await beatWith({ decoy_have: [sha256, changed] }));
    expect(heldAgain).not.toHaveProperty("data");
  });

  it("sends an agent that sends no decoy_have its token files without data, listed undelivered as agent_too_old", async () => {
    const { save, beat, beatWith, stored, image, fileData, warnings } = await setup();
    const id = await image(3000);
    const files = [{ name: "p.png", token_id: id }, { name: "n.txt", text: "hi" }];
    expect((await save([{ kind: "ssh", config: { files } }])).statusCode).toBe(200);
    const sha256 = sha256Of(fileData(id, 0));
    for (let i = 0; i < 3; i++) {
      const [f, text] = (await beat()).sensors[0]?.config.files ?? [];
      expect(f).toEqual({ name: "p.png", modified: expect.any(String), artifact_of: id, sha256 });
      expect(text).toEqual({ name: "n.txt", modified: expect.any(String), text: "hi" });
    }
    expect((await stored())[0]?.undelivered).toEqual([{ name: "p.png", reason: "agent_too_old" }]);
    expect(warnings.filter((w) => w.includes('file "p.png": agent_too_old'))).toHaveLength(1);
    // The same agent upgraded: it lists what it holds, and is sent the rest.
    expect(filesOf(await beatWith({ decoy_have: [] }))[0]?.["data"]).toBe(fileData(id, 0));
    expect((await stored())[0]?.undelivered).toEqual([]);
  });

  it("ignores hashes it does not deliver, and leaves the budget and undelivered as they were", async () => {
    const { save, beatWith, stored, image, fileData } = await setup();
    const per = DECOY_FILE_LIMITS.maxArtifactBytes;
    const ids = await Promise.all(Array.from({ length: 17 }, () => image(1024)));
    const files = (list: string[]) => list.map((token_id, i) => ({ name: `p${i}.png`, token_id }));
    expect(
      (
        await save([
          { kind: "smb", config: { files: files(ids.slice(0, 16)) } },
          { kind: "ssh", config: { files: files(ids.slice(16)) } },
        ])
      ).statusCode,
    ).toBe(200);
    for (const id of ids) await image(per, id);
    const have = ids.map((id) => sha256Of(fileData(id, 0)));
    const unknown = "0".repeat(64);
    const res = await beatWith({ decoy_have: [unknown, ...have] });
    expect(filesOf(res, 0)).toHaveLength(16);
    expect(filesOf(res, 1)).toEqual([]);
    for (const f of filesOf(res, 0)) expect(f).not.toHaveProperty("data");
    expect((await stored())[1]?.undelivered).toEqual([{ name: "p0.png", reason: "over_budget" }]);
    // A hash it does not deliver changes nothing for the rest.
    const [only] = filesOf(await beatWith({ decoy_have: [unknown] }), 0);
    expect(only?.["data"]).toBe(fileData(ids[0]!, 0));
  });

  it("answers an agent at the budget in under 64 KiB once it holds the files", async () => {
    const { save, beatWith, image } = await setup();
    const ids = await Promise.all(Array.from({ length: 16 }, () => image(DECOY_FILE_LIMITS.maxArtifactBytes)));
    const files = ids.map((token_id, i) => ({ name: `p${i}.png`, token_id }));
    expect((await save([{ kind: "smb", config: { share: "Finance", files } }])).statusCode).toBe(200);
    const first = await beatWith({ decoy_have: [] });
    expect(first.body.length).toBeGreaterThan(BUDGET);
    const have = filesOf(first).map((f) => String(f["sha256"]));
    expect(have).toHaveLength(16);
    const steady = await beatWith({ decoy_have: have });
    expect(filesOf(steady)).toHaveLength(16);
    expect(steady.body.length).toBeLessThan(64 * 1024);
  });

  it("names the field a refused heartbeat breaks, so the agent can tell its states from the rest", async () => {
    const { beatWith } = await setup();
    const states = await beatWith({ sensors: [{ id: "sns_1", kind: "k".repeat(33), state: "running", panics: 0 }] });
    expect(states.statusCode).toBe(400);
    expect(message(states)).toMatch(/^sensors\.0\.kind: /);
    const have = await beatWith({ decoy_have: ["Q".repeat(64)] });
    expect(message(have)).toMatch(/^decoy_have\.0: /);
  });

  it("refuses 1025 hashes or a malformed one, without quoting it", async () => {
    const { save, beatWith, image } = await setup();
    const id = await image(100);
    expect((await save([{ kind: "smb", config: { files: [{ name: "p.png", token_id: id }] } }])).statusCode).toBe(200);
    const hash = (i: number) => i.toString(16).padStart(64, "0");
    expect((await beatWith({ decoy_have: Array.from({ length: 1024 }, (_, i) => hash(i)) })).statusCode).toBe(200);
    const bad = "Q".repeat(64);
    for (const decoy_have of [Array.from({ length: 1025 }, (_, i) => hash(i)), [bad], ["ab".repeat(31)], "ab", [7]]) {
      const res = await beatWith({ decoy_have });
      expect(res.statusCode, JSON.stringify(decoy_have).slice(0, 80)).toBe(400);
      expect(res.body).not.toContain(bad);
      expect(res.body.length).toBeLessThan(1000);
    }
  });

  it("forgets a token's hash when its file is replaced, and sweeps one whose row went another way", async () => {
    const { db, save, beatWith, image } = await setup();
    const id = await image(100);
    expect((await save([{ kind: "smb", config: { files: [{ name: "p.png", token_id: id }] } }])).statusCode).toBe(200);
    filesOf(await beatWith({ decoy_have: [] }));
    expect(hasCachedDecoyHash(id)).toBe(true);
    await image(200, id);
    expect(hasCachedDecoyHash(id)).toBe(false);
    filesOf(await beatWith({ decoy_have: [] }));
    expect(hasCachedDecoyHash(id)).toBe(true);
    // A row deleted by a path that does not call forgetDecoyHash.
    db.delete(tokenFiles).where(eq(tokenFiles.tokenId, id)).run();
    sweepDecoyHashes(db, Date.now(), true);
    expect(hasCachedDecoyHash(id)).toBe(false);
  });

  it("forgets a token's hash with its files", async () => {
    const { app, admin, save, beatWith, image } = await setup();
    const id = await image(100);
    expect((await save([{ kind: "smb", config: { files: [{ name: "p.png", token_id: id }] } }])).statusCode).toBe(200);
    filesOf(await beatWith({ decoy_have: [] }));
    expect(hasCachedDecoyHash(id)).toBe(true);
    const gone = await app.inject({ method: "DELETE", url: `/api/v1/tokens/${id}?hard=true`, headers: admin });
    expect(gone.statusCode).toBe(200);
    expect(hasCachedDecoyHash(id)).toBe(false);
  });
});

describe("the heartbeat answer's bound", () => {
  const BOUND = MAX_HEARTBEAT_ANSWER_BYTES;
  const AGENT_READS = 8 * 1024 * 1024;
  const MiB = 1024 * 1024;
  interface Answer {
    sensors: StoredSensor[];
    deployments: { id: string; payload: string | null }[];
  }

  /**
   * An agent of this version: it lists the hashes it holds, reports each
   * deployment it got on the next beat, and keeps the bytes it was sent.
   * Each beat's answer size goes into `sizes`.
   */
  function newAgent(beatWith: (extra: Record<string, unknown>) => Promise<LightMyRequestResponse>) {
    const held = new Set<string>();
    const got: string[] = [];
    const sizes: number[] = [];
    let results: { id: string; ok: boolean }[] = [];
    const beat = async () => {
      const res = await beatWith({ decoy_have: [...held], deployment_results: results });
      expect(res.statusCode).toBe(200);
      sizes.push(Buffer.byteLength(res.body));
      const answer = res.json<Answer>();
      for (const s of answer.sensors)
        for (const f of s.config.files ?? []) {
          if (typeof f["data"] === "string") {
            expect(sha256Of(f["data"])).toBe(f["sha256"]);
            held.add(String(f["sha256"]));
          }
        }
      results = answer.deployments.map((d) => ({ id: d.id, ok: true }));
      got.push(...answer.deployments.map((d) => d.id));
      return answer;
    };
    const owed = (answer: Answer) =>
      answer.sensors.flatMap((s) => s.config.files ?? []).filter((f) => typeof f["sha256"] === "string" && !held.has(String(f["sha256"])));
    return { held, got, sizes, beat, owed };
  }

  it("delivers 20 pending image deployments over several beats, oldest first, each answer under the bound", async () => {
    const { beatWith, image, deploy } = await setup();
    const ids: string[] = [];
    for (let i = 0; i < 20; i++) {
      const res = await deploy(await image(MiB + i));
      expect(res.statusCode).toBe(201);
      ids.push(res.json<{ id: string }>().id);
    }
    const agent = newAgent(beatWith);
    for (let i = 0; i < 12 && agent.got.length < 20; i++) await agent.beat();
    expect(agent.got).toEqual(ids);
    expect(new Set(agent.got).size).toBe(20);
    for (const size of agent.sizes) expect(size).toBeLessThanOrEqual(BOUND);
    // 1 MiB is 1.33 MiB of base64: four fit in 6 MiB.
    expect(agent.sizes).toHaveLength(5);
    // Delivered and reported: none comes again.
    const after = await agent.beat();
    expect(after.deployments).toEqual([]);
  });

  it("brings a restarted agent at the decoy budget with deployments pending up to date in three beats, each answer under the bound", async () => {
    const { save, beatWith, image, deploy } = await setup();
    const files = await Promise.all(Array.from({ length: 16 }, () => image(DECOY_FILE_LIMITS.maxArtifactBytes)));
    expect(
      (await save([{ kind: "smb", config: { files: files.map((token_id, i) => ({ name: `p${i}.png`, token_id })) } }])).statusCode,
    ).toBe(200);
    const ids: string[] = [];
    for (let i = 0; i < 5; i++) ids.push((await deploy(await image(MiB))).json<{ id: string }>().id);

    const agent = newAgent(beatWith); // a restart: it holds nothing
    let answer = await agent.beat();
    let beats = 1;
    while ((agent.owed(answer).length > 0 || agent.got.length < ids.length) && beats < 10) {
      answer = await agent.beat();
      beats++;
    }
    expect(beats).toBeLessThanOrEqual(3);
    expect(agent.held.size).toBe(16);
    expect(agent.got).toEqual(ids);
    for (const size of agent.sizes) expect(size).toBeLessThanOrEqual(BOUND);
    // Every beat carried at least one file's bytes while any were owed.
    expect(agent.sizes.length).toBeGreaterThan(1);
    // Steady: small.
    await agent.beat();
    expect(agent.sizes.at(-1)).toBeLessThan(64 * 1024);
  });

  it("sends a file whose bytes do not fit with its sha256 alone, late and not undelivered, and at least one file's bytes a beat", async () => {
    const { save, beatWith, stored, image, deploy } = await setup();
    const files = await Promise.all(Array.from({ length: 4 }, () => image(DECOY_FILE_LIMITS.maxArtifactBytes)));
    expect(
      (await save([{ kind: "ssh", config: { files: files.map((token_id, i) => ({ name: `p${i}.png`, token_id })) } }])).statusCode,
    ).toBe(200);
    // 4 MiB of image, 5.33 MiB of base64: the bound leaves room for one file.
    const big = (await deploy(await image(4 * MiB))).json<{ id: string }>().id;
    const agent = newAgent(beatWith);
    const first = await agent.beat();
    expect(agent.got).toEqual([big]);
    const sent = first.sensors[0]?.config.files ?? [];
    expect(sent).toHaveLength(4);
    expect(sent.filter((f) => "data" in f)).toHaveLength(1);
    for (const f of sent) expect(deliveredDecoyFileSchema.safeParse(f).success).toBe(true);
    expect((await stored())[0]?.undelivered).toEqual([]);
    const second = await agent.beat();
    expect(second.sensors[0]?.config.files?.filter((f) => "data" in f)).toHaveLength(3);
    expect(agent.held.size).toBe(4);
    for (const size of agent.sizes) expect(size).toBeLessThanOrEqual(BOUND);
  });

  it("sends an agent that sends no decoy_have no file's bytes, so they hold back none of its deployments", async () => {
    const { save, beatWith, image, deploy, stored } = await setup();
    const files = await Promise.all(Array.from({ length: 16 }, () => image(DECOY_FILE_LIMITS.maxArtifactBytes)));
    expect(
      (await save([{ kind: "smb", config: { files: files.map((token_id, i) => ({ name: `p${i}.png`, token_id })) } }])).statusCode,
    ).toBe(200);
    const ids: string[] = [];
    for (let i = 0; i < 3; i++) ids.push((await deploy(await image(MiB))).json<{ id: string }>().id);
    // An older agent: no decoy_have.
    const res = await beatWith({});
    expect(res.statusCode).toBe(200);
    const answer = res.json<Answer>();
    const sent = answer.sensors[0]?.config.files ?? [];
    expect(sent).toHaveLength(16);
    for (const f of sent) expect(f).not.toHaveProperty("data");
    expect(answer.deployments.map((d) => d.id)).toEqual(ids);
    expect(Buffer.byteLength(res.body)).toBeLessThanOrEqual(BOUND);
    expect((await stored())[0]?.undelivered).toEqual(files.map((_, i) => ({ name: `p${i}.png`, reason: "agent_too_old" })));
  });

  it("keeps the worst answer under the 8 MiB the agent reads: the largest deployment, a large configuration and one owed file", async () => {
    const { db, save, beatWith, image, deploy } = await setup();
    // The largest payload the API queues: exactly the bound in base64.
    const dep = await image(1000);
    const largest = Buffer.alloc((BOUND / 4) * 3, 7).toString("base64");
    expect(largest.length).toBe(BOUND);
    db.update(tokenFiles).set({ data: largest }).where(eq(tokenFiles.tokenId, dep)).run();
    const queued = await deploy(dep);
    expect(queued.statusCode).toBe(201);
    // The largest decoy file, and close to the 1 MiB a sensor save takes of text.
    const file = await image(DECOY_FILE_LIMITS.maxArtifactBytes);
    const text = (i: number) => ({ name: `t${i}.txt`, text: "x".repeat(8000) });
    const sensors = Array.from({ length: 7 }, (_, s) => ({
      kind: s % 2 === 0 ? "smb" : "ssh",
      config: { port: 4450 + s, files: Array.from({ length: s === 0 ? 15 : 16 }, (_, i) => text(i)) },
    }));
    sensors[0]!.config.files.push({ name: "p.png", token_id: file } as never);
    expect((await save(sensors)).statusCode).toBe(200);
    const res = await beatWith({ decoy_have: [] });
    expect(res.statusCode).toBe(200);
    const answer = res.json<Answer>();
    expect(answer.deployments).toHaveLength(1);
    expect(answer.sensors[0]?.config.files?.find((f) => f["name"] === "p.png")).toHaveProperty("data");
    const size = Buffer.byteLength(res.body);
    expect(size).toBeGreaterThan(BOUND + 800 * 1024);
    expect(size).toBeLessThan(AGENT_READS);
  });

  it("refuses to queue a deployment whose file alone is over the bound, and fails one already queued", async () => {
    const { db, fixture, beatWith, image, deploy } = await setup();
    const id = await image(1000);
    // Over the bound in base64: a page cloned from a large site can be.
    const over = Buffer.alloc(Math.ceil((BOUND * 3) / 4) + 3, 1).toString("base64");
    db.update(tokenFiles).set({ data: over }).where(eq(tokenFiles.tokenId, id)).run();
    const res = await deploy(id);
    expect(res.statusCode).toBe(400);
    expect(message(res)).toMatch(/too large to deploy/);
    expect(res.body.length).toBeLessThan(1000);

    // One queued before the check: failed, not sent, and the queue moves on.
    db.insert(agentDeployments)
      .values({
        id: newId("dep"),
        agentId: fixture.agentId,
        tokenId: id,
        kind: "file",
        targetDir: "/srv/share",
        filename: "page.html",
        payload: over,
        createdAt: new Date(0).toISOString(),
      })
      .run();
    const small = (await deploy(await image(1000))).json<{ id: string }>().id;
    const answer = await beatWith({ decoy_have: [] });
    expect(answer.statusCode).toBe(200);
    expect(Buffer.byteLength(answer.body)).toBeLessThan(AGENT_READS);
    expect(answer.json<Answer>().deployments.map((d) => d.id)).toEqual([small]);
    const failed = db.select().from(agentDeployments).where(eq(agentDeployments.status, "failed")).all();
    expect(failed).toHaveLength(1);
    expect(failed[0]?.error).toMatch(/too large/);
  });
});

// Keys are built at run time: the repository is scanned for secret-looking literals.
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const draw = (alphabet: string, n: number) => Array.from({ length: n }, () => alphabet[randomInt(alphabet.length)]).join("");
const awsArm = () => ({ accessKeyId: "AK" + "IA" + draw(B32, 16), secretAccessKey: draw(B64, 40) });
const guid = () => {
  const h = randomBytes(16).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const azureArm = () => ({ tenantId: guid(), clientId: guid(), clientSecret: draw(B64, 40) });

/** setup() with a master key (the cloud secrets sealed at rest) and the cloud routes' helpers. */
async function cloudSetup() {
  process.env.F0_MASTER_KEY = randomBytes(32).toString("base64");
  const s = await setup();
  const arm = async (id: string, key: Record<string, string>) => {
    const res = await s.app.inject({ method: "POST", url: `/api/v1/tokens/${id}/cloud/arm`, headers: s.admin, payload: key });
    expect(res.statusCode, res.body).toBe(200);
  };
  /** The credentials file the console's download gives for the token. */
  const credentials = async (id: string) => {
    const res = await s.app.inject({ method: "GET", url: `/api/v1/tokens/${id}/cloud/credentials`, headers: s.admin });
    expect(res.statusCode, res.body).toBe(200);
    return res.body;
  };
  const filesOf = (res: LightMyRequestResponse, i = 0) => res.json<{ sensors: StoredSensor[] }>().sensors[i]?.config.files ?? [];
  return { ...s, arm, credentials, filesOf };
}

describe("cloud tokens as decoy files", () => {
  it("an armed aws_keys token is served on a share as its credentials file", async () => {
    const { save, beatWith, mkToken, arm, credentials, filesOf, stored } = await cloudSetup();
    const aws = await mkToken("aws_keys");
    const azure = await mkToken("azure_config");
    const key = awsArm();
    const az = azureArm();
    await arm(aws, key);
    await arm(azure, az);
    const files = [
      { name: "credentials", token_id: aws },
      { name: ".env", token_id: azure },
    ];
    expect((await save([{ kind: "smb", config: { share: "Finance", files } }, { kind: "ssh", config: { files } }])).statusCode).toBe(200);
    const answer = await beatWith({ decoy_have: [] });
    for (const i of [0, 1]) {
      const [awsFile, azureFile] = filesOf(answer, i);
      // The file the credentials download gives: its default profile, the
      // region line the module watches, never the readme.
      const body = Buffer.from(String(awsFile?.["data"]), "base64").toString();
      expect(body).toBe(await credentials(aws));
      expect(body).toMatch(new RegExp(`^\\[[a-z0-9-]+\\]\\naws_access_key_id = ${key.accessKeyId}\\naws_secret_access_key = `));
      expect(body).toContain(key.secretAccessKey);
      expect(body).toMatch(/\nregion = [a-z0-9-]+\n$/);
      expect(awsFile).toMatchObject({ name: "credentials", artifact_of: aws, sha256: sha256Of(String(awsFile?.["data"])) });
      const env = Buffer.from(String(azureFile?.["data"]), "base64").toString();
      expect(env).toBe(await credentials(azure));
      expect(env).toContain(`AZURE_CLIENT_SECRET=${az.clientSecret}`);
      for (const f of [awsFile, azureFile]) expect(deliveredDecoyFileSchema.safeParse(f).success).toBe(true);
    }
    expect((await stored()).map((s) => s.undelivered)).toEqual([[], []]);
  });

  it("an unarmed one is left out as not_armed", async () => {
    const { save, beatWith, mkToken, stored, filesOf, warnings, fixture } = await cloudSetup();
    const aws = await mkToken("aws_keys");
    const azure = await mkToken("azure_config");
    // Saved before it is armed: it is served once it is.
    const res = await save([
      {
        kind: "smb",
        config: {
          files: [
            { name: "credentials", token_id: aws },
            { name: ".env", token_id: azure },
            { name: "notes.txt", text: "hi" },
          ],
        },
      },
    ]);
    expect(res.statusCode, res.body).toBe(200);
    const answer = await beatWith({ decoy_have: [] });
    expect(filesOf(answer)).toEqual([{ name: "notes.txt", modified: expect.any(String), text: "hi" }]);
    // Not the readme, not a shortcut: nothing of the token's.
    expect(answer.body).not.toContain("readme");
    expect((await stored())[0]?.undelivered).toEqual([
      { name: "credentials", reason: "not_armed" },
      { name: ".env", reason: "not_armed" },
    ]);
    expect(warnings.join("\n")).toContain(`agent ${fixture.agentId}: decoy files not delivered:`);
    expect(warnings.join("\n")).toContain(`file "credentials": not_armed`);
  });

  it("re-arming changes the served bytes and the hash", async () => {
    const { db, save, beatWith, mkToken, arm, filesOf, warnings, stored } = await cloudSetup();
    const aws = await mkToken("aws_keys");
    const first = awsArm();
    await arm(aws, first);
    expect((await save([{ kind: "ssh", config: { files: [{ name: "credentials", token_id: aws }] } }])).statusCode).toBe(200);
    const [one] = filesOf(await beatWith({ decoy_have: [] }));
    const firstVersion = cachedDecoyVersion(aws);
    expect(firstVersion).toBeDefined();
    // Held by the agent: its hash goes without the bytes.
    const [held] = filesOf(await beatWith({ decoy_have: [one?.["sha256"]] }));
    expect(held).not.toHaveProperty("data");
    expect(held?.["sha256"]).toBe(one?.["sha256"]);

    const second = awsArm();
    await arm(aws, second);
    // The agent still holds the first file: the second is sent, by its own hash.
    const [two] = filesOf(await beatWith({ decoy_have: [one?.["sha256"]] }));
    expect(two?.["sha256"]).not.toBe(one?.["sha256"]);
    expect(two?.["sha256"]).toBe(sha256Of(String(two?.["data"])));
    const body = Buffer.from(String(two?.["data"]), "base64").toString();
    expect(body).toContain(second.secretAccessKey);
    expect(body).not.toContain(first.secretAccessKey);
    const secondVersion = cachedDecoyVersion(aws);
    expect(secondVersion).toBeDefined();
    expect(secondVersion).not.toBe(firstVersion);
    // The sweep keeps the entry of a token that stands (it has no token_files row).
    sweepDecoyHashes(db, Date.now(), true);
    expect(hasCachedDecoyHash(aws)).toBe(true);

    // No secret in the cache's key or version, in what the agent is sent
    // beside the bytes, in a log line, an audit row or the listing.
    const { data: _one, ...oneMeta } = one ?? {};
    const { data: _two, ...twoMeta } = two ?? {};
    const audits = JSON.stringify(db.select().from(auditLog).all());
    const listing = JSON.stringify(await stored());
    for (const { secretAccessKey } of [first, second]) {
      for (const text of [aws, firstVersion, secondVersion, JSON.stringify(oneMeta), JSON.stringify(twoMeta), warnings.join("\n"), audits, listing]) {
        expect(text).not.toContain(secretAccessKey);
      }
    }
  });

  it("a key that does not open is left out as no_file, and the heartbeat still answers", async () => {
    const { db, save, beatWith, mkToken, arm, filesOf, stored, warnings } = await cloudSetup();
    const aws = await mkToken("aws_keys");
    const key = awsArm();
    await arm(aws, key);
    expect((await save([{ kind: "smb", config: { files: [{ name: "credentials", token_id: aws }, { name: "a.txt", text: "hi" }] } }])).statusCode).toBe(200);
    // The stored key, sealed under a data key this database does not hold
    // (tests only reach the table through SQL), as after a restart.
    const client = (db as unknown as { $client: Database.Database }).$client;
    client.prepare("UPDATE cloud_decoys SET key_secret = ? WHERE token_id = ?").run(`${SEALED_PREFIX}nokey:AAAA:AAAA`, aws);
    forgetDecoyHash(aws);
    const answer = await beatWith({ decoy_have: [] });
    expect(answer.statusCode).toBe(200);
    expect(filesOf(answer)).toEqual([{ name: "a.txt", modified: expect.any(String), text: "hi" }]);
    expect((await stored())[0]?.undelivered).toEqual([{ name: "credentials", reason: "no_file" }]);
    expect(warnings.join("\n")).not.toContain(key.secretAccessKey);
  });

  it("a key that does not open is said once per token, by its id, with no secret", async () => {
    const { db, save, beatWith, mkToken, arm, stored } = await cloudSetup();
    const aws = await mkToken("aws_keys");
    const key = awsArm();
    await arm(aws, key);
    expect((await save([{ kind: "smb", config: { files: [{ name: "credentials", token_id: aws }] } }])).statusCode).toBe(200);
    const client = (db as unknown as { $client: Database.Database }).$client;
    const sealed = (client.prepare("SELECT key_secret FROM cloud_decoys WHERE token_id = ?").get(aws) as { key_secret: string }).key_secret;
    client.prepare("UPDATE cloud_decoys SET key_secret = ? WHERE token_id = ?").run(`${SEALED_PREFIX}nokey:AAAA:AAAA`, aws);
    forgetDecoyHash(aws);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      for (let i = 0; i < 3; i++) {
        expect((await beatWith({ decoy_have: [] })).statusCode).toBe(200);
        forgetDecoyHash(aws);
      }
      expect((await stored())[0]?.undelivered).toEqual([{ name: "credentials", reason: "no_file" }]);
      const lines = warn.mock.calls.map((c) => c.map(String).join(" ")).filter((l) => l.includes(aws));
      expect(lines).toEqual([`cloud token ${aws}: its cloud key does not open; check the data key`]);
      const all = warn.mock.calls.map((c) => c.map(String).join(" ")).join("\n");
      expect(all).not.toContain(key.secretAccessKey);
      expect(all).not.toContain(sealed);
    } finally {
      warn.mockRestore();
    }
  });

  it("re-armed in the same millisecond with the same key id, the bytes served match their sha256", async () => {
    const { db, save, beatWith, mkToken, arm, filesOf } = await cloudSetup();
    const aws = await mkToken("aws_keys");
    const first = awsArm();
    await arm(aws, first);
    expect((await save([{ kind: "smb", config: { files: [{ name: "credentials", token_id: aws }] } }])).statusCode).toBe(200);
    const [one] = filesOf(await beatWith({ decoy_have: [] }));
    expect(one?.["sha256"]).toBe(sha256Of(String(one?.["data"])));
    const client = (db as unknown as { $client: Database.Database }).$client;
    const armedAt = (client.prepare("SELECT armed_at FROM cloud_decoys WHERE token_id = ?").get(aws) as { armed_at: string }).armed_at;
    // The same key id with another secret, armed at the same instant (the time set back to the first arming's).
    const second = { accessKeyId: first.accessKeyId, secretAccessKey: awsArm().secretAccessKey };
    await arm(aws, second);
    client.prepare("UPDATE cloud_decoys SET armed_at = ? WHERE token_id = ?").run(armedAt, aws);
    const [two] = filesOf(await beatWith({ decoy_have: [] }));
    const body = Buffer.from(String(two?.["data"]), "base64").toString();
    expect(body).toContain(second.secretAccessKey);
    expect(body).not.toContain(first.secretAccessKey);
    expect(two?.["sha256"]).toBe(sha256Of(String(two?.["data"])));
    expect(two?.["sha256"]).not.toBe(one?.["sha256"]);
  });

  it("a revoked or paused armed token is left out as token_inactive", async () => {
    const { db, save, beatWith, mkToken, arm, filesOf, stored, revoke } = await cloudSetup();
    const revoked = await mkToken("aws_keys");
    const paused = await mkToken("azure_config");
    await arm(revoked, awsArm());
    await arm(paused, azureArm());
    const files = [
      { name: "credentials", token_id: revoked },
      { name: ".env", token_id: paused },
    ];
    expect((await save([{ kind: "smb", config: { files } }])).statusCode).toBe(200);
    expect(filesOf(await beatWith({ decoy_have: [] }))).toHaveLength(2);
    await revoke(revoked);
    db.update(tokens).set({ status: "paused" }).where(eq(tokens.id, paused)).run();
    expect(filesOf(await beatWith({ decoy_have: [] }))).toEqual([]);
    expect((await stored())[0]?.undelivered).toEqual([
      { name: "credentials", reason: "token_inactive" },
      { name: ".env", reason: "token_inactive" },
    ]);
  });
});

describe("deployment", () => {
  const NOT_DEPLOYABLE = {
    error: "cloud_token_not_deployable",
    message:
      "a cloud token's key is planted by an aws_profile or azure_profile breadcrumb, which keeps it sealed; " +
      "a deployment would store it in clear",
  };

  it("a cloud token is never deployed", async () => {
    const { db, mkToken, deploy, arm, fixture } = await cloudSetup();
    const aws = await mkToken("aws_keys");
    const azure = await mkToken("azure_config");
    const armedAws = await mkToken("aws_keys");
    const armedAzure = await mkToken("azure_config");
    await arm(armedAws, awsArm());
    await arm(armedAzure, azureArm());
    for (const id of [aws, azure, armedAws, armedAzure]) {
      const res = await deploy(id);
      expect(res.statusCode, id).toBe(409);
      expect(res.json()).toEqual(NOT_DEPLOYABLE);
    }
    expect(db.select().from(agentDeployments).all()).toEqual([]);
    expect(db.select().from(agentTokens).where(eq(agentTokens.agentId, fixture.agentId)).all()).toEqual([]);
    const refusals = db.select().from(auditLog).where(eq(auditLog.action, "agent.deploy")).all();
    expect(refusals.map((r) => r.detail)).toEqual(
      Array.from({ length: 4 }, () => ({ error: "cloud_token_not_deployable", status: 409 })),
    );
    for (const r of refusals) expect(r.outcome).not.toBe("ok");
    // Nor a shortcut instead, armed or not: buildDeployment has nothing for a cloud token.
    for (const [id, type] of [
      [aws, "aws_keys"],
      [azure, "azure_config"],
      [armedAws, "aws_keys"],
      [armedAzure, "azure_config"],
    ] as const) {
      expect(buildDeployment(db, id, type)).toBeNull();
    }

    // Revoked or paused, still this refusal (never the generic one for a token that is not active), and nothing written.
    const revoked = await mkToken("aws_keys");
    const paused = await mkToken("azure_config");
    await arm(revoked, awsArm());
    await arm(paused, azureArm());
    db.update(tokens).set({ status: "revoked" }).where(eq(tokens.id, revoked)).run();
    db.update(tokens).set({ status: "paused" }).where(eq(tokens.id, paused)).run();
    for (const id of [revoked, paused]) {
      const res = await deploy(id);
      expect(res.statusCode, id).toBe(409);
      expect(res.json()).toEqual(NOT_DEPLOYABLE);
    }
    expect(db.select().from(agentDeployments).all()).toEqual([]);
    expect(db.select().from(agentTokens).where(eq(agentTokens.agentId, fixture.agentId)).all()).toEqual([]);

    // Every other type still deploys.
    const res = await deploy(await mkToken("word_doc"));
    expect(res.statusCode).toBe(201);
    expect(res.json<{ filename: string }>().filename).toBe("quarterly_report.docx");
  });

  it("a cloud token's deployment queued before the upgrade is delivered as stored", async () => {
    const { db, mkToken, beatWith, fixture } = await cloudSetup();
    const aws = await mkToken("aws_keys");
    const id = newId("dep");
    const payload = Buffer.from("stored before the upgrade\n").toString("base64");
    db.insert(agentDeployments)
      .values({
        id,
        agentId: fixture.agentId,
        tokenId: aws,
        kind: "file",
        targetDir: "/srv/share",
        filename: "credentials",
        payload,
        createdAt: new Date(0).toISOString(),
      })
      .run();
    const answer = (await beatWith({ decoy_have: [] })).json<{ deployments: { id: string; payload: string | null; filename: string }[] }>();
    expect(answer.deployments).toEqual([expect.objectContaining({ id, filename: "credentials", payload })]);
    expect(db.select().from(agentDeployments).where(eq(agentDeployments.id, id)).get()?.status).toBe("pending");
  });
});
