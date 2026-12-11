// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { and, desc, eq } from "drizzle-orm";
import type { FastifyInstance, LightMyRequestResponse } from "fastify";
import { DECOY_FILE_LIMITS, deliveredDecoyFileSchema } from "@f0/deception-shared";
import { agentTokens, auditLog, tokenFiles } from "./db/schema.js";
import { DECOY_DELIVERY_MAX_BYTES, stampModified } from "./decoy-files.js";
import { buildServer } from "./server.js";
import { agentFixture, bearer } from "./test-helpers.js";

const ENV = ["F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN", "F0_OPEN_MODE"] as const;
const saved: Record<string, string | undefined> = {};
for (const v of ENV) saved[v] = process.env[v];

// Built at run time: the repository is scanned for secret-looking literals.
const ADMIN = "a".repeat(24);
const DAY = 86_400_000;

const open: FastifyInstance[] = [];

afterEach(async () => {
  while (open.length > 0) await open.pop()?.close();
  for (const v of ENV) {
    if (saved[v] === undefined) delete process.env[v];
    else process.env[v] = saved[v];
  }
});

interface StoredSensor {
  kind: string;
  config: Record<string, unknown> & { files?: Record<string, unknown>[] };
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
  const fixture = await agentFixture(app, { admin });

  const save = (sensors: unknown[], agentId = fixture.agentId): Promise<LightMyRequestResponse> =>
    app.inject({ method: "PUT", url: `/api/v1/agents/${agentId}/sensors`, headers: admin, payload: { sensors } });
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
      payload: { agent_id: fixture.agentId },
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
  /** A custom_image token whose image is `size` random bytes. */
  const image = async (size: number, tokenId?: string) => {
    const id = tokenId ?? (await mkToken("custom_image"));
    const res = await app.inject({
      method: "POST",
      url: `/api/v1/tokens/${id}/image`,
      headers: admin,
      payload: { data: randomBytes(size).toString("base64"), contentType: "image/png", filename: "photo.png" },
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
  return { app, db, admin, fixture, save, stored, beat, beatRaw, mkToken, revoke, image, fileData, deploy };
}

const message = (res: LightMyRequestResponse) => res.json<{ message: string }>().message;

describe("sensor configuration checks", () => {
  it("refuses a banner that is not 1 to 200 printable ASCII characters", async () => {
    const { save } = await setup();
    for (const banner of ["SSH-2.0-OpenSSH_9.6\r\nX", "é", "", "a".repeat(201)]) {
      const res = await save([{ kind: "ssh", config: { banner } }]);
      expect(res.statusCode, JSON.stringify(banner)).toBe(400);
      expect(message(res)).toContain("banner");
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
    const count = DECOY_DELIVERY_MAX_BYTES / per;
    expect(count).toBe(16);
    const tokens = await Promise.all(Array.from({ length: count + 1 }, () => image(per)));
    const files = (ids: string[]) => ids.map((token_id, i) => ({ name: `p${i}.png`, token_id }));
    const full = { kind: "smb", config: { files: files(tokens.slice(0, count)) } };
    expect((await save([full])).statusCode).toBe(200);
    const res = await save([full, { kind: "ssh", config: { files: files(tokens.slice(count)) } }]);
    expect(res.statusCode).toBe(400);
    expect(message(res)).toContain(`sensor "ssh" file "p0.png"`);
    expect(message(res)).toContain(String(DECOY_DELIVERY_MAX_BYTES));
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
  it("stores the reference and not the bytes, and binds the token to the agent", async () => {
    const { db, fixture, save, stored, mkToken } = await setup();
    const doc = await mkToken("word_doc");
    expect((await save([{ kind: "smb", config: { files: [{ name: "Q3-forecast.docx", token_id: doc }] } }])).statusCode).toBe(200);
    const [file] = (await stored())[0]?.config.files ?? [];
    expect(file).toEqual({ name: "Q3-forecast.docx", token_id: doc, modified: expect.any(String) });
    const bound = db
      .select()
      .from(agentTokens)
      .where(and(eq(agentTokens.agentId, fixture.agentId), eq(agentTokens.tokenId, doc)))
      .get();
    expect(bound).toBeDefined();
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
    expect(row?.detail).toEqual({ sensors: 2, kinds: ["smb", "ssh"], files: 2, token_files: 1 });
    expect(JSON.stringify(row)).not.toContain(secret);
  });
});

describe("delivery to the agent", () => {
  it("delivers a token's file in the heartbeat", async () => {
    const { save, beat, beatRaw, mkToken, fileData } = await setup();
    const doc = await mkToken("word_doc");
    const res = await save([
      {
        kind: "smb",
        config: { share: "Finance", files: [{ name: "Q3-forecast.docx", token_id: doc }, { name: "notes.txt", text: "hi" }] },
      },
    ]);
    expect(res.statusCode).toBe(200);
    const config = (await beat()).sensors[0]!.config;
    expect(config["share"]).toBe("Finance");
    expect(config.files).toEqual([
      { name: "Q3-forecast.docx", modified: expect.any(String), data: fileData(doc, 0), artifact_of: doc },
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

  it("delivers the credentials file of an aws_keys token, not the readme", async () => {
    const { save, beat, mkToken } = await setup();
    const aws = await mkToken("aws_keys");
    expect((await save([{ kind: "ssh", config: { files: [{ name: "credentials", token_id: aws }] } }])).statusCode).toBe(200);
    const [file] = (await beat()).sensors[0]?.config.files ?? [];
    expect(Buffer.from(String(file?.["data"]), "base64").toString()).toMatch(/^\[default\]\naws_access_key_id = /);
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

describe("deployment", () => {
  it("deploys the credentials file of a cloud token", async () => {
    const { mkToken, deploy } = await setup();
    const decoded = (res: LightMyRequestResponse) =>
      Buffer.from(res.json<{ payload: string }>().payload, "base64").toString();

    let res = await deploy(await mkToken("aws_keys"));
    expect(res.statusCode).toBe(201);
    expect(res.json<{ filename: string }>().filename).toBe("credentials");
    expect(decoded(res)).toMatch(/^\[default\]/);

    res = await deploy(await mkToken("azure_config"));
    expect(res.statusCode).toBe(201);
    expect(res.json<{ filename: string }>().filename).toBe(".env.azure");
    expect(decoded(res)).toMatch(/^AZURE_TENANT_ID=/);

    res = await deploy(await mkToken("word_doc"));
    expect(res.statusCode).toBe(201);
    expect(res.json<{ filename: string }>().filename).toBe("quarterly_report.docx");
  });
});
