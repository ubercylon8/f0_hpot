/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createPublicKey, randomBytes, verify } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { eq, sql } from "drizzle-orm";
import type { FastifyInstance } from "fastify";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { enqueueAlert } from "./alerts/outbox.js";
import type { AlertPayload, AlertSender } from "./alerts/types.js";
import { generateCodeSignCert, runTool, signMachO, signReleaseBinaries, signWindowsExe, storeUploadedCodeSignCert } from "./codesign.js";
import { createDb, migrate, type Db } from "./db/index.js";
import { alertChannels, alertDeliveries, auditLog, codeSigningCerts, pipelineState, releaseKeys } from "./db/schema.js";
import { canonicalManifestBytes, signManifestWithStoredKey } from "./release-signing.js";
import {
  finishOwedScrub,
  markScrubPending,
  SCRUB_PENDING_KEY,
  SCRUB_RETRY_MS,
  SEALED_COLUMNS,
  sealAllPlaintext,
  scrubIfPending,
  scrubPending,
  type SealedColumn,
} from "./sealed-columns.js";
import { aadFor, initSealing, SEALED_PREFIX, type Sealer } from "./sealing.js";
import { buildServer, startServer } from "./server.js";
import { loadBreadcrumbKey } from "./breadcrumbs/keys.js";
import { breadcrumbFilesForAgent, breadcrumbPassword, insertBreadcrumb, type NewBreadcrumb } from "./breadcrumbs/store.js";
import Database from "better-sqlite3";

// ---------------------------------------------------------------------------
// Every child process the API starts is recorded, then run for real.

interface ChildCall {
  file: string;
  args: string[];
  env: NodeJS.ProcessEnv | undefined;
}
interface PassFileSeen {
  path: string;
  mode: number;
  content: string;
}
const children = vi.hoisted(() => ({ calls: [] as ChildCall[], passFiles: [] as PassFileSeen[] }));

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  const { readFileSync: read, statSync: stat } = await import("node:fs");
  const record = (file: unknown, args: unknown, options: unknown) => {
    const argv = Array.isArray(args) ? args.map(String) : [];
    children.calls.push({ file: String(file), args: argv, env: (options as { env?: NodeJS.ProcessEnv } | undefined)?.env });
    // The file a tool is told to read its passphrase from, as it is when the tool starts.
    argv.forEach((a, i) => {
      const prev = argv[i - 1];
      const p = (prev === "-passin" || prev === "-passout") && a.startsWith("file:") ? a.slice(5) : prev === "-readpass" ? a : null;
      if (p) children.passFiles.push({ path: p, mode: stat(p).mode & 0o777, content: read(p, "utf8") });
    });
  };
  const execFile = (...a: unknown[]) => {
    record(a[0], a[1], a[2]);
    return (actual.execFile as unknown as (...b: unknown[]) => unknown)(...a);
  };
  const execFileSync = (...a: unknown[]) => {
    record(a[0], a[1], a[2]);
    return (actual.execFileSync as unknown as (...b: unknown[]) => unknown)(...a);
  };
  return { ...actual, execFile, execFileSync };
});

// ---------------------------------------------------------------------------
// Fixtures. Secrets are built at run time: the repository is scanned for
// secret-looking literals.

const masterKey = () => randomBytes(32).toString("base64");
const secret = (prefix: string) => `${prefix}-${randomBytes(9).toString("hex")}`;

const START_VARS = ["F0_MASTER_KEY", "F0_MASTER_KEY_FILE", "F0_MASTER_KEY_OLD", "F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET"] as const;
/** What no child process may inherit. */
const CHILD_SECRETS = ["F0_MASTER_KEY", "F0_MASTER_KEY_OLD", "F0_ADMIN_TOKEN", "F0_INTERNAL_SECRET", "F0_ENROLLMENT_TOKEN"] as const;
const MASK = "•••";
const UNAVAILABLE = "stored secret could not be opened";

interface Sent {
  kind: string;
  config: Record<string, unknown>;
  /** The alert's own kind: a channel edit may announce itself to the others. */
  alert: string;
}

let dir = "";
let dbPath = "";
const servers: FastifyInstance[] = [];
const dbs: Db[] = [];
let sent: Sent[] = [];

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "f0-sealed-secrets-"));
  dbPath = join(dir, "api.db");
  sent = [];
  children.calls.length = 0;
  children.passFiles.length = 0;
});

afterEach(async () => {
  while (servers.length > 0) await servers.pop()?.close();
  for (const db of dbs.splice(0)) (db as unknown as { $client: { close(): void } }).$client.close();
  rmSync(dir, { recursive: true, force: true });
});

const recordingSender = (kind: string): AlertSender => ({
  async send(config, alert) {
    sent.push({ kind, config, alert: alert.kind });
  },
});
const senders = {
  webhook: recordingSender("webhook"),
  email: recordingSender("email"),
  elasticsearch: recordingSender("elasticsearch"),
};

/** Run `fn` with exactly `vars` set among `names`; the environment is restored. */
function withEnv<T>(names: readonly string[], vars: Record<string, string>, fn: () => T): T {
  const saved = new Map(names.map((n) => [n, process.env[n]]));
  for (const n of names) delete process.env[n];
  Object.assign(process.env, vars);
  const restore = () => {
    for (const [n, v] of saved) {
      if (v === undefined) delete process.env[n];
      else process.env[n] = v;
    }
  };
  let result: T;
  try {
    result = fn();
  } catch (err) {
    restore();
    throw err;
  }
  if (result instanceof Promise) return result.finally(restore) as T;
  restore();
  return result;
}

/** A server on the temp-file database, in open mode, with `key` as its master key (or none). */
async function start(key?: string, beforeReady?: (built: ReturnType<typeof buildServer>) => void) {
  const built = withEnv(START_VARS, key ? { F0_MASTER_KEY: key } : {}, () => buildServer({ dbPath, senders }));
  servers.push(built.app);
  beforeReady?.(built);
  await built.app.ready();
  return built;
}
const withKey = (key = masterKey()) => start(key);

type Built = Awaited<ReturnType<typeof start>>;

async function post(app: FastifyInstance, url: string, payload: unknown, remoteAddress?: string) {
  return app.inject({ method: "POST", url, payload: payload as Record<string, unknown>, ...(remoteAddress ? { remoteAddress } : {}) });
}

/** The five secrets: a release key, a certificate with passphrase P, and three channel secrets. */
async function createSecrets(app: FastifyInstance) {
  const P = secret("pass");
  const S1 = secret("hook");
  const S2 = secret("smtp");
  const S3 = secret("es");
  // URLs are bearer secrets too (incoming-webhook style); each is unique to the run.
  const webhookUrl = `https://hooks.example.com/in/${randomBytes(9).toString("hex")}`;
  const esUrl = `https://es.example.com/${randomBytes(9).toString("hex")}`;
  const key = await post(app, "/api/v1/release-keys", { label: "release" });
  expect(key.statusCode).toBe(201);
  const cert = await post(app, "/api/v1/codesign-certs", {
    label: "cert",
    generate: true,
    commonName: "Sealed Test Signing",
    passphrase: P,
  });
  expect(cert.statusCode).toBe(201);
  const channel = async (kind: string, config: Record<string, unknown>) => {
    const res = await post(app, "/api/v1/alert-channels", { kind, label: kind, config });
    expect(res.statusCode).toBe(201);
    return (res.json() as { id: string }).id;
  };
  const webhook = await channel("webhook", { url: webhookUrl, secret: S1 });
  const email = await channel("email", {
    smtp_host: "smtp.example.com",
    smtp_pass: S2,
    from: "f0@example.com",
    to: "soc@example.com",
  });
  const es = await channel("elasticsearch", { url: esUrl, password: S3 });
  return {
    P,
    S1,
    S2,
    S3,
    webhookUrl,
    esUrl,
    keyId: (key.json() as { id: string }).id,
    certId: (cert.json() as { id: string }).id,
    channels: { webhook, email, es },
  };
}

const keyRow = (db: Db, id: string) => db.select().from(releaseKeys).where(eq(releaseKeys.id, id)).get()!;
const certRow = (db: Db, id: string) => db.select().from(codeSigningCerts).where(eq(codeSigningCerts.id, id)).get()!;
const channelConfig = (db: Db, id: string) =>
  db.select().from(alertChannels).where(eq(alertChannels.id, id)).get()!.config as Record<string, unknown>;
const deliveries = (db: Db, channelId: string) =>
  db.select().from(alertDeliveries).where(eq(alertDeliveries.channelId, channelId)).all();
const sealedAuditRows = (db: Db) => db.select().from(auditLog).where(eq(auditLog.action, "system.secrets_sealed")).all();

/** An incident alert queued for `channelIds`, as ingest would enqueue it. */
function enqueueTo(db: Db, channelIds: string[]): void {
  const at = new Date().toISOString();
  const payload: Omit<AlertPayload, "alertId"> = {
    kind: "incident",
    incidentId: "inc_sealed",
    tokenId: "sealedtoken2",
    tokenType: "http",
    severity: "high",
    seenAt: at,
    receivedAt: at,
    event: { kind: "http", tokenHint: "sealedtoken2", timestamp: at, sourceIp: "203.0.113.7", http: { method: "GET", host: "t.example.com", path: "/" } },
  };
  enqueueAlert(db, { kind: "incident", severity: "high", payload }, channelIds, new Date(), 24);
}

/** Sign a manifest with the stored key and verify it against the stored public key. */
function signatureVerifies(db: Db, sealer: Sealer, keyId: string): boolean {
  const files = { "f0-deception-agent-linux-amd64": { sha256: "ab".repeat(32), size: 3 } };
  const manifest = signManifestWithStoredKey(db, sealer, keyId, "v1.0.0", files);
  if (!manifest) return false;
  const publicKey = createPublicKey({ key: Buffer.from(keyRow(db, keyId).publicKey, "base64"), format: "der", type: "spki" });
  return verify(null, Buffer.from(canonicalManifestBytes("v1.0.0", files)), publicKey, Buffer.from(manifest.signature, "base64"));
}

/** A release dir holding a stand-in Windows and darwin binary. */
function releaseDir(): string {
  const rel = mkdtempSync(join(dir, "rel-"));
  writeFileSync(join(rel, "f0-deception-agent-windows-amd64.exe"), Buffer.from("MZ not a real binary"));
  writeFileSync(join(rel, "f0-deception-agent-darwin-arm64"), Buffer.from("not a real binary"));
  return rel;
}

/** Run a signing call that may fail on this host; what matters is what it handed its children. */
async function attempt(fn: () => Promise<unknown>): Promise<void> {
  try {
    await fn();
  } catch {
    // osslsigncode cannot start on some hosts, and the stand-in binaries are not signable.
  }
}

// ---------------------------------------------------------------------------

describe("sealed signing keys, certificates and channel secrets", () => {
  it("a database written with a master key holds none of the secrets", async () => {
    const { app, db, sealer } = await withKey();
    const s = await createSecrets(app);

    const key = keyRow(db, s.keyId);
    const cert = certRow(db, s.certId);
    for (const stored of [key.privateKey, cert.pfx, cert.passphrase]) expect(stored.startsWith(SEALED_PREFIX)).toBe(true);
    expect(channelConfig(db, s.channels.webhook)["secret"]).toMatch(/^f0enc:v1:/);
    expect(channelConfig(db, s.channels.email)["smtp_pass"]).toMatch(/^f0enc:v1:/);
    expect(channelConfig(db, s.channels.es)["password"]).toMatch(/^f0enc:v1:/);
    expect(channelConfig(db, s.channels.webhook)["url"]).toMatch(/^f0enc:v1:/);
    expect(channelConfig(db, s.channels.es)["url"]).toMatch(/^f0enc:v1:/);

    const privateKey = sealer.open(key.privateKey, aadFor("release_keys", "private_key", s.keyId));
    const pfx = sealer.open(cert.pfx, aadFor("code_signing_certs", "pfx", s.certId));
    expect(sealer.open(cert.passphrase, aadFor("code_signing_certs", "passphrase", s.certId))).toBe(s.P);
    const plaintexts = [s.P, s.S1, s.S2, s.S3, s.webhookUrl, s.esUrl, privateKey, pfx.slice(0, 64)];

    (db as unknown as { $client: { pragma(p: string): unknown } }).$client.pragma("wal_checkpoint(TRUNCATE)");
    const bytes = readFileSync(dbPath).toString("latin1");
    for (const plaintext of plaintexts) expect(bytes.includes(plaintext)).toBe(false);
  });

  it("signing still works with sealed keys", async () => {
    const { app, db, sealer } = await withKey();
    const s = await createSecrets(app);
    expect(signatureVerifies(db, sealer, s.keyId)).toBe(true);

    // The certificate opens: its passphrase still unlocks its bundle.
    const cert = certRow(db, s.certId);
    const pfx = Buffer.from(sealer.open(cert.pfx, aadFor("code_signing_certs", "pfx", s.certId)), "base64");
    const reupload = await storeUploadedCodeSignCert(db, sealer, { label: "again", pfx, passphrase: s.P });
    expect(reupload.subject).toContain("Sealed Test Signing");
  });

  it("a delivery still carries the channel's secret", async () => {
    const { app, db, worker } = await withKey();
    const s = await createSecrets(app);
    enqueueTo(db, [s.channels.webhook, s.channels.email, s.channels.es]);
    await worker.tick();
    const byKind = Object.fromEntries(sent.map((x) => [x.kind, x.config]));
    expect(byKind["webhook"]?.["secret"]).toBe(s.S1);
    expect(byKind["webhook"]?.["url"]).toBe(s.webhookUrl);
    expect(byKind["email"]?.["smtp_pass"]).toBe(s.S2);
    expect(byKind["elasticsearch"]?.["password"]).toBe(s.S3);
    expect(byKind["elasticsearch"]?.["url"]).toBe(s.esUrl);

    // The test button opens it too.
    sent = [];
    const res = await post(app, `/api/v1/alert-channels/${s.channels.webhook}/test`, {});
    expect(res.statusCode).toBe(200);
    expect(sent[0]?.config["secret"]).toBe(s.S1);
    expect(sent[0]?.config["url"]).toBe(s.webhookUrl);

    // No url and no secret in any audit detail.
    const audit = JSON.stringify(db.select().from(auditLog).all());
    for (const v of [s.webhookUrl, s.esUrl, s.S1, s.S2, s.S3, s.P]) expect(audit.includes(v)).toBe(false);
  });

  it("channel reads still mask, show the url opened, and an update with the mask keeps the secret", async () => {
    const { app, db, sealer, worker } = await withKey();
    const s = await createSecrets(app);
    const list = (await app.inject({ method: "GET", url: "/api/v1/alert-channels" })).json() as {
      id: string;
      config: Record<string, unknown>;
    }[];
    const shown = Object.fromEntries(list.map((c) => [c.id, c.config]));
    expect(shown[s.channels.webhook]?.["secret"]).toBe(MASK);
    expect(shown[s.channels.email]?.["smtp_pass"]).toBe(MASK);
    expect(shown[s.channels.es]?.["password"]).toBe(MASK);
    expect(shown[s.channels.webhook]?.["url"]).toBe(s.webhookUrl);
    expect(shown[s.channels.es]?.["url"]).toBe(s.esUrl);

    const storedBefore = channelConfig(db, s.channels.webhook)["secret"];
    for (const kept of [MASK, "", undefined]) {
      const res = await app.inject({
        method: "PATCH",
        url: `/api/v1/alert-channels/${s.channels.webhook}`,
        payload: { config: { url: `${s.webhookUrl}?edited=1`, ...(kept === undefined ? {} : { secret: kept }) } },
      });
      expect(res.statusCode, res.body).toBe(200);
      // Kept exactly as stored: not sealed a second time.
      expect(channelConfig(db, s.channels.webhook)["secret"]).toBe(storedBefore);
    }
    enqueueTo(db, [s.channels.webhook]);
    await worker.tick();
    // The url edit was announced to the other channels (channel_changed).
    expect(sent.filter((x) => x.alert === "incident").map((x) => x.config["secret"])).toEqual([s.S1]);
    expect(sent.filter((x) => x.alert === "system").map((x) => x.kind).sort()).toEqual(["elasticsearch", "email"]);

    const S4 = secret("hook");
    const res = await app.inject({
      method: "PATCH",
      url: `/api/v1/alert-channels/${s.channels.webhook}`,
      payload: { config: { url: "https://hooks.example.com/moved", secret: S4 } },
    });
    expect(res.statusCode).toBe(200);
    const stored = channelConfig(db, s.channels.webhook)["secret"] as string;
    expect(stored.startsWith(SEALED_PREFIX)).toBe(true);
    expect(sealer.open(stored, aadFor("alert_channels", "config.secret", s.channels.webhook))).toBe(S4);
    // The new url is sealed too, and shown opened.
    const url = channelConfig(db, s.channels.webhook)["url"] as string;
    expect(sealer.open(url, aadFor("alert_channels", "config.url", s.channels.webhook))).toBe("https://hooks.example.com/moved");
  });

  it("an upgrade seals what was stored in plaintext", async () => {
    const plain = await start();
    expect(plain.sealer.mode).toBe("plaintext");
    const s = await createSecrets(plain.app);
    expect(certRow(plain.db, s.certId).passphrase).toBe(s.P);
    expect(channelConfig(plain.db, s.channels.webhook)["secret"]).toBe(s.S1);
    await servers.pop()?.close();

    const key = masterKey();
    const { db, sealer, worker } = await withKey(key);
    const key1 = keyRow(db, s.keyId);
    const cert = certRow(db, s.certId);
    for (const stored of [key1.privateKey, cert.pfx, cert.passphrase]) expect(stored.startsWith(SEALED_PREFIX)).toBe(true);
    expect(channelConfig(db, s.channels.webhook)["secret"]).toMatch(/^f0enc:v1:/);
    expect(channelConfig(db, s.channels.email)["smtp_pass"]).toMatch(/^f0enc:v1:/);
    expect(channelConfig(db, s.channels.es)["password"]).toMatch(/^f0enc:v1:/);
    // The rest of the config is untouched.
    expect(channelConfig(db, s.channels.email)["smtp_host"]).toBe("smtp.example.com");

    const rows = sealedAuditRows(db);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.outcome).toBe("ok");
    expect(rows[0]?.detail).toEqual({
      "release_keys.private_key": 1,
      "code_signing_certs.pfx": 1,
      "code_signing_certs.passphrase": 1,
      "alert_channels.config": 3,
      "incident_secrets.value": 0,
      "breadcrumbs.password": 0,
      "breadcrumbs.content": 0,
      "cloud_decoys.ingest_secret": 0,
      "cloud_decoys.key_secret": 0,
    });

    expect(signatureVerifies(db, sealer, s.keyId)).toBe(true);
    enqueueTo(db, [s.channels.webhook]);
    await worker.tick();
    expect(sent.map((x) => x.config["secret"])).toEqual([s.S1]);

    // A second start with the key seals nothing more and records nothing.
    const again = await withKey(key);
    expect(sealedAuditRows(again.db)).toHaveLength(1);
    expect(keyRow(again.db, s.keyId).privateKey).toBe(key1.privateKey);
  });

  it("a secret copied to another channel fails that channel only", async () => {
    const { app, db, worker } = await withKey();
    const SA = secret("hook");
    const SB = secret("hook");
    const make = async (s: string) =>
      (
        (await post(app, "/api/v1/alert-channels", {
          kind: "webhook",
          label: "hook",
          config: { url: "https://hooks.example.com/in", secret: s },
        })).json() as { id: string }
      ).id;
    const a = await make(SA);
    const b = await make(SB);
    const copied = channelConfig(db, a)["secret"];
    db.update(alertChannels)
      .set({ config: { ...channelConfig(db, b), secret: copied } })
      .where(eq(alertChannels.id, b))
      .run();

    enqueueTo(db, [a, b]);
    await expect(worker.tick()).resolves.toBe(true);
    expect(sent.map((x) => x.config["secret"])).toEqual([SA]);
    expect(deliveries(db, a)[0]?.status).toBe("sent");
    const failed = deliveries(db, b)[0];
    expect(failed?.status).toBe("pending");
    expect(failed?.attempts).toBe(1);
    expect(failed?.lastError).toBe(UNAVAILABLE);

    // The list still answers: B is present with its secret unavailable, A as before.
    const list = await app.inject({ method: "GET", url: "/api/v1/alert-channels" });
    expect(list.statusCode).toBe(200);
    const rows = list.json() as { id: string; config: Record<string, unknown>; storedSecretError?: string }[];
    const row = rows.find((c) => c.id === b);
    expect(row?.config["secret"]).toBeNull();
    expect(row?.config["url"]).toBe("https://hooks.example.com/in");
    expect(row?.storedSecretError).toBe(UNAVAILABLE);
    const rowA = rows.find((c) => c.id === a);
    expect(rowA?.config["secret"]).toBe(MASK);
    expect(rowA).not.toHaveProperty("storedSecretError");

    const test = await post(app, `/api/v1/alert-channels/${b}/test`, {});
    expect(test.statusCode).toBe(400);
    expect((test.json() as { message: string }).message).toBe(`test delivery failed: ${UNAVAILABLE}`);
  });

  it("a sealed value read at start that does not open is reported, never sealed again", async () => {
    const { app, db, sealer } = await withKey();
    const s = await createSecrets(app);
    // The es channel: its url back in plaintext (as an older version stored it),
    // and its password swapped for the webhook's sealed secret, which does not open here.
    const webhookSecret = channelConfig(db, s.channels.webhook)["secret"];
    db.update(alertChannels)
      .set({ config: { ...channelConfig(db, s.channels.es), url: s.esUrl, password: webhookSecret } })
      .where(eq(alertChannels.id, s.channels.es))
      .run();
    // A certificate whose passphrase no longer opens: a sealed row the pass never reads.
    const cert = certRow(db, s.certId);
    db.update(codeSigningCerts).set({ passphrase: cert.pfx }).where(eq(codeSigningCerts.id, s.certId)).run();
    const certBefore = certRow(db, s.certId);

    const warnings: string[] = [];
    const counts = await sealAllPlaintext(db, sealer, SEALED_COLUMNS, new Date(), (m) => warnings.push(m));
    expect(counts).toEqual({
      "release_keys.private_key": 0,
      "code_signing_certs.pfx": 0,
      "code_signing_certs.passphrase": 0,
      "alert_channels.config": 1,
      "incident_secrets.value": 0,
      "breadcrumbs.password": 0,
      "breadcrumbs.content": 0,
      "cloud_decoys.ingest_secret": 0,
      "cloud_decoys.key_secret": 0,
    });
    const es = channelConfig(db, s.channels.es);
    expect(sealer.open(es["url"] as string, aadFor("alert_channels", "config.url", s.channels.es))).toBe(s.esUrl);
    expect(es["password"]).toBe(webhookSecret); // left as it is, not sealed a second time
    expect(certRow(db, s.certId)).toEqual(certBefore);

    expect(warnings).toEqual([
      `alert_channels.config.password: 1 sealed value(s) do not open and are left as they are (rows: ${s.channels.es}).`,
    ]);

    // Lists still answer with the row present; its own use fails cleanly.
    const certs = await app.inject({ method: "GET", url: "/api/v1/codesign-certs" });
    expect(certs.statusCode).toBe(200);
    expect((certs.json() as { id: string }[]).map((c) => c.id)).toContain(s.certId);
    const rel = releaseDir();
    await expect(signReleaseBinaries(db, sealer, s.certId, rel)).rejects.toThrow();
  });

  it("a url that does not open degrades its own row in the list", async () => {
    const { app, db } = await withKey();
    const s = await createSecrets(app);
    const esUrl = channelConfig(db, s.channels.es)["url"];
    db.update(alertChannels)
      .set({ config: { ...channelConfig(db, s.channels.webhook), url: esUrl } })
      .where(eq(alertChannels.id, s.channels.webhook))
      .run();
    const res = await app.inject({ method: "GET", url: "/api/v1/alert-channels" });
    expect(res.statusCode).toBe(200);
    const rows = res.json() as { id: string; config: Record<string, unknown>; storedSecretError?: string }[];
    const hook = rows.find((c) => c.id === s.channels.webhook);
    expect(hook?.config["url"]).toBeNull();
    expect(hook?.config["secret"]).toBe(MASK);
    expect(hook?.storedSecretError).toBe(UNAVAILABLE);
    const es = rows.find((c) => c.id === s.channels.es);
    expect(es?.config["url"]).toBe(s.esUrl);
    expect(es).not.toHaveProperty("storedSecretError");
    expect(res.body.includes(SEALED_PREFIX)).toBe(false);
  });

  it("an unreadable signing key fails its own use, never a list", async () => {
    const rel = releaseDir();
    // Both routes read the release dir from the environment.
    await withEnv(["F0_AGENT_RELEASE_DIR"], { F0_AGENT_RELEASE_DIR: rel }, () => unreadableKeyAndCert());
  });

  async function unreadableKeyAndCert() {
    const { app, db } = await withKey();
    const s = await createSecrets(app);
    const other = await post(app, "/api/v1/release-keys", { label: "other" });
    const otherId = (other.json() as { id: string }).id;
    db.update(releaseKeys).set({ privateKey: keyRow(db, otherId).privateKey }).where(eq(releaseKeys.id, s.keyId)).run();
    db.update(codeSigningCerts).set({ pfx: certRow(db, s.certId).passphrase }).where(eq(codeSigningCerts.id, s.certId)).run();

    const keys = await app.inject({ method: "GET", url: "/api/v1/release-keys" });
    expect(keys.statusCode).toBe(200);
    expect((keys.json() as { id: string }[]).map((k) => k.id)).toEqual(expect.arrayContaining([s.keyId, otherId]));

    const sign = await post(app, "/api/v1/agent-releases/sign", { keyId: s.keyId, version: "v1.0.0" });
    expect(sign.statusCode).toBe(400);
    expect((sign.json() as { message: string }).message).toBe(UNAVAILABLE);
    const codesign = await post(app, "/api/v1/agent-releases/codesign", { certId: s.certId });
    expect(codesign.statusCode).toBe(400);
    expect((codesign.json() as { message: string }).message).toBe(UNAVAILABLE);
  }

  it("keeps the passphrase off every command line", async () => {
    const { db, sealer } = await withKey();
    const P = secret("pass");
    const view = await generateCodeSignCert(db, sealer, { label: "argv", commonName: "Argv Test", passphrase: P });
    const cert = certRow(db, view.id);
    const pfx = Buffer.from(sealer.open(cert.pfx, aadFor("code_signing_certs", "pfx", view.id)), "base64");
    await storeUploadedCodeSignCert(db, sealer, { label: "argv-upload", pfx, passphrase: P });
    const rel = releaseDir();
    try {
      await signWindowsExe(sealer, cert, rel, "f0-deception-agent-windows-amd64.exe");
    } catch {
      // osslsigncode cannot start on some hosts; its argv is recorded all the same.
    } finally {
      await attempt(() => signMachO(sealer, cert, rel, "f0-deception-agent-darwin-arm64", join(dir, "no-rcodesign")));
    }

    const recorded = children.calls.map((c) => c.args);
    expect(recorded.length).toBeGreaterThanOrEqual(7);
    for (const argv of recorded) for (const a of argv) expect(a.includes(P)).toBe(false);
    expect(recorded.some((argv) => argv.includes("-readpass"))).toBe(true);
    expect(recorded.some((argv) => argv.includes("-pass"))).toBe(false);
    // Every tool read the passphrase from an owner-only file holding exactly it.
    expect(children.passFiles.length).toBeGreaterThanOrEqual(6);
    for (const f of children.passFiles) {
      expect(f.path.endsWith("/pass.txt")).toBe(true);
      expect(f.mode).toBe(0o600);
      expect(f.content).toBe(P);
    }
  });

  it("hands no F0_ variable to any child process", async () => {
    const { db, sealer } = await withKey();
    const planted = Object.fromEntries(CHILD_SECRETS.map((n) => [n, secret("planted")]));
    const P = secret("pass");
    const listF0 = ["-e", "process.stdout.write(JSON.stringify(Object.keys(process.env).filter((k) => k.startsWith('F0_'))))"];
    const rel = releaseDir();
    const seenByChild = await withEnv(CHILD_SECRETS, planted, async () => {
      const view = await generateCodeSignCert(db, sealer, { label: "env", commonName: "Env Test", passphrase: P });
      await attempt(() => signReleaseBinaries(db, sealer, view.id, rel)); // `which rcodesign`, openssl, osslsigncode
      // As the release build calls it: an environment that names them explicitly.
      return [
        await runTool(process.execPath, listF0),
        await runTool(process.execPath, listF0, { env: { ...process.env, VERSION: "v1" } }),
      ];
    });
    expect(seenByChild).toEqual(["[]", "[]"]);

    expect(children.calls.length).toBeGreaterThanOrEqual(5);
    for (const call of children.calls) {
      expect(call.env, `${call.file} was given an environment`).toBeDefined();
      const names = Object.keys(call.env ?? {});
      for (const n of CHILD_SECRETS) expect(names).not.toContain(n);
      expect(names.filter((n) => n.startsWith("F0_"))).toEqual([]);
      for (const value of Object.values(planted)) expect(Object.values(call.env ?? {})).not.toContain(value);
    }
    expect(children.calls.some((c) => c.file === "which")).toBe(true);
    expect(children.calls.some((c) => c.file === "openssl")).toBe(true);
  });

  it("leaves no passphrase file behind", async () => {
    const { db, sealer } = await withKey();
    const P = secret("pass");
    const privateTmp = mkdtempSync(join(dir, "tmp-"));
    const rel = releaseDir();
    await withEnv(["TMPDIR"], { TMPDIR: privateTmp }, async () => {
      const view = await generateCodeSignCert(db, sealer, { label: "tmp", commonName: "Tmp Test", passphrase: P });
      const cert = certRow(db, view.id);
      await attempt(() => signWindowsExe(sealer, cert, rel, "f0-deception-agent-windows-amd64.exe"));
      // Fails after the passphrase file is written: the thrown path cleans up too.
      await expect(
        signMachO(sealer, cert, rel, "f0-deception-agent-darwin-arm64", join(dir, "no-rcodesign")),
      ).rejects.toThrow();
      // A bad passphrase fails inside openssl, also after the file is written.
      const pfx = Buffer.from(sealer.open(cert.pfx, aadFor("code_signing_certs", "pfx", view.id)), "base64");
      await expect(storeUploadedCodeSignCert(db, sealer, { label: "bad", pfx, passphrase: `${P}x` })).rejects.toThrow();
    });
    // The files were made in the private temp dir, and nothing of them is left.
    expect(children.passFiles.length).toBeGreaterThanOrEqual(4);
    for (const f of children.passFiles) {
      expect(f.path.startsWith(join(privateTmp, "f0-codesign-"))).toBe(true);
      expect(existsSync(f.path)).toBe(false);
    }
    expect(readdirSync(privateTmp).filter((n) => n.startsWith("f0-codesign-"))).toEqual([]);
  });

  it("refuses a secret with a line break, NUL, leading BOM or the sealed prefix, and never echoes it", async () => {
    const { app, db } = await withKey();
    // Each bad value carries a random token, which no response may contain.
    const bad = () => {
      const t = secret("tok");
      return { token: t, values: [`a${t}\nb`, `a${t}\r`, `a${t}\0b`, `\uFEFF${t}`, `f0enc:${t}`, `${SEALED_PREFIX}${t}:y:z`] };
    };
    const { token, values } = bad();
    const PASS_REFUSED =
      "passphrase must not start with f0enc:, contain a line break or NUL, or start with a byte-order mark";
    const CHANNEL_REFUSED =
      "a channel secret or url must not start with f0enc:, contain a line break or NUL, or start with a byte-order mark";
    const refused = (res: { statusCode: number; body: string }, message: string) => {
      expect(res.statusCode).toBe(400);
      expect((JSON.parse(res.body) as { message: string }).message).toBe(message);
      expect(res.body).not.toContain(token);
    };

    // Certificate creation admits 10 requests a minute per address: one address per value.
    for (const [i, passphrase] of values.entries()) {
      const from = `198.51.100.${i + 1}`;
      refused(await post(app, "/api/v1/codesign-certs", { label: "c", generate: true, commonName: "Refused", passphrase }, from), PASS_REFUSED);
      refused(await post(app, "/api/v1/codesign-certs", { label: "c", pfx: "A".repeat(120), passphrase }, from), PASS_REFUSED);
    }
    expect(db.select().from(codeSigningCerts).all()).toEqual([]);

    // Channel secrets and urls, on create.
    for (const value of values) {
      const hook = { url: "https://hooks.example.com/in", secret: value };
      refused(await post(app, "/api/v1/alert-channels", { kind: "webhook", label: "hook", config: hook }), CHANNEL_REFUSED);
      const es = { url: "https://es.example.com", password: value };
      refused(await post(app, "/api/v1/alert-channels", { kind: "elasticsearch", label: "es", config: es }), CHANNEL_REFUSED);
    }
    for (const url of [`https://hooks.example.com/${token}\n`, `https://hooks.example.com/${token}\0`]) {
      refused(await post(app, "/api/v1/alert-channels", { kind: "webhook", label: "hook", config: { url } }), CHANNEL_REFUSED);
    }
    // The mask is not a secret: it could not be told from "keep what is stored".
    const MASK_REFUSED = `a channel secret cannot be the mask ${MASK}`;
    const maskCreate = await post(app, "/api/v1/alert-channels", {
      kind: "webhook",
      label: "hook",
      config: { url: "https://hooks.example.com/in", secret: MASK },
    });
    expect(maskCreate.statusCode).toBe(400);
    expect((maskCreate.json() as { message: string }).message).toBe(MASK_REFUSED);
    expect(db.select().from(alertChannels).all()).toEqual([]);

    // On update: a new bad value is refused and the stored one kept.
    const ok = await post(app, "/api/v1/alert-channels", {
      kind: "email",
      label: "mail",
      config: { smtp_host: "smtp.example.com", smtp_pass: secret("smtp"), from: "f0@example.com", to: "soc@example.com" },
    });
    const id = (ok.json() as { id: string }).id;
    const storedBefore = channelConfig(db, id)["smtp_pass"];
    for (const value of values) {
      const res = await app.inject({
        method: "PATCH",
        url: `/api/v1/alert-channels/${id}`,
        payload: { config: { smtp_host: "smtp.example.com", smtp_pass: value, from: "f0@example.com", to: "soc@example.com" } },
      });
      refused(res, CHANNEL_REFUSED);
    }
    expect(channelConfig(db, id)["smtp_pass"]).toBe(storedBefore);

    // The mask with nothing stored behind it is a new value, and refused; with a value stored, it keeps it.
    const bare = (
      (await post(app, "/api/v1/alert-channels", { kind: "webhook", label: "bare", config: { url: "https://hooks.example.com/in" } })).json() as {
        id: string;
      }
    ).id;
    const maskUpdate = await app.inject({
      method: "PATCH",
      url: `/api/v1/alert-channels/${bare}`,
      payload: { config: { url: "https://hooks.example.com/in", secret: MASK } },
    });
    expect(maskUpdate.statusCode).toBe(400);
    expect((maskUpdate.json() as { message: string }).message).toBe(MASK_REFUSED);
    expect(channelConfig(db, bare)).not.toHaveProperty("secret");
  });

  it("works in plaintext mode exactly as before", async () => {
    const { app, db, sealer, worker } = await start();
    expect(sealer.mode).toBe("plaintext");
    const s = await createSecrets(app);
    const key = keyRow(db, s.keyId);
    expect(key.privateKey.startsWith(SEALED_PREFIX)).toBe(false);
    expect(Buffer.from(key.privateKey, "base64").length).toBe(48); // Ed25519 PKCS8 DER
    const cert = certRow(db, s.certId);
    expect(cert.passphrase).toBe(s.P);
    expect(cert.pfx.startsWith(SEALED_PREFIX)).toBe(false);
    expect(channelConfig(db, s.channels.webhook)["secret"]).toBe(s.S1);
    expect(channelConfig(db, s.channels.webhook)["url"]).toBe(s.webhookUrl);
    expect(channelConfig(db, s.channels.email)["smtp_pass"]).toBe(s.S2);
    expect(channelConfig(db, s.channels.es)["password"]).toBe(s.S3);

    expect(signatureVerifies(db, sealer, s.keyId)).toBe(true);
    enqueueTo(db, [s.channels.webhook]);
    await worker.tick();
    expect(sent.map((x) => x.config["secret"])).toEqual([s.S1]);
    const list = (await app.inject({ method: "GET", url: "/api/v1/alert-channels" })).json() as {
      id: string;
      config: Record<string, unknown>;
    }[];
    expect(list.find((c) => c.id === s.channels.webhook)?.config["secret"]).toBe(MASK);

    expect(await sealAllPlaintext(db, sealer, SEALED_COLUMNS, new Date())).toEqual({});
    expect(sealedAuditRows(db)).toEqual([]);
  });
});

describe("sealAllPlaintext records what was sealed", () => {
  it("writes the counts so far when a later column throws", async () => {
    const db = createDb(":memory:");
    dbs.push(db);
    migrate(db);
    const sealer = initSealing(db, { F0_MASTER_KEY: masterKey() }, new Date());
    const pkcs8 = randomBytes(48).toString("base64");
    db.insert(releaseKeys)
      .values({ id: "rkey_a", label: "a", publicKey: "x", privateKey: pkcs8, createdAt: new Date().toISOString() })
      .run();
    const keyColumn = SEALED_COLUMNS.find((c) => c.name === "release_keys.private_key")!;
    const throwing: SealedColumn = {
      name: "throwing",
      sealBatch() {
        throw new Error("boom");
      },
    };

    await expect(sealAllPlaintext(db, sealer, [keyColumn, throwing], new Date())).rejects.toThrow("boom");
    // The first column's sealing committed, and is recorded.
    const stored = keyRow(db, "rkey_a").privateKey;
    expect(stored.startsWith(SEALED_PREFIX)).toBe(true);
    expect(sealer.open(stored, aadFor("release_keys", "private_key", "rkey_a"))).toBe(pkcs8);
    const rows = sealedAuditRows(db);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.outcome).toBe("error");
    expect(rows[0]?.detail).toEqual({ "release_keys.private_key": 1 });
  });
});

/** Close a started server and its database connection (the last one, so SQLite checkpoints). */
async function stop(built: Built): Promise<void> {
  const i = servers.indexOf(built.app);
  if (i >= 0) servers.splice(i, 1);
  await built.app.close();
  (built.db as unknown as { $client: { close(): void } }).$client.close();
}

/** Which of `needles` (by label) occur in the database file or any of its sibling files. */
function foundOnDisk(needles: Record<string, string>): string[] {
  const files = readdirSync(dir).filter((n) => n.startsWith("api.db"));
  const found = new Set<string>();
  for (const name of files) {
    const bytes = readFileSync(join(dir, name)).toString("latin1");
    for (const [label, needle] of Object.entries(needles)) if (bytes.includes(needle)) found.add(`${label} in ${name}`);
  }
  return [...found].sort();
}

describe("after an upgrade", () => {
  it("the database and its sibling files hold none of the old plaintext", async () => {
    const plain = await start();
    const s = await createSecrets(plain.app);
    const oldKey = keyRow(plain.db, s.keyId).privateKey;
    const oldPfx = certRow(plain.db, s.certId).pfx;
    expect(oldKey.startsWith(SEALED_PREFIX)).toBe(false);
    await stop(plain);

    const keyed = await withKey();
    expect(keyRow(keyed.db, s.keyId).privateKey.startsWith(SEALED_PREFIX)).toBe(true);
    const needles = {
      passphrase: s.P,
      "channel secret": s.S1,
      "private key": oldKey,
      "pfx head": oldPfx.slice(0, 64),
      "webhook url": s.webhookUrl,
    };
    // While the server runs, and once it has stopped.
    expect(foundOnDisk(needles)).toEqual([]);
    await stop(keyed);
    expect(foundOnDisk(needles)).toEqual([]);
  });
});

describe("the start-up pass is bounded", () => {
  it("seals more than one batch, one transaction per batch, and a second pass does nothing", async () => {
    const db = createDb(":memory:");
    dbs.push(db);
    migrate(db);
    const real = initSealing(db, { F0_MASTER_KEY: masterKey() }, new Date());
    const calls = { seal: 0, open: 0 };
    const sealer: Sealer = {
      mode: real.mode,
      seal: (p, aad) => ((calls.seal += 1), real.seal(p, aad)),
      open: (v, aad) => ((calls.open += 1), real.open(v, aad)),
    };
    const at = new Date().toISOString();
    const KEYS = 1203;
    const CHANNELS = 501;
    db.transaction((tx) => {
      for (let i = 0; i < KEYS; i++) {
        const id = `rkey_${String(i).padStart(5, "0")}`;
        tx.insert(releaseKeys).values({ id, label: id, publicKey: "x", privateKey: randomBytes(48).toString("base64"), createdAt: at }).run();
      }
      for (let i = 0; i < CHANNELS; i++) {
        const id = `chan_${String(i).padStart(5, "0")}`;
        tx.insert(alertChannels)
          .values({ id, kind: "webhook", label: id, config: { url: `https://hooks.example.com/${id}`, secret: secret("hook") }, enabled: true, failureCount: 0, createdAt: at })
          .run();
      }
    });

    // Seals made inside each transaction, and whether the event loop ran between transactions.
    const perTransaction: number[] = [];
    let ticks = 0;
    let tickedBetween = false;
    const transaction = db.transaction.bind(db);
    (db as { transaction: unknown }).transaction = (fn: Parameters<Db["transaction"]>[0]) => {
      if (perTransaction.length > 0 && ticks > 0) tickedBetween = true;
      const before = calls.seal;
      const result = transaction(fn);
      perTransaction.push(calls.seal - before);
      return result;
    };
    const ticker = setInterval(() => (ticks += 1), 0);
    let counts: Record<string, number>;
    try {
      counts = await sealAllPlaintext(db, sealer, SEALED_COLUMNS, new Date(), () => {});
    } finally {
      clearInterval(ticker);
    }

    expect(counts["release_keys.private_key"]).toBe(KEYS);
    expect(counts["alert_channels.config"]).toBe(CHANNELS);
    // Keys: 500, 500, 203; no certificates; channels (url and secret each): 500 rows, then 1; no captured
    // credentials; no breadcrumb passwords or files; no cloud decoy secrets.
    expect(perTransaction).toEqual([500, 500, 203, 0, 0, 1000, 2, 0, 0, 0, 0, 0]);
    expect(tickedBetween).toBe(true);
    for (const k of db.select().from(releaseKeys).all()) expect(k.privateKey.startsWith(SEALED_PREFIX)).toBe(true);
    for (const c of db.select().from(alertChannels).all()) {
      const config = c.config as Record<string, string>;
      expect(config["secret"]?.startsWith(SEALED_PREFIX)).toBe(true);
      expect(config["url"]?.startsWith(SEALED_PREFIX)).toBe(true);
    }
    expect(sealedAuditRows(db)).toHaveLength(1);

    // A second start: nothing sealed, nothing opened, nothing recorded.
    calls.seal = 0;
    calls.open = 0;
    perTransaction.length = 0;
    const again = await sealAllPlaintext(db, sealer, SEALED_COLUMNS, new Date(), () => {});
    expect(Object.values(again).every((n) => n === 0)).toBe(true);
    expect(calls).toEqual({ seal: 0, open: 0 });
    expect(perTransaction.every((n) => n === 0)).toBe(true);
    expect(sealedAuditRows(db)).toHaveLength(1);
  });
});

describe("an upgrade from a database the released version wrote", () => {
  it("leaves none of the old values in the database files", async () => {
    // Phase 1 stands in for the released version: no master key, and
    // secure_delete OFF (SQLite's default then), set on the server's own
    // connection before anything is written. Enough rows for several b-tree
    // pages per table, so the old version's page splits leave stale cells.
    const old = await start(undefined, (b) => {
      (b.db as unknown as { $client: { pragma(p: string): unknown } }).$client.pragma("secure_delete = OFF");
    });
    const needles: Record<string, string> = {};
    for (let i = 0; i < 100; i++) {
      const res = await post(old.app, "/api/v1/release-keys", { label: `key ${i}` });
      expect(res.statusCode).toBe(201);
      const id = (res.json() as { id: string }).id;
      needles[`private key ${i}`] = keyRow(old.db, id).privateKey;
    }
    for (let i = 0; i < 60; i++) {
      const url = `https://hooks.example.com/services/${randomBytes(12).toString("hex")}`;
      const hookSecret = secret("hook");
      const res = await post(old.app, "/api/v1/alert-channels", { kind: "webhook", label: `hook ${i}`, config: { url, secret: hookSecret } });
      expect(res.statusCode).toBe(201);
      needles[`url ${i}`] = url;
      needles[`channel secret ${i}`] = hookSecret;
    }
    const P = secret("pass");
    const cert = await post(old.app, "/api/v1/codesign-certs", { label: "cert", generate: true, commonName: "Old Version", passphrase: P });
    expect(cert.statusCode).toBe(201);
    needles["passphrase"] = P;
    needles["pfx head"] = certRow(old.db, (cert.json() as { id: string }).id).pfx.slice(0, 64);
    for (const v of Object.values(needles)) expect(v.startsWith(SEALED_PREFIX)).toBe(false);
    await stop(old);

    const upgraded = await withKey();
    await stop(upgraded);
    const survivors = foundOnDisk(needles);
    const values = new Set(survivors.map((f) => f.slice(0, f.lastIndexOf(" in "))));
    expect(
      survivors,
      `${values.size} of ${Object.keys(needles).length} old values still on disk (${survivors.length} value-file hits)`,
    ).toEqual([]);
  });
});

describe("the scrub after sealing", () => {
  /** Info and error lines the server logs while it gets ready. */
  const logsOf = (built: ReturnType<typeof buildServer>) => {
    const lines = { info: [] as string[], error: [] as string[] };
    vi.spyOn(built.app.log, "info").mockImplementation(((m: unknown) => void lines.info.push(String(m))) as never);
    vi.spyOn(built.app.log, "error").mockImplementation(((m: unknown) => void lines.error.push(String(m))) as never);
    return lines;
  };
  const compacting = (lines: { info: string[] }) => lines.info.filter((l) => l.startsWith("Compacting the database"));
  const statusPending = async (app: FastifyInstance) =>
    ((await app.inject({ method: "GET", url: "/api/v1/status" })).json() as { secretsScrubPending?: boolean }).secretsScrubPending;

  it("runs when a scrub is owed, clears the marker, and a clean start does not run it", async () => {
    const key = masterKey();
    await stop(await withKey(key));
    // Owed from an earlier start (one that crashed before its scrub), with nothing left to seal.
    const raw = new Database(dbPath);
    raw.prepare("INSERT INTO pipeline_state (key, value, updated_at) VALUES (?, 'true', ?)").run(SCRUB_PENDING_KEY, new Date().toISOString());
    raw.close();

    let lines = { info: [] as string[], error: [] as string[] };
    const owed = await start(key, (b) => (lines = logsOf(b)));
    expect(compacting(lines)).toHaveLength(1);
    expect(lines.info.some((l) => /^Database compaction finished after \d+ ms\.$/.test(l))).toBe(true);
    expect(lines.error).toEqual([]);
    expect(scrubPending(owed.db)).toBe(false);
    expect(await statusPending(owed.app)).toBe(false);
    await stop(owed);

    const clean = await start(key, (b) => (lines = logsOf(b)));
    expect(compacting(lines)).toEqual([]);
    await stop(clean);
  });

  it("the first start with a master key compacts once, even when nothing is left to seal", async () => {
    // The previous release: no master key, and secure_delete off, so what it
    // deleted stays in the pages it freed.
    const old = await start(undefined, (b) => {
      (b.db as unknown as { $client: { pragma(p: string): unknown } }).$client.pragma("secure_delete = OFF");
    });
    const needles: Record<string, string> = {};
    const ids: string[] = [];
    for (let i = 0; i < 40; i++) {
      const hookSecret = secret("hook");
      const res = await post(old.app, "/api/v1/alert-channels", {
        kind: "webhook",
        label: `hook ${i}`,
        config: { url: `https://hooks.example.com/services/${randomBytes(12).toString("hex")}`, secret: hookSecret },
      });
      expect(res.statusCode).toBe(201);
      ids.push((res.json() as { id: string }).id);
      needles[`channel secret ${i}`] = hookSecret;
    }
    for (const id of ids) {
      expect((await old.app.inject({ method: "DELETE", url: `/api/v1/alert-channels/${id}` })).statusCode).toBe(200);
    }
    await stop(old);
    // The premise: the deleted secrets are still in the file.
    expect(foundOnDisk(needles).length).toBeGreaterThan(0);

    const key = masterKey();
    let lines = { info: [] as string[], error: [] as string[] };
    const keyed = await start(key, (b) => (lines = logsOf(b)));
    // Nothing was left to seal, and the file was compacted all the same.
    expect(sealedAuditRows(keyed.db)).toEqual([]);
    expect(compacting(lines)).toHaveLength(1);
    expect(lines.error).toEqual([]);
    expect(scrubPending(keyed.db)).toBe(false);
    expect(await statusPending(keyed.app)).toBe(false);
    await stop(keyed);
    expect(foundOnDisk(needles)).toEqual([]);

    const again = await start(key, (b) => (lines = logsOf(b)));
    expect(compacting(lines)).toEqual([]);
    expect(scrubPending(again.db)).toBe(false);
    await stop(again);
  });

  it("the marker is set with the first data key, in one transaction, and not by a later start", async () => {
    const db = createDb(":memory:");
    dbs.push(db);
    migrate(db);
    const key = masterKey();
    initSealing(db, { F0_MASTER_KEY: key }, new Date());
    expect(scrubPending(db)).toBe(true);
    expect(scrubIfPending(db, { info: () => {}, error: () => {} })).toBe("done");
    initSealing(db, { F0_MASTER_KEY: key }, new Date());
    expect(scrubPending(db)).toBe(false);

    // A marker that cannot be written leaves no data key behind either.
    const broken = createDb(":memory:");
    dbs.push(broken);
    migrate(broken);
    broken.run(sql`DROP TABLE pipeline_state`);
    expect(() => initSealing(broken, { F0_MASTER_KEY: key }, new Date())).toThrow();
    expect(broken.all(sql`SELECT id FROM data_keys`)).toEqual([]);
  });

  it("a failed scrub keeps the marker, logs one error, and the server still starts; the next start retries", async () => {
    const plain = await start();
    await createSecrets(plain.app);
    await stop(plain);

    // The scrub fails as it would on a full disk: VACUUM throws on the server's connection.
    const key = masterKey();
    let lines = { info: [] as string[], error: [] as string[] };
    const failed = await start(key, (b) => {
      lines = logsOf(b);
      const client = (b.db as unknown as { $client: Database.Database }).$client;
      const exec = client.exec.bind(client);
      vi.spyOn(client, "exec").mockImplementation((source: string) => {
        if (source === "VACUUM") throw new Error("database or disk is full");
        return exec(source);
      });
    });
    expect(compacting(lines)).toHaveLength(1);
    expect(lines.error).toHaveLength(1);
    expect(lines.error[0]).toBe(
      "Compacting the database after sealing failed (database or disk is full): old plaintext may remain " +
        "in the database file. It will be retried at the next start.",
    );
    expect(scrubPending(failed.db)).toBe(true);
    expect(await statusPending(failed.app)).toBe(true);
    // Started: it serves requests.
    expect((await failed.app.inject({ method: "GET", url: "/api/v1/alert-channels" })).statusCode).toBe(200);
    await stop(failed);

    const retried = await start(key, (b) => (lines = logsOf(b)));
    expect(compacting(lines)).toHaveLength(1);
    expect(lines.error).toEqual([]);
    expect(scrubPending(retried.db)).toBe(false);
    expect(await statusPending(retried.app)).toBe(false);
  });

  it("a scrub whose checkpoint a reader blocks (an f0-backup) is finished by the worker's next run once the reader is gone", async () => {
    const key = masterKey();
    // Owed from the first data key, as at the first start with a master key.
    const seed = createDb(dbPath);
    migrate(seed);
    initSealing(seed, { F0_MASTER_KEY: key }, new Date());
    (seed as unknown as { $client: Database.Database }).$client.close();

    // f0-backup's read transaction, held for the whole copy.
    const backup = new Database(dbPath, { readonly: true });
    backup.exec("BEGIN");
    backup.prepare("SELECT count(*) FROM sqlite_schema").get();

    let lines = { info: [] as string[], error: [] as string[] };
    const built = await start(key, (b) => (lines = logsOf(b)));
    expect(compacting(lines)).toHaveLength(1);
    expect(lines.error).toEqual([
      "Compacting the database after sealing did not finish (the WAL checkpoint was blocked by another reader, " +
        "such as an f0-backup in progress): old plaintext may remain in the database file until it does. " +
        "The checkpoint is retried every minute, and the next start compacts again.",
    ]);
    expect(scrubPending(built.db)).toBe(true);
    expect(await statusPending(built.app)).toBe(true);

    // While the backup lasts, the worker's run tries and leaves it owed.
    const job = "scrub checkpoint retry";
    expect(built.scheduler.run(Date.now())).toContain(job);
    expect(scrubPending(built.db)).toBe(true);

    backup.exec("COMMIT");
    backup.close();
    // Due a minute after its last run, and then it finishes.
    expect(built.scheduler.run(Date.now() + 1_000)).not.toContain(job);
    expect(built.scheduler.run(Date.now() + SCRUB_RETRY_MS)).toContain(job);
    expect(scrubPending(built.db)).toBe(false);
    expect(await statusPending(built.app)).toBe(false);
    expect(lines.info).toContain("Compacting the database after sealing finished: its WAL checkpoint, blocked before, succeeded.");
  });

  it("the worker only finishes a checkpoint: a value replaced after the compaction owes a whole new one", async () => {
    const db = createDb(dbPath);
    dbs.push(db);
    migrate(db);
    initSealing(db, { F0_MASTER_KEY: masterKey() }, new Date());
    const log = { info: () => {}, error: () => {} };
    const reader = new Database(dbPath, { readonly: true });
    reader.exec("BEGIN");
    reader.prepare("SELECT count(*) FROM sqlite_schema").get();
    // Compacted, its checkpoint blocked.
    expect(scrubIfPending(db, log)).toBe("failed");
    expect(finishOwedScrub(db, log)).toBe("busy");
    // A later sealing batch replaces a value: the compaction did not see it.
    db.transaction((tx) => markScrubPending(tx, new Date()));
    reader.exec("COMMIT");
    reader.close();
    expect(finishOwedScrub(db, log)).toBe("none");
    expect(scrubPending(db)).toBe(true);
    // A failed VACUUM leaves nothing for the worker either.
    const client = (db as unknown as { $client: Database.Database }).$client;
    const exec = client.exec.bind(client);
    const full = vi.spyOn(client, "exec").mockImplementation((source: string) => {
      if (source === "VACUUM") throw new Error("database or disk is full");
      return exec(source);
    });
    expect(scrubIfPending(db, log)).toBe("failed");
    expect(finishOwedScrub(db, log)).toBe("none");
    full.mockRestore();
    // The next whole compaction clears it.
    expect(scrubIfPending(db, log)).toBe("done");
    expect(scrubPending(db)).toBe(false);
    expect(finishOwedScrub(db, log)).toBe("none");
  });

  it("the marker is set in the transaction of the batch that sealed", async () => {
    const db = createDb(":memory:");
    dbs.push(db);
    migrate(db);
    const sealer = initSealing(db, { F0_MASTER_KEY: masterKey() }, new Date());
    // The first data key owes one scrub of its own; done, nothing is owed.
    expect(scrubIfPending(db, { info: () => {}, error: () => {} })).toBe("done");
    await sealAllPlaintext(db, sealer, SEALED_COLUMNS, new Date(), () => {});
    expect(scrubPending(db)).toBe(false); // nothing sealed, nothing owed
    db.insert(releaseKeys).values({ id: "rkey_a", label: "a", publicKey: "x", privateKey: "plain", createdAt: new Date().toISOString() }).run();
    const keyColumn = SEALED_COLUMNS.find((c) => c.name === "release_keys.private_key")!;
    const throwing: SealedColumn = { name: "throwing", sealBatch() { throw new Error("boom"); } };
    await expect(sealAllPlaintext(db, sealer, [keyColumn, throwing], new Date())).rejects.toThrow("boom");
    // The key's batch committed, and with it the marker.
    expect(scrubPending(db)).toBe(true);
    expect(db.select().from(pipelineState).all().map((r) => r.key)).toContain(SCRUB_PENDING_KEY);
  });
});

describe("the delivery worker", () => {
  /** A database with a release key and a webhook channel with one pending delivery, written without a key. */
  async function pendingDelivery(): Promise<void> {
    const plain = await start();
    const s = await createSecrets(plain.app);
    enqueueTo(plain.db, [s.channels.webhook]);
    await stop(plain);
  }
  const build = (key: string) => {
    const built = withEnv(START_VARS, { F0_MASTER_KEY: key }, () => buildServer({ dbPath, senders }));
    servers.push(built.app);
    return built;
  };

  it("does not start when the sealing pass fails, and nothing is sent", async () => {
    await pendingDelivery();
    const raw = new Database(dbPath);
    raw.exec("CREATE TRIGGER refuse_seal BEFORE UPDATE OF private_key ON release_keys BEGIN SELECT RAISE(ABORT, 'refused by test'); END");
    raw.close();

    const built = build(masterKey());
    const started = vi.spyOn(built.worker, "start");
    const failure = await startServer(built, { port: 0, host: "127.0.0.1" }).then(
      () => null,
      (err: unknown) => err as Error & { cause?: Error },
    );
    expect(failure?.cause?.message).toBe("refused by test");
    await new Promise((r) => setTimeout(r, 300));
    expect(started).not.toHaveBeenCalled();
    expect(sent).toEqual([]);
  });

  it("starts only once sealing has finished", async () => {
    await pendingDelivery();
    const built = build(masterKey());
    let sealedWhenStarted: boolean | null = null;
    const start = built.worker.start.bind(built.worker);
    vi.spyOn(built.worker, "start").mockImplementation(() => {
      sealedWhenStarted = built.db.select().from(releaseKeys).all().every((k) => k.privateKey.startsWith(SEALED_PREFIX));
      start();
    });
    await startServer(built, { port: 0, host: "127.0.0.1" });
    expect(sealedWhenStarted).toBe(true);
    for (let i = 0; i < 50 && sent.length === 0; i++) await new Promise((r) => setTimeout(r, 50));
    expect(sent.map((x) => x.kind)).toEqual(["webhook"]);
  });
});

describe("breadcrumb passwords", () => {
  const crumb = (n: number): NewBreadcrumb => ({
    agentId: "agt_a",
    hostname: "ws01",
    platform: "unix",
    kind: "credentials_note",
    path: `/home/alice/notes/hosts${n}.txt`,
    tokenId: `reftoken${n}`,
    targetAgentId: "agt_b",
    targetTokenId: "targettokenb",
    targetKind: "ssh",
    targetHost: "srv02",
    targetPort: 22,
    targetShare: null,
    username: `svc_sync${n}`,
    domain: null,
    seed: randomBytes(16).toString("hex"),
  });
  // The store does not export its table: the stored value is read through SQL.
  const stored = (db: Db, id: string) =>
    ((db as unknown as { $client: Database.Database }).$client.prepare("SELECT password FROM breadcrumbs WHERE id = ?").get(id) as {
      password: string;
    }).password;

  it("are sealed at rest: stored sealed under a master key, and sealed by the first start with one", async () => {
    expect(SEALED_COLUMNS.map((c) => c.name)).toContain("breadcrumbs.password");
    expect(SEALED_COLUMNS.map((c) => c.name)).toContain("breadcrumbs.content");

    const plain = await start();
    const P1 = secret("crumb");
    const a = insertBreadcrumb(plain.db, plain.sealer, loadBreadcrumbKey(plain.db, null, new Date()), crumb(1), new Date(), () => P1);
    expect(stored(plain.db, a.id)).toBe(P1);
    await stop(plain);

    const key = masterKey();
    const keyed = await start(key);
    expect(stored(keyed.db, a.id).startsWith(SEALED_PREFIX)).toBe(true);
    expect(breadcrumbPassword(keyed.db, keyed.sealer, a.id)).toBe(P1);
    expect(sealedAuditRows(keyed.db)[0]?.detail).toMatchObject({ "breadcrumbs.password": 1 });

    const P2 = secret("crumb");
    const bk = loadBreadcrumbKey(keyed.db, Buffer.from(key, "base64"), new Date());
    const b = insertBreadcrumb(keyed.db, keyed.sealer, bk, crumb(2), new Date(), () => P2);
    expect(stored(keyed.db, b.id).startsWith(SEALED_PREFIX)).toBe(true);
    expect(stored(keyed.db, b.id)).not.toContain(P2);
    expect(breadcrumbPassword(keyed.db, keyed.sealer, b.id)).toBe(P2);
    await stop(keyed);
    expect(foundOnDisk({ first: P1, second: P2 })).toEqual([]);
  });

  it("their rendered files are sealed at rest too, and sealed by the first start with a key", async () => {
    expect(SEALED_COLUMNS.map((c) => c.name)).toContain("breadcrumbs.content");
    const storedFile = (db: Db, id: string) =>
      ((db as unknown as { $client: Database.Database }).$client.prepare("SELECT content FROM breadcrumbs WHERE id = ?").get(id) as {
        content: string;
      }).content;
    const plain = await start();
    const P1 = secret("crumb");
    const file = (p: string) => ({ version: 1, render: () => `host srv02\nuser svc_sync1\npass ${p}\n` });
    const a = insertBreadcrumb(plain.db, plain.sealer, loadBreadcrumbKey(plain.db, null, new Date()), crumb(1), new Date(), () => P1, file(P1));
    expect(storedFile(plain.db, a.id)).toContain(P1);
    await stop(plain);

    const keyed = await start(masterKey());
    expect(storedFile(keyed.db, a.id).startsWith(SEALED_PREFIX)).toBe(true);
    expect(storedFile(keyed.db, a.id)).not.toContain(P1);
    expect(breadcrumbFilesForAgent(keyed.db, keyed.sealer, "agt_a", ["pending"]).find((f) => f.row.id === a.id)?.file).toContain(P1);
    expect(sealedAuditRows(keyed.db)[0]?.detail).toMatchObject({ "breadcrumbs.password": 1, "breadcrumbs.content": 1 });
    await stop(keyed);
    expect(foundOnDisk({ first: P1 })).toEqual([]);
  });
});
