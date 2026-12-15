import { constants, readdirSync, lstatSync, existsSync, unlinkSync } from "node:fs";
import { open } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { FastifyInstance } from "fastify";
import { releaseBuildSchema, releaseKeyCreateSchema, releaseSignSchema } from "@f0/deception-shared";
import type { Db } from "../db/index.js";
import {
  RELEASE_FILE_RE,
  generateReleaseKey,
  listReleaseKeys,
  signReleaseDir,
} from "../release-signing.js";
import { releaseKeys } from "../db/schema.js";
import { eq } from "drizzle-orm";
import { runTool } from "../codesign.js";
import { SECRET_UNAVAILABLE } from "../sealed-columns.js";
import { SealError, type Sealer } from "../sealing.js";
import { DEFAULT_LIMIT, EXPENSIVE_LIMIT } from "../rate-limit.js";

const MANIFEST = "release-manifest.json";

// Only directory entries supply filesystem paths. A request can select an
// existing regular entry by exact name, never supply part of the path.
function releaseEntries(dir: string) {
  if (!dir || !existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && (entry.name === MANIFEST || RELEASE_FILE_RE.test(entry.name)))
    .map(({ name }) => ({ name, full: path.join(dir, name) }));
}

type ReleaseEntry = ReturnType<typeof releaseEntries>[number];

async function openRelease(entry: ReleaseEntry) {
  // Refuse links swapped in after enumeration where the OS supports O_NOFOLLOW.
  try {
    const handle = await open(entry.full, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    try {
      if ((await handle.stat()).isFile()) return handle;
    } catch (err) {
      await handle.close();
      throw err;
    }
    await handle.close();
  } catch (err) {
    if (!["ENOENT", "ELOOP"].includes((err as NodeJS.ErrnoException).code ?? "")) throw err;
  }
  return undefined;
}

/** Agent Go module to build from (overridable for slim deployments). */
function agentSourceDir(): string {
  return (
    process.env.F0_AGENT_SOURCE_DIR ??
    fileURLToPath(new URL("../../../../agent", import.meta.url))
  );
}

function listFiles(entries: ReleaseEntry[]) {
  return entries.flatMap(({ name, full }) => {
    if (name === MANIFEST) return [];
    const stat = lstatSync(full, { throwIfNoEntry: false });
    if (!stat?.isFile()) return [];
    return [{ filename: name, size: stat.size, url: `/api/v1/agent-releases/${name}` }];
  });
}

/**
 * Agent release downloads: serves binaries + signed manifest from
 * F0_AGENT_RELEASE_DIR (populated by `make release` in agent/).
 * GET    /api/v1/agent-releases          -> list
 * GET    /api/v1/agent-releases/:file    -> download (filename-validated)
 * POST   /api/v1/agent-releases/build    -> cross-compile all platforms {version}
 * DELETE /api/v1/agent-releases/:file    -> remove a binary (or the manifest)
 *
 * Server-side manifest signing (Ed25519 keys in the release_keys table;
 * canonical bytes match the agent verifier exactly — see release-signing.ts):
 * POST /api/v1/release-keys            -> generate keypair {label}
 * GET  /api/v1/release-keys            -> list (raw embeddable public keys)
 * POST /api/v1/agent-releases/sign     -> hash dir + sign {keyId, version?}
 */
export function registerReleaseRoutes(app: FastifyInstance, db: Db, sealer: Sealer): void {
  const dir = process.env.F0_AGENT_RELEASE_DIR ?? "";

  app.post("/api/v1/agent-releases/build", { config: { permission: "releases:write", audit: "release.build", rateLimit: { max: EXPENSIVE_LIMIT } } }, async (request, reply) => {
    const parsed = releaseBuildSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    if (!dir || !existsSync(dir)) {
      return reply.badRequest("F0_AGENT_RELEASE_DIR is not set or missing");
    }
    const version = parsed.data.version;
    try {
      // OUT overrides the Makefile's default (agent/bin) so binaries land
      // directly in F0_AGENT_RELEASE_DIR.
      await runTool("make", ["-C", agentSourceDir(), "release", `OUT=${dir}`], {
        env: { ...process.env, VERSION: version }, // runTool drops the F0_ variables
        timeoutMs: 300_000,
      });
    } catch (err) {
      return reply.badRequest(err instanceof Error ? err.message : String(err));
    }
    // The manifest no longer matches the fresh binaries — drop it so it
    // can't be served stale (operator re-signs via /agent-releases/sign).
    const manifestPath = path.join(dir, MANIFEST);
    if (existsSync(manifestPath)) unlinkSync(manifestPath);
    app.log.warn(`agent release binaries rebuilt at ${version}`);
    return reply.send({ ok: true, version, files: listFiles(releaseEntries(dir)) });
  });

  app.get("/api/v1/agent-releases", { config: { permission: "read", rateLimit: { max: DEFAULT_LIMIT } } }, async () => {
    const entries = releaseEntries(dir);
    const entry = entries.find(({ name }) => name === MANIFEST);
    const handle = entry && await openRelease(entry);
    try {
      return { files: listFiles(entries), manifest: handle ? await handle.readFile("utf8") : null };
    } finally {
      await handle?.close();
    }
  });

  app.get("/api/v1/agent-releases/:file", { config: { scope: "enrollment", permission: "read", rateLimit: { max: DEFAULT_LIMIT } } }, async (request, reply) => {
    const { file } = request.params as { file: string };
    // Strict filename validation — no path traversal, known prefix only.
    if (!RELEASE_FILE_RE.test(file)) {
      return reply.badRequest("invalid filename");
    }
    const entry = releaseEntries(dir).find(({ name }) => name === file);
    if (!entry) return reply.notFound("release not found");
    const handle = await openRelease(entry);
    if (!handle) return reply.notFound("release not found");
    reply.header("content-type", "application/octet-stream");
    reply.header("content-disposition", `attachment; filename="${entry.name}"`);
    return reply.send(handle.createReadStream());
  });

  app.delete("/api/v1/agent-releases/:file", { config: { permission: "releases:write", audit: "release.delete", rateLimit: { max: DEFAULT_LIMIT } } }, async (request, reply) => {
    const { file } = request.params as { file: string };
    if (file !== MANIFEST && !RELEASE_FILE_RE.test(file)) {
      return reply.badRequest("invalid filename");
    }
    if (!dir) return reply.badRequest("F0_AGENT_RELEASE_DIR is not set");
    const entry = releaseEntries(dir).find(({ name }) => name === file);
    if (!entry) return reply.notFound("release not found");
    unlinkSync(entry.full);
    app.log.warn(`release file deleted: ${file}`);
    request.audit.target = { type: "release", id: file };
    return reply.send({ ok: true, deleted: file });
  });

  app.post("/api/v1/release-keys", { config: { permission: "releases:write", audit: "release_key.create" } }, async (request, reply) => {
    const parsed = releaseKeyCreateSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    const key = generateReleaseKey(db, sealer, parsed.data.label);
    request.audit.target = { type: "release_key", id: key.id };
    request.audit.detail = { label: key.label };
    app.log.warn(
      `release key ${key.id} ("${key.label}") generated — private key lives in the DB; protect it`,
    );
    return reply.code(201).send(key);
  });

  app.get("/api/v1/release-keys", { config: { permission: "read" } }, async () => listReleaseKeys(db));

  // Delete a signing key. Note: deployed agents embed a public key at
  // build time — deleting the key it belongs to means you can no longer
  // sign updates those agents will accept (they keep their embedded key).
  app.delete("/api/v1/release-keys/:id", { config: { permission: "releases:write", audit: "release_key.delete" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const result = db.delete(releaseKeys).where(eq(releaseKeys.id, id)).run();
    if (result.changes === 0) return reply.notFound("release key not found");
    app.log.warn(`release key ${id} deleted`);
    return reply.send({ ok: true });
  });

  app.post("/api/v1/agent-releases/sign", { config: { permission: "releases:write", audit: "release.sign", rateLimit: { max: EXPENSIVE_LIMIT } } }, async (request, reply) => {
    const parsed = releaseSignSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.badRequest(parsed.error.issues.map((i) => i.message).join("; "));
    }
    if (!dir || !existsSync(dir)) {
      return reply.badRequest("F0_AGENT_RELEASE_DIR is not set or missing");
    }
    const version =
      parsed.data.version ??
      `dev-${new Date().toISOString().slice(0, 10).replaceAll("-", "")}`;
    request.audit.detail = { keyId: parsed.data.keyId, version };
    let manifest: ReturnType<typeof signReleaseDir>;
    try {
      manifest = signReleaseDir(db, sealer, parsed.data.keyId, dir, version);
    } catch (err) {
      if (err instanceof SealError) {
        request.log.warn(err.message); // names table, column and row id, never a value
        return reply.badRequest(SECRET_UNAVAILABLE);
      }
      throw err;
    }
    if (!manifest) {
      return reply.badRequest(
        "unknown keyId, or no f0-deception-agent-* binaries in the release dir",
      );
    }
    return reply.send({ ok: true, version: manifest.version, files: Object.keys(manifest.files) });
  });
}
