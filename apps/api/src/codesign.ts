import { execFile, execFileSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir, homedir } from "node:os";
import path from "node:path";
import { X509Certificate } from "node:crypto";
import { eq } from "drizzle-orm";
import type { Db } from "./db/index.js";
import { codeSigningCerts } from "./db/schema.js";
import { newId } from "./ids.js";
import { aadFor, type Sealer } from "./sealing.js";

/**
 * The environment a child process gets: this process's, without any
 * variable whose name starts with `F0_` (the master keys, the admin token,
 * the internal and enrollment secrets). None of the children needs one:
 * `which`, `openssl`, `osslsigncode`, `rcodesign`, and `make release` with
 * the Go toolchain read no `F0_` variable.
 */
export function childEnv(base: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  return Object.fromEntries(Object.entries(base).filter(([name]) => !name.startsWith("F0_")));
}

/**
 * Resolve a signing tool binary: env override, then PATH, then the
 * user's cargo bin (where `cargo install apple-codesign` lands).
 */
function resolveTool(name: string): string {
  const envOverride = process.env[`F0_${name.toUpperCase()}`];
  const candidates = [
    ...(envOverride ? [envOverride] : []),
    name,
    path.join(homedir(), ".cargo", "bin", name),
  ];
  for (const c of candidates) {
    if (c.includes("/") && existsSync(c)) return c;
    if (!c.includes("/")) {
      // PATH lookup via the shell's which (cheap, startup-time only).
      try {
        const out = execFileSync("which", [c], {
          encoding: "utf8",
          env: childEnv(),
          stdio: ["ignore", "pipe", "ignore"],
        }).trim();
        if (out) return out;
      } catch {
        /* not on PATH */
      }
    }
  }
  throw new Error(
    `${name} not found — install it (rcodesign: cargo install apple-codesign) or set F0_${name.toUpperCase()}`,
  );
}

/**
 * Authenticode code signing of agent binaries.
 *
 * Distinct from release-manifest signing (release-signing.ts, Ed25519):
 * that layer protects the agent's self-update channel. THIS layer signs
 * the Windows binary itself so endpoints where the org's certificate is
 * already trusted (GPO/MDM Trusted Root + Publishers) don't raise
 * SmartScreen / ASR publisher blocks. Certificates are org-local
 * (self-signed or uploaded) — no public CA required in that model.
 *
 * Tooling is shelled out (openssl for cert handling, osslsigncode for
 * signing) via execFile with argument arrays — never a shell — and all
 * path inputs are either validated by regex or taken from the DB/env.
 */

interface RunOpts {
  /** The child's environment before childEnv() filters it; defaults to process.env. */
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
}

/** Run `cmd` with `args` (no shell) and an environment without `F0_` variables; resolves to stdout. */
function run(cmd: string, args: string[], opts: RunOpts = {}): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(
      cmd,
      args,
      {
        encoding: "utf8",
        maxBuffer: 16 * 1024 * 1024,
        env: childEnv(opts.env),
        ...(opts.timeoutMs ? { timeout: opts.timeoutMs } : {}),
      },
      (err, stdout, stderr) => {
        if (!err) return resolve(stdout);
        const last = stderr.trim().split("\n").pop();
        reject(new Error(last ? `${cmd}: ${last}` : String(err)));
      },
    );
  });
}

/** Shell-out wrapper shared with release-build (execFile, arg arrays). */
export { run as runTool };

/** mkdtemp (owner-only) + cleanup on every exit path for sensitive intermediate files. */
async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(path.join(tmpdir(), "f0-codesign-"));
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export interface CertView {
  id: string;
  label: string;
  subject: string;
  issuer: string;
  notAfter: string;
  createdAt: string;
}

type CertRow = typeof codeSigningCerts.$inferSelect;

const certAad = (id: string, column: "pfx" | "passphrase") => aadFor("code_signing_certs", column, id);

/**
 * Write the passphrase to `pass.txt` in `dir` (owner-only from creation, no
 * trailing newline) and return its path. Tools read it from there
 * (`-passin file:`, `-passout file:`, `-readpass`), so it never appears on a
 * command line.
 */
function writePassFile(dir: string, passphrase: string): string {
  const file = path.join(dir, "pass.txt");
  writeFileSync(file, passphrase, { mode: 0o600, flag: "wx" });
  return file;
}

/** The certificate's bundle and passphrase, opened. Throws SealError when either does not open. */
function openCert(sealer: Sealer, cert: CertRow): { pfx: Buffer; passphrase: string } {
  return {
    pfx: Buffer.from(sealer.open(cert.pfx, certAad(cert.id, "pfx")), "base64"),
    passphrase: sealer.open(cert.passphrase, certAad(cert.id, "passphrase")),
  };
}

function toView(row: CertRow): CertView {
  const { id, label, subject, issuer, notAfter, createdAt } = row;
  return { id, label, subject, issuer, notAfter, createdAt };
}

export function listCodeSignCerts(db: Db): CertView[] {
  return db.select().from(codeSigningCerts).all().map(toView);
}

export function deleteCodeSignCert(db: Db, id: string): boolean {
  return db.delete(codeSigningCerts).where(eq(codeSigningCerts.id, id)).run()
    .changes > 0;
}

/** Store a certificate with its bundle and passphrase sealed. */
function insertCert(
  db: Db,
  sealer: Sealer,
  input: { label: string; subject: string; issuer: string; notAfter: string; pfx: Buffer; passphrase: string },
): CertView {
  const id = newId("cert");
  db.insert(codeSigningCerts)
    .values({
      id,
      createdAt: new Date().toISOString(),
      ...input,
      pfx: sealer.seal(input.pfx.toString("base64"), certAad(id, "pfx")),
      passphrase: sealer.seal(input.passphrase, certAad(id, "passphrase")),
    })
    .run();
  return toView(db.select().from(codeSigningCerts).where(eq(codeSigningCerts.id, id)).get()!);
}

/** Generate an org-local self-signed code-signing certificate (RSA-2048). */
export async function generateCodeSignCert(
  db: Db,
  sealer: Sealer,
  opts: { label: string; commonName: string; passphrase: string },
): Promise<CertView> {
  return withTempDir(async (dir) => {
    const keyPem = path.join(dir, "key.pem");
    const certPem = path.join(dir, "cert.pem");
    const p12 = path.join(dir, "cert.p12");
    const passFile = writePassFile(dir, opts.passphrase);
    await run("openssl", [
      "req", "-x509", "-newkey", "rsa:2048",
      "-keyout", keyPem, "-out", certPem,
      "-days", "1825", "-nodes",
      "-subj", `/CN=${opts.commonName}`,
    ]);
    await run("openssl", [
      "pkcs12", "-export",
      "-out", p12, "-inkey", keyPem, "-in", certPem,
      "-passout", `file:${passFile}`,
    ]);
    const x509 = new X509Certificate(readFileSync(certPem, "utf8"));
    return insertCert(db, sealer, {
      label: opts.label,
      subject: x509.subject.replaceAll("\n", ", "),
      issuer: x509.issuer.replaceAll("\n", ", "),
      notAfter: x509.validTo,
      pfx: readFileSync(p12),
      passphrase: opts.passphrase,
    });
  });
}

/** Store an operator-supplied .p12/.pfx (validated + metadata extracted). */
export async function storeUploadedCodeSignCert(
  db: Db,
  sealer: Sealer,
  opts: { label: string; pfx: Buffer; passphrase: string },
): Promise<CertView> {
  return withTempDir(async (dir) => {
    const p12 = path.join(dir, "upload.p12");
    writeFileSync(p12, opts.pfx, { mode: 0o600 });
    const passFile = writePassFile(dir, opts.passphrase);
    // Extracts the client cert; fails cleanly on a bad passphrase/bundle.
    const pem = await run("openssl", [
      "pkcs12", "-in", p12, "-clcerts", "-nokeys",
      "-passin", `file:${passFile}`,
    ]);
    const x509 = new X509Certificate(pem);
    return insertCert(db, sealer, {
      label: opts.label,
      subject: x509.subject.replaceAll("\n", ", "),
      issuer: x509.issuer.replaceAll("\n", ", "),
      notAfter: x509.validTo,
      pfx: opts.pfx,
      passphrase: opts.passphrase,
    });
  });
}

export const WINDOWS_EXE_RE = /^f0-deception-agent-[a-z0-9.-]+\.exe$/;
export const MACHO_RE = /^f0-deception-agent-darwin-(amd64|arm64)$/;

/** Authenticode-sign `target` in `releaseDir` in place. Throws SealError when the cert does not open. */
export async function signWindowsExe(
  sealer: Sealer,
  cert: CertRow,
  releaseDir: string,
  target: string,
): Promise<void> {
  const exePath = path.join(releaseDir, target);
  const { pfx, passphrase } = openCert(sealer, cert);
  await withTempDir(async (dir) => {
    const p12 = path.join(dir, "cert.p12");
    writeFileSync(p12, pfx, { mode: 0o600 });
    const passFile = writePassFile(dir, passphrase);
    // osslsigncode verify chains against the system trust store; an
    // org-local (self-signed) cert must be passed as its own CA.
    const certPem = await run("openssl", [
      "pkcs12", "-in", p12, "-clcerts", "-nokeys",
      "-passin", `file:${passFile}`,
    ]);
    const caPath = path.join(dir, "ca.pem");
    writeFileSync(caPath, certPem, { mode: 0o600 });
    const signedPath = path.join(dir, target);
    copyFileSync(exePath, signedPath);
    await run("osslsigncode", [
      "sign",
      "-pkcs12", p12,
      "-readpass", passFile,
      "-n", "f0_hpot Agent",
      "-i", "https://github.com/f0rt1ka/f0_deception",
      "-in", signedPath,
      "-out", `${signedPath}.signed`,
    ]);
    await run("osslsigncode", ["verify", "-CAfile", caPath, `${signedPath}.signed`]);
    // copyFileSync, not rename: the release dir may be on another fs (EXDEV).
    copyFileSync(`${signedPath}.signed`, exePath);
  });
}

/** rcodesign-sign the Mach-O `target` in `releaseDir` in place. Throws SealError when the cert does not open. */
export async function signMachO(
  sealer: Sealer,
  cert: CertRow,
  releaseDir: string,
  target: string,
  rcodesign: string,
): Promise<void> {
  const binPath = path.join(releaseDir, target);
  const { pfx, passphrase } = openCert(sealer, cert);
  await withTempDir(async (dir) => {
    const p12 = path.join(dir, "cert.p12");
    writeFileSync(p12, pfx, { mode: 0o600 });
    const passFile = writePassFile(dir, passphrase);
    // rcodesign wants PEM cert chain + key (not a p12 bundle).
    const certPem = await run("openssl", [
      "pkcs12", "-in", p12, "-clcerts", "-nokeys",
      "-passin", `file:${passFile}`,
    ]);
    const keyPem = await run("openssl", [
      "pkcs12", "-in", p12, "-nocerts", "-nodes",
      "-passin", `file:${passFile}`,
    ]);
    const certPath = path.join(dir, "cert.pem");
    const keyPath = path.join(dir, "key.pem");
    writeFileSync(certPath, certPem, { mode: 0o600 });
    writeFileSync(keyPath, keyPem, { mode: 0o600 });
    const signedPath = path.join(dir, target);
    copyFileSync(binPath, signedPath);
    await run(rcodesign, [
      "sign",
      "--pem-file", keyPath,
      "--pem-file", certPath,
      signedPath,
      `${signedPath}.signed`,
    ]);
    await run(rcodesign, ["verify", `${signedPath}.signed`]);
    copyFileSync(`${signedPath}.signed`, binPath);
  });
}

export interface SignReport {
  signed: string[];
  skipped: string[];
}

/**
 * Sign every signable release binary in-place with a stored cert:
 * Windows .exe via osslsigncode (Authenticode), darwin Mach-O via
 * rcodesign. Linux binaries are skipped (no OS-level signing — the
 * Ed25519 release manifest covers them).
 */
export async function signReleaseBinaries(
  db: Db,
  sealer: Sealer,
  certId: string,
  releaseDir: string,
): Promise<SignReport> {
  const cert = db
    .select()
    .from(codeSigningCerts)
    .where(eq(codeSigningCerts.id, certId))
    .get();
  if (!cert) throw new Error("unknown certId");

  const report: SignReport = { signed: [], skipped: [] };
  // rcodesign is optional: without it, darwin binaries skip (not fail).
  let rcodesign: string | null = null;
  try {
    rcodesign = resolveTool("rcodesign");
  } catch {
    rcodesign = null;
  }
  for (const name of readdirSync(releaseDir).sort()) {
    if (WINDOWS_EXE_RE.test(name)) {
      await signWindowsExe(sealer, cert, releaseDir, name);
      report.signed.push(name);
    } else if (MACHO_RE.test(name)) {
      if (rcodesign) {
        await signMachO(sealer, cert, releaseDir, name, rcodesign);
        report.signed.push(name);
      } else {
        report.skipped.push(name);
      }
    } else if (name.startsWith("f0-deception-agent-")) {
      report.skipped.push(name);
    }
  }
  if (report.signed.length === 0 && report.skipped.length === 0) {
    throw new Error("no release binaries found in the release dir");
  }
  return report;
}
