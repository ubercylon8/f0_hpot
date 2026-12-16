// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { execFile, spawn } from "node:child_process";
import { isIPv4 } from "node:net";
import { promisify } from "node:util";
import { closeSync, fchmodSync, writeFileSync, constants, chmodSync, lstatSync, mkdirSync, openSync, unlinkSync } from "node:fs";
import path from "node:path";
import { readFile, stat, statfs } from "node:fs/promises";
import { composeEnvValue, missingDnsRecords, MASTER_KEY_VARS } from "./install-lib.mjs";


export async function command(cwd, program, args, signal) {
  const { stdout } = await promisify(execFile)(program, args, { cwd, signal, killSignal: "SIGKILL" });
  return stdout.trim();
}

// Stream the existing image's tar output directly into a new private host file.
// Never ask Compose to create or pull an API container to find its volume.
export async function coldArchive(dir, id, image, name, signal, created) {
  const source = await command(dir, "docker", ["inspect", "--format",
    '{{range .Mounts}}{{if eq .Destination "/data"}}{{if eq .Type "volume"}}{{.Name}}{{else}}{{.Source}}{{end}}{{end}}{{end}}', id], signal);
  if (!source || source.includes(",") || !/^sha256:[a-f0-9]{64}$/.test(image)) throw new Error("missing API data");
  const folder = path.join(dir, "backups");
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  if (!lstatSync(folder).isDirectory()) throw new Error("invalid backup directory");
  chmodSync(folder, 0o700);
  const dest = path.join(folder, name);
  signal?.throwIfAborted();
  const fd = openSync(dest, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
  try {
    created?.();
    await new Promise((resolve, reject) => {
      const child = spawn("docker", ["run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--mount", "type=" + (source.startsWith("/") ? "bind" : "volume") + ",src=" + source + ",dst=/data,readonly",
        "--entrypoint", "tar", image, "-czf", "-", "-C", "/data", "."], { signal, stdio: ["ignore", fd, "ignore"] });
      child.on("error", reject);
      child.on("close", code => code === 0 ? resolve() : reject(new Error("archive failed")));
    });
    const list = await command(dir, "tar", ["-tzf", dest], signal);
    if (!/^(\.\/)?f0_deception\.db$/m.test(list)) throw new Error("database missing");
  } catch (error) {
    unlinkSync(dest);
    throw error;
  } finally {
    closeSync(fd);
  }
}

export async function failedDnsDomains(answers, probe) {
  const domains = answers.tokenDomains ?? [answers.tokenDomain];
  const results = await Promise.all(domains.map(async tokenDomain => {
    try { return await probe({ ...answers, tokenDomain }); }
    catch { return false; }
  }));
  return domains.filter((_, index) => !results[index]);
}

export function healthProbes(answers, token) {
  const { consoleMode, consoleDomain, ip, tokenDomain } = answers;
  const base = consoleMode === "public" ? "https://" + consoleDomain : "http://127.0.0.1:8080";
  return {
    "api.status": async signal => {
      if (!token || (consoleMode === "public" && !/^[a-z0-9.-]+$/i.test(consoleDomain))) return false;
      const response = await fetch(base + "/api/v1/status", {
        headers: { authorization: "Bearer " + token }, signal, redirect: "error",
      });
      return response.ok && typeof (await response.json()).authOpenMode === "boolean";
    },
    "gateway.http": async signal => {
      const code = await command(undefined, "curl", ["-q", "-s", "--noproxy", "*", "-o", "/dev/null", "-w", "%{http_code}",
        "-H", "Host: probe." + tokenDomain, "http://" + ip + "/"], signal);
      return ["200", "404", "421"].includes(code);
    },
    ...(answers.tlsMode === "acme" ? {
      "gateway.https": async signal => {
        if (!isIPv4(ip) || !/^[a-z0-9.-]+$/i.test(tokenDomain)) return false;
        // Pin the connection to this installation while verifying the certificate against the host.
        const code = await command(undefined, "curl", ["-q", "-s", "--noproxy", "*", "-o", "/dev/null", "-w", "%{http_code}",
          "--resolve", tokenDomain + ":443:" + ip, "https://" + tokenDomain + "/"], signal);
        return ["200", "404"].includes(code);
      },
    } : {}),
    "gateway.dns": async signal => {
      const out = await command(undefined, "dig", ["+norecurse", "+noall", "+comments", "+answer", "A",
        "probe." + tokenDomain, "@" + ip], signal);
      return /flags: [^;]*\baa\b/.test(out) && out.split("\n").some(line => line.trim().split(/\s+/).at(-1) === ip);
    },
  };
}

export function doctorIo(dir, lookups, sudo = false) {
  const docker = (signal, ...args) => sudo
    ? command(dir, "sudo", ["docker", ...args], signal)
    : command(dir, "docker", args, signal);
  let status;
  return {
    read: signal => readFile(path.join(dir, ".env"), { encoding: "utf8", signal }),
    mode: async () => (await stat(path.join(dir, ".env"))).mode & 0o7777,
    disk: async () => {
      const disk = await statfs(dir);
      return disk.bavail * disk.bsize;
    },
    docker: async signal => {
      await docker(signal, "info");
      await docker(signal, "compose", "version");
      return true;
    },
    services: async (signal, refresh = false) => {
      // Doctor shares a snapshot. A launch retry needs a fresh one.
      const query = () => docker(signal, "compose", "ps", "-a", "--format", "json");
      const output = await (refresh ? query() : (status ??= query()));
      const rows = output.startsWith("[") ? JSON.parse(output) : output.split("\n").map(line => JSON.parse(line));
      const service = name => rows.find(row => row.Service === name);
      const init = service("init-perms");
      return {
        running: ["api", "gateway", "console"].every(name => service(name)?.State === "running") &&
          init?.State === "exited" && init.ExitCode === 0,
        healthy: service("api")?.Health === "healthy",
      };
    },
    probe: (id, answers, token, signal) => healthProbes(answers, token)[id](signal),
    delegation: async (answers, signal) => (await missingDnsRecords(answers, lookups(signal))).length === 0,
    discover: async (issuer, signal) => {
      const url = new URL(issuer.replace(/\/$/, "") + "/.well-known/openid-configuration");
      if (url.protocol !== "https:" && !(url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)))
        throw new Error("invalid issuer");
      const response = await fetch(url, { signal, redirect: "error" });
      if (!response.ok) throw new Error("discovery failed");
      return response.json();
    },
    recent: async signal => !!await docker(signal, "compose", "exec", "-T", "api", "find",
      "/data/backups", "-maxdepth", "1", "-type", "f", "-name", "*.db", "-mtime", "-7", "-print", "-quit"),
  };
}

export async function retryUntil(probe, {
  deadlineMs, everyMs = 3000, now = Date.now,
  sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
}) {
  const end = now() + deadlineMs;
  do {
    const remaining = end - now();
    if (remaining <= 0) break;
    const signal = AbortSignal.timeout(Math.min(10_000, remaining));
    try {
      if (await Promise.race([
        probe(signal),
        new Promise(resolve => signal.addEventListener("abort", () => resolve(false), { once: true })),
      ])) return true;
    } catch { /* A service can be unreachable while it starts. */ }
    const delay = Math.min(everyMs, end - now());
    if (delay > 0) await sleep(delay);
  } while (now() < end);
  return false;
}

export function secretsOf(envText) {
  const names = new Set(MASTER_KEY_VARS);
  for (const [, name] of envText.matchAll(/^\s*(?:export\s+)?(\w+_(?:TOKEN|SECRET|PASSWORD|KEY|KEY_OLD))\s*=/gm))
    names.add(name);
  const secrets = new Map();
  for (const name of names) {
    const value = composeEnvValue(envText, name);
    if (value?.length >= 8) secrets.set(name, value);
  }
  return secrets;
}

function credentials(secrets) {
  return [...secrets].filter(([, value]) => value.length >= 8).sort((a, b) => b[1].length - a[1].length);
}

export function redactLine(line, secrets) {
  for (const [name, value] of credentials(secrets))
    line = line.replaceAll(value, () => "[redacted:" + name + "]");
  return line;
}

// Hold only a partial line. For a very long line, keep enough overlap to
// recognize a credential even when it straddles two reads.
async function copyLog(stream, fd, secrets) {
  const entries = credentials(secrets);
  const width = entries[0]?.[1].length ?? 1;
  let tail = "";
  for await (const chunk of stream.setEncoding("utf8")) {
    tail += chunk;
    const end = tail.lastIndexOf("\n") + 1;
    if (end) {
      writeFileSync(fd, redactLine(tail.slice(0, end), entries));
      tail = tail.slice(end);
    }
    if (tail.length > 65536 + width) {
      let cut = tail.length - width;
      // Move the split before any match crossing it.
      for (const [, value] of entries) {
        const start = tail.lastIndexOf(value, cut);
        if (start >= 0 && start + value.length > cut) cut = start;
      }
      if (cut > 0 && /[\uD800-\uDBFF]/.test(tail[cut - 1])) cut--;
      writeFileSync(fd, redactLine(tail.slice(0, cut), entries));
      tail = tail.slice(cut);
    }
  }
  if (tail) writeFileSync(fd, redactLine(tail, entries) + "\n");
}

export async function runLogged(cwd, program, args, { label, logPath, secrets }) {
  let fd, child;
  let code = 1;
  try {
    fd = openSync(logPath, constants.O_WRONLY | constants.O_CREAT | constants.O_APPEND | constants.O_NOFOLLOW, 0o600);
    fchmodSync(fd, 0o600);
    writeFileSync(fd, new Date().toISOString() + " " + label + "\n");
    child = spawn(program, args, { cwd, shell: false, stdio: ["ignore", "pipe", "pipe"] });
    const done = new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("close", status => resolve(status ?? 1));
    });
    [code] = await Promise.all([done, copyLog(child.stdout, fd, secrets), copyLog(child.stderr, fd, secrets)]);
  } catch {
    child?.stdout.destroy();
    child?.stderr.destroy();
    child?.kill();
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
  if (code !== 0) throw new Error(label + " failed (exit " + code + ")");
}

export function startupLines(logs) {
  const conflict = "Set only one of F0_OIDC_CLIENT_SECRET and F0_OIDC_CLIENT_SECRET_FILE";
  const lines = [];
  let hidden = 0;
  for (const line of logs.split(/\r?\n/).filter(Boolean)) {
    const name = line.match(/^(F0_[A-Z0-9_]+) /)?.[1];
    if (name) lines.push(name + " configuration rejected");
    else if (line === conflict) lines.push(line);
    else hidden++;
  }
  lines.push(hidden + " other log lines hidden");
  return lines;
}
