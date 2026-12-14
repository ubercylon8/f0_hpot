// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { closeSync, constants, chmodSync, lstatSync, mkdirSync, openSync, unlinkSync } from "node:fs";
import path from "node:path";
import { readFile, stat, statfs } from "node:fs/promises";
import { dnsRecords } from "./install-lib.mjs";


export async function command(cwd, program, args, signal) {
  const { stdout } = await promisify(execFile)(program, args, { cwd, signal, killSignal: "SIGKILL" });
  return stdout.trim();
}

// Stream the existing image's tar output directly into a new private host file.
// Never ask Compose to create or pull an API container to find its volume.
export async function coldArchive(dir, id, image, name) {
  const source = await command(dir, "docker", ["inspect", "--format",
    '{{range .Mounts}}{{if eq .Destination "/data"}}{{if eq .Type "volume"}}{{.Name}}{{else}}{{.Source}}{{end}}{{end}}{{end}}', id]);
  if (!source || source.includes(",") || !/^sha256:[a-f0-9]{64}$/.test(image)) throw new Error("missing API data");
  const folder = path.join(dir, "backups");
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  if (!lstatSync(folder).isDirectory()) throw new Error("invalid backup directory");
  chmodSync(folder, 0o700);
  const dest = path.join(folder, name);
  const fd = openSync(dest, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
  try {
    await new Promise((resolve, reject) => {
      const child = spawn("docker", ["run", "--rm", "--pull=never", "--network=none", "--read-only",
        "--mount", "type=" + (source.startsWith("/") ? "bind" : "volume") + ",src=" + source + ",dst=/data,readonly",
        "--entrypoint", "tar", image, "-czf", "-", "-C", "/data", "."], { stdio: ["ignore", fd, "ignore"] });
      child.on("error", reject);
      child.on("close", code => code === 0 ? resolve() : reject(new Error("archive failed")));
    });
    const list = await command(dir, "tar", ["-tzf", dest]);
    if (!/^(\.\/)?f0_deception\.db$/m.test(list)) throw new Error("database missing");
  } catch (error) {
    unlinkSync(dest);
    throw error;
  } finally {
    closeSync(fd);
  }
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
    "gateway.dns": async signal => {
      const out = await command(undefined, "dig", ["+norecurse", "+noall", "+comments", "+answer", "A",
        "probe." + tokenDomain, "@" + ip], signal);
      return /flags: [^;]*\baa\b/.test(out) && out.split("\n").some(line => line.trim().split(/\s+/).at(-1) === ip);
    },
  };
}

export function doctorIo(dir, resolve) {
  const docker = (signal, ...args) => command(dir, "docker", args, signal);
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
    services: async signal => {
      status ??= docker(signal, "compose", "ps", "-a", "--format", "json");
      const output = await status;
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
    delegation: async (answers, signal) => {
      const records = await Promise.all(dnsRecords(answers).map(async ([type, name, value]) => {
        const data = await resolve(name, type, signal);
        return data.split("\n").some(line => line.split(/\s+/).at(-1).replace(/\.$/, "").toLowerCase() === value.toLowerCase());
      }));
      return records.every(Boolean);
    },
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
