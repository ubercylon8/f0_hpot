// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { closeSync, constants, chmodSync, lstatSync, mkdirSync, openSync, unlinkSync } from "node:fs";
import path from "node:path";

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
