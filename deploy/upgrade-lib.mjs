// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { answersFromEnv } from "./answers-lib.mjs";
import { buildEnv, guardEnv, renderCaddyfile, versionOf } from "./install-lib.mjs";

export async function runUpgrade(io) {
  const result = { ok: false, steps: [], backup: null, from: "unknown", to: "unknown" };
  let current;
  let restarted = false;
  function step(id) {
    current = { id, state: "fail", detail: id === "env" ? "nothing to upgrade here; run the installer" : id + " failed" };
    result.steps.push(current);
  }
  function pass(detail = "done") {
    current.state = "pass";
    current.detail = detail;
  }
  const compose = (...args) => io.run("compose", ...args);
  try {
    step("env");
    const text = io.read(".env");
    if (!text) throw new Error("missing configuration");
    const { answers, problems } = answersFromEnv(text);
    if (problems) {
      current.detail = problems.join("\n");
      result.failed = "env";
      return result;
    }
    guardEnv(text);
    result.from = versionOf(io.read(".installed-version")?.trim());
    pass();

    step("host");
    await io.run("info");
    await compose("version");
    pass();

    step("backup");
    const stem = "pre-upgrade-" + new Date(io.now()).toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
    const id = await compose("ps", "-aq", "api");
    if (!id) {
      result.summary = "No API container exists. Start the installed version first: docker compose up -d";
      throw new Error();
    }
    const { Image, State } = JSON.parse(await io.run("inspect", "--format",
      '{"Image":{{json .Image}},"State":{"Running":{{.State.Running}}}}', id));
    const online = State.Running && await compose("exec", "-T", "api", "sh", "-c",
      "if command -v f0-backup >/dev/null; then echo yes; else echo no; fi") === "yes";
    if (online) {
      // f0-backup verifies the new copy with SQLite integrity_check before exiting.
      await compose("exec", "-T", "api", "f0-backup", "--out", stem + ".db");
      result.backup = "/data/backups/" + stem + ".db";
    } else {
      const name = stem + ".tar.gz";
      const controller = new AbortController();
      const removeHandler = io.onInterrupt(() => controller.abort());
      try {
        if (State.Running) await compose("stop", "api");
        controller.signal.throwIfAborted();
        await io.archive(id, Image, name, controller.signal);
        result.backup = "deploy/backups/" + name;
      } finally {
        try {
          if (State.Running) {
            await compose("start", "api");
            restarted = true;
          }
        } catch {
          result.summary = "The installer could not restart the API. Check: docker compose ps api";
          throw new Error("restart failed");
        } finally {
          removeHandler();
          if (controller.signal.aborted) {
            let removed = true;
            try { await io.removeArchive(name); } catch { removed = false; }
            if (!removed) io.print("interrupted: check the API and remove the partial backup in deploy/backups/");
            else if (restarted) io.print("interrupted: the API was started again and the partial backup was removed");
            else io.print(State.Running ? "interrupted: check the API restart" : "interrupted: the API was already stopped");
            io.exit(130);
            return result;
          }
        }
      }
    }
    pass(result.backup);

    step("config");
    // No rotation, including on a damaged install. Preserve custom bindings,
    // comments and all existing values, adding only absent settings.
    const built = buildEnv(text, answers, () => { throw new Error("missing credential"); });
    const added = built.text.split(/\r?\n/).filter(line => {
      const name = line.match(/^([A-Z0-9_]+)=/)?.[1];
      return name && !new RegExp("^\\s*(?:export\\s+)?" + name + "\\s*=", "m").test(text);
    });
    const caddy = renderCaddyfile(io.read("Caddyfile.template"), answers);
    if (added.length) {
      const eol = text.includes("\r\n") ? "\r\n" : "\n";
      io.write(".env", text + (text.endsWith("\n") ? "" : eol) + added.join(eol) + eol, 0o600);
    }
    const previous = io.read("Caddyfile");
    let detail = added.length ? "added " + added.map(line => line.split("=")[0]).join(", ") : "no new variables";
    if (previous !== caddy) {
      if (previous != null) {
        io.write("Caddyfile.before-upgrade", previous, 0o644);
        detail += ", saved Caddyfile.before-upgrade";
      }
      io.write("Caddyfile", caddy, 0o644);
    }
    pass(detail);

    step("build");
    await compose("build");
    pass();
    step("start");
    await compose("up", "-d");
    pass();
    step("health");
    await io.health(answers);
    pass();
    step("record");
    result.to = versionOf(io.version?.());
    io.write(".installed-version", result.to + "\n", 0o644);
    pass();
    result.ok = true;
  } catch {
    // Exceptions from Docker, filesystem and HTTP may contain credentials.
    result.failed = current.id;
    if (["host", "backup"].includes(current.id)) {
      result.summary ??= "Nothing was changed." + (restarted ? " The API was started again." : "");
    } else if (["config", "build"].includes(current.id)) {
      result.summary = "The running containers are still the previous version. Backup: " + result.backup;
    } else if (["start", "health"].includes(current.id)) {
      result.summary = "The new containers are running but the API did not answer within 180 s. Check: docker compose logs api";
      result.restore = [
        "To go back, check out the previous version",
        "git checkout " + (result.from === "unknown" ? "<previous-version>" : result.from),
        "Restore " + result.backup + " as described in docs/OPERATIONS.md under Restore, then run",
        "node deploy/install.mjs upgrade",
      ].join("\n");
    }
  }
  return result;
}
