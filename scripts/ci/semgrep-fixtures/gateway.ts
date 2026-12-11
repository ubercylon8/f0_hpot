/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fixture for the gateway rules in .semgrep.yml, run by scripts/ci/semgrep-test.sh
 * through `semgrep --test`. Not compiled; not part of any package.
 */

// ruleid: gateway-no-dangerous-import
import { spawn } from "node:child_process";
// ruleid: gateway-no-dangerous-import
import fs from "fs";
// ruleid: gateway-no-dangerous-import
import * as fsp from "node:fs/promises";
// ruleid: gateway-no-dangerous-import
const vm = require("vm");
// ruleid: gateway-no-dangerous-import
const worker = await import("node:worker_threads");
// ruleid: gateway-no-dangerous-import
import type { Stats } from "node:fs";
// ruleid: gateway-no-dangerous-import
export { runInNewContext } from "node:vm";

// ruleid: gateway-no-dangerous-import
import { cpus } from "node:cluster";
// ruleid: gateway-no-dangerous-import
import sqlite from "node:sqlite";
// ruleid: gateway-no-dangerous-import
import inspector from "inspector";
// ruleid: gateway-no-dangerous-import
import repl from "node:repl";
// ruleid: gateway-no-dangerous-import
import fsSub from "node:fs/";
// ruleid: gateway-no-dangerous-import
import { readFile } from "fs/promises";
// ruleid: gateway-no-dangerous-import
import upper from "NODE:FS";
// ruleid: gateway-no-dangerous-import
const viaCreateRequire = createRequire(import.meta.url)("fs");
// ruleid: gateway-no-dangerous-import, gateway-no-process-escape
const viaMain = process.mainModule.require("child_process");

// ok: gateway-no-dangerous-import
const pkg = createRequire(import.meta.url)("./package.json");
// ok: gateway-no-dangerous-import
import { createRequire } from "node:module";
// ok: gateway-no-dangerous-import
import { fileURLToPath } from "node:url";
// ok: gateway-no-dangerous-import
import { x } from "node:fsx";
// ok: gateway-no-dangerous-import
const notAModule = lookup("fsck");

// ok: gateway-no-dangerous-import
import { createServer } from "node:http";
// ok: gateway-no-dangerous-import
import net from "node:net";
// ok: gateway-no-dangerous-import
import { createSocket } from "node:dgram";
// ok: gateway-no-dangerous-import
import { randomBytes } from "node:crypto";

// ruleid: gateway-no-eval
eval("1");
// ruleid: gateway-no-eval
const f = new Function("return 1");

// ok: gateway-no-eval
const g = () => 1;
// ruleid: gateway-no-eval
const h = Function("return 1");
// ruleid: gateway-no-eval
globalThis.eval("1");
// ruleid: gateway-no-eval
(0, eval)("1");
// ruleid: gateway-no-eval
setTimeout("doIt()", 1);
// ruleid: gateway-no-eval
setInterval("doIt()", 1);

// ok: gateway-no-eval
setTimeout(() => {}, 1);
// ok: gateway-no-eval
setInterval(tick, 1000);
// ok: gateway-no-eval
const evaluate = (x: number) => x;

// ruleid: gateway-no-process-escape
process.binding("spawn_sync");
// ruleid: gateway-no-process-escape
process.dlopen(mod, "x.node");
// ruleid: gateway-no-process-escape
const m = process.mainModule;
// ruleid: gateway-no-process-escape
process._linkedBinding("x");

// ok: gateway-no-process-escape
process.on("SIGTERM", () => {});
// ok: gateway-no-process-escape
const e = process.env["F0_X"];
