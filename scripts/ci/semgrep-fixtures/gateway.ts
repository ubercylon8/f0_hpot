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
