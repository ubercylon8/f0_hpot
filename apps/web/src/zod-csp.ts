/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { config } from "zod";

/*
 * Imported first by main.tsx, before anything that builds a schema. zod
 * probes for eval with `Function("")` the first time an object schema is
 * built; under the console's Content-Security-Policy (no 'unsafe-eval')
 * that probe is refused and reported as a violation on every page load.
 * Jitless mode skips the probe and parses without generated code. Only the
 * console sets it: the API keeps zod's faster path.
 */
config({ jitless: true });
