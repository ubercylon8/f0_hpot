/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { configDefaults, defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // tsc compiles the tests into dist/ too; run the sources only, once.
    exclude: [...configDefaults.exclude, "dist/**"],
    // Most tests build a server with no credentials, which the API refuses
    // without consent to open mode. Tests of that rule delete the variable.
    env: { F0_OPEN_MODE: "1" },
    // The release test compiles five agent binaries on every core while the
    // other files run; a test that starts openssl then takes seconds on a
    // two-core runner. The default of 5 s is too close to that.
    testTimeout: 30_000,
  },
});
