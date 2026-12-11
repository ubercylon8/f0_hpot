/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { configDefaults, defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // tsc compiles the tests into dist/ too; run the sources only, once.
    exclude: [...configDefaults.exclude, "dist/**"],
  },
});
