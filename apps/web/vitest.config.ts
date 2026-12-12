/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import path from "node:path";
import { configDefaults, defineConfig } from "vitest/config";

// The console's word and label functions (src/lib) are tested in Node:
// no DOM, no React rendering, and none of the build's plugins.
export default defineConfig({
  resolve: {
    alias: { "@": path.resolve(__dirname, "src") },
  },
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
    exclude: [...configDefaults.exclude, "dist/**"],
  },
});
