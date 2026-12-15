/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import path from "node:path";
import { configDefaults, defineConfig } from "vitest/config";

// Pure logic runs in Node. Component tests opt into jsdom per file.
export default defineConfig({
  resolve: {
    alias: { "@": path.resolve(__dirname, "src") },
  },
  test: {
    environment: "node",
    include: ["src/**/*.test.ts", "src/**/*.test.tsx"],
    exclude: [...configDefaults.exclude, "dist/**"],
  },
});
