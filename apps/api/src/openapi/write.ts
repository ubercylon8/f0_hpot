/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { writeFileSync } from "node:fs";
import { Writable } from "node:stream";

/**
 * Writes docs/openapi.json from the route registry and the access the
 * server declares: `pnpm --filter @f0/deception-api openapi:write`. The
 * server is built in memory and never listens. Every F0_ variable is
 * cleared first (the routes and their access do not depend on any, and a
 * placeholder token or a missing key file in the caller's shell would stop
 * the build), then open mode is consented to, as the tests do.
 */
for (const name of Object.keys(process.env)) if (name.startsWith("F0_")) delete process.env[name];
process.env.F0_OPEN_MODE = "1";

// Imported once the environment is clean: nothing reads it at import time
// today, and none of it may decide what the document says.
const { buildServer } = await import("../server.js");
const { apiVersion, buildOpenApi, OPENAPI_DOC_PATH, serializeOpenApi } = await import("./build.js");
const { API_ROUTES } = await import("./registry.js");

const silent = new Writable({ write: (_chunk, _encoding, done) => done() });
const built = buildServer({ dbPath: ":memory:", logStream: silent });
await built.app.ready();
const text = serializeOpenApi(buildOpenApi(API_ROUTES, built.routes, apiVersion()));
await built.app.close();
writeFileSync(OPENAPI_DOC_PATH, text);
process.stdout.write(`wrote ${OPENAPI_DOC_PATH} (${Buffer.byteLength(text)} bytes)\n`);
