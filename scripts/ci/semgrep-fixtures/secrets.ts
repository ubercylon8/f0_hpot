/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fixture for the credential rule in .semgrep.yml, run by
 * scripts/ci/semgrep-test.sh through `semgrep --test`. Not compiled; not part
 * of any package. The values are words, not credentials.
 */

// ruleid: no-hardcoded-secrets
const password = "fixture-value";
// ruleid: no-hardcoded-secrets
let secret = "fixture-value";
// ruleid: no-hardcoded-secrets
var apiKey = "fixture-value";
// ruleid: no-hardcoded-secrets
const API_KEY = "fixture-value";
// ruleid: no-hardcoded-secrets
token = "fixture-value";
// ruleid: no-hardcoded-secrets
const TOKEN = "fixture-value";

// ok: no-hardcoded-secrets
const fromEnv = process.env.F0_ADMIN_TOKEN;
// ok: no-hardcoded-secrets
const secretFromEnv = process.env.F0_INTERNAL_SECRET ?? "";
// ok: no-hardcoded-secrets
const tokenLabel = "fixture-value";
// ok: no-hardcoded-secrets
const mask = "•••";
// ok: no-hardcoded-secrets
const token = "";
