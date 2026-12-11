/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fixture for the API rules in .semgrep.yml, run by scripts/ci/semgrep-test.sh
 * through `semgrep --test`. Not compiled; not part of any package.
 */

// ruleid: no-string-sql-concat
db.run("DELETE FROM tokens WHERE id = '" + id + "'");
// ruleid: no-string-sql-concat
client.exec("DROP TABLE " + name);
// ruleid: no-string-sql-concat
ctx.db.run(prefix + suffix);

// ok: no-string-sql-concat
db.run(sql`DELETE FROM tokens WHERE id = ${id}`);
// ok: no-string-sql-concat
client.exec("PRAGMA wal_checkpoint(TRUNCATE)");
// ok: no-string-sql-concat
const total = a + b;

// ruleid: no-plaintext-http-urls-in-api
const upstream = "http://api.example.com/v1/lookup";
// ruleid: no-plaintext-http-urls-in-api
await fetch("http://198.51.100.7:8443/api/v1/status");
// ruleid: no-plaintext-http-urls-in-api
const page = `http://api.example.com/v1/tokens/${id}`;

// ok: no-plaintext-http-urls-in-api
const local = "http://127.0.0.1:8443";
// ok: no-plaintext-http-urls-in-api
const alsoLocal = "http://localhost:5173/login";
// ok: no-plaintext-http-urls-in-api
const loopback6 = "http://[::1]:8443";
// ok: no-plaintext-http-urls-in-api
const bound = `http://${host}:${port}`;
// ok: no-plaintext-http-urls-in-api
const secure = "https://api.example.com/v1/lookup";
// ok: no-plaintext-http-urls-in-api
const prose = "an http:// URL is sent in cleartext";
