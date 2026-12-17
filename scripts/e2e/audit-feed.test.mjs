// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { feed } from "../audit-feed.mjs";

test("audit export strips extra fields and counts malformed, unrelated and duplicate records", async () => {
  const token = { id: "abcdefghjkmn", config: { source: "s3", resource: "inventory", scope: "account" } };
  const row = JSON.stringify({ eventTime: "2026-12-16T01:02:03Z", requestParameters: { bucketName: "inventory" },
    eventSource: "s3.amazonaws.com", eventName: "GetObject", recipientAccountId: "account", extra: "private" });
  const input = [row.slice(0, 20), row.slice(20) + "\n{}\ninvalid\n" + row];
  let calls = 0;
  assert.equal((await feed(input, token, null)).matched, 2);
  assert.deepEqual(await feed(input, token, async payload => {
    assert.ok(!JSON.stringify(payload).includes("private"));
    return { duplicate: ++calls > 1 };
  }), { matched: 2, imported: 1, duplicate: 1, ignored: 1, invalid: 1 });
  await assert.rejects(feed(["x".repeat(262145)], token, null), /too large/);
});
