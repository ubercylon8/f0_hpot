// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { verify } from "./lab/verify.mjs";

const testCase = { token: "t123", type: "dns" };
const expected = { dns: true, domain: "example.test", severity: "high" };
const hit = {
  id: "one", tokenId: testCase.token, tokenType: testCase.type, severity: "high",
  event: { kind: "dns", dns: { queryName: "T123.example.test." } },
};
const sent = { channelId: "lab", status: "sent" };

test("every resolver's incident must have a delivery on the lab channel", async () => {
  const row = { ...testCase };
  const api = async path => {
    if (path.startsWith("incidents?")) return [hit, { ...hit, id: "two" }];
    if (path === "incidents/one") return { alerts: [sent] };
    assert.equal(path, "incidents/two");
    return { alerts: [{ ...sent, channelId: "other" }, { ...sent, status: "dead" }] };
  };
  await assert.rejects(verify(api, "lab", row, expected), /Email failed/);
  assert.deepEqual(row.incidents.map(i => i.email), ["sent", "dead"]);
});

test("a different token or a different DNS question cannot satisfy the check", async () => {
  for (const mismatch of [{ tokenId: "other" }, { event: { kind: "dns", dns: { queryName: "other.example.test" } } }]) {
    const api = async () => [{ ...hit, ...mismatch }];
    await assert.rejects(verify(api, "lab", { ...testCase }, expected), /Unexpected incident/);
  }
});

test("SMTP verifies both the recipient and the severity", async () => {
  const email = { ...testCase, type: "email" };
  const smtp = { ...hit, tokenType: "email", severity: "medium", event: { kind: "smtp", smtp: { to: "t123@example.test" } } };
  await assert.rejects(verify(async () => [smtp], "lab", email, { ...expected, dns: false }), /Wrong severity/);
  smtp.event.smtp.to = "someone@example.test";
  await assert.rejects(verify(async () => [smtp], "lab", email, { ...expected, dns: false }), /Unexpected incident/);
});
