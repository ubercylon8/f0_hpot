// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { expect, it } from "vitest";
import { projectWatch, watchEventSchema, type WatchConfig } from "./watch.js";

const date = "2026-12-16T00:00:00.000Z";
const scope = "test-scope";
const resource = "inventory";
const records: Record<WatchConfig["source"], object> = {
  s3: { eventSource: "s3.amazonaws.com", eventName: "GetObject", recipientAccountId: scope, requestParameters: { bucketName: resource }, eventTime: date },
  entra: { directoryId: scope, signIn: { userId: resource, status: { errorCode: 0 }, createdDateTime: date } },
  saml: { directoryId: scope, signIn: { appId: resource, authenticationProtocol: "saml20", status: { errorCode: 0 }, createdDateTime: date } },
  m365: { Workload: "SharePoint", Operation: "FileAccessed", ObjectId: resource, OrganizationId: scope, CreationTime: date },
  drive: { id: { customerId: scope, applicationName: "drive", time: date }, events: [{ name: "view", parameters: [{ name: "doc_id", value: resource }] }] },
  slack: { action: "file_downloaded", entity: { file: { id: resource } }, context: { location: { id: scope } }, date_create: Date.parse(date) / 1000 },
  smb: { Computer: scope, EventID: 5140, Success: true, ShareName: "\\\\*\\Inventory", TimeCreated: date },
  mapping: { Computer: scope, Status: "OK", RemotePath: resource, LocalPath: "X:", TimeCreated: date },
};
for (const source of Object.keys(records) as WatchConfig["source"][]) {
  it(`projects only scoped ${source} metadata`, () => {
    const config = { scope, resource, source };
    const row = { ...records[source], private: "omitted" };
    const event = projectWatch("abcdefghjkmn", config, row);
    expect(watchEventSchema.parse(event)).toEqual({ detail: config, timestamp: date, kind: "audit", tokenHint: "abcdefghjkmn" });
    expect(projectWatch("abcdefghjkmn", { ...config, scope: "other" }, row)).toBeNull();
    expect(projectWatch("abcdefghjkmn", { ...config, resource: "other" }, row)).toBeNull();
    expect(projectWatch("abcdefghjkmn", config, {})).toBeNull();
  });
}
it("excludes unsuccessful object reads and disconnected drives", () => {
  expect(projectWatch("id", { scope, resource, source: "s3" }, { ...records.s3, errorCode: "AccessDenied" })).toBeNull();
  expect(projectWatch("id", { scope, resource, source: "mapping" }, { ...records.mapping, Status: "Disconnected" })).toBeNull();
});
