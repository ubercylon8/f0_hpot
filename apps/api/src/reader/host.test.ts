// SPDX-License-Identifier: Apache-2.0
import { expect, it } from "vitest";
import { createDb, migrate } from "../db/index.js";
import { apiKeys } from "../db/schema.js";
import { sqliteOf } from "../shutdown.js";
import { applyReaderWrite } from "./host.js";

it("delayed usage updates never move a key backwards or recreate a revoked key", () => {
  const db = createDb(":memory:");
  const id = "key_reader_test";
  try {
    migrate(db);
    db.insert(apiKeys).values({ id, label: "test", keyHash: "test" }).run();
    const touch = (now: number) => applyReaderWrite(db, { kind: "key", id, now, bearer: true });
    touch(100);
    touch(300);
    touch(200);
    expect(db.select().from(apiKeys).get()?.lastUsedAt).toBe(new Date(300).toISOString());
    applyReaderWrite(db, { kind: "key", id, now: 300, bearer: false });
    expect(db.select().from(apiKeys).get()?.bearerUses).toBe(3);
    db.delete(apiKeys).run();
    touch(400);
    expect(db.select().from(apiKeys).all()).toEqual([]);
  } finally {
    sqliteOf(db).close();
  }
});
