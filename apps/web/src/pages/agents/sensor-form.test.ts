// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// A sensor save refused because a decoy file names a cloud token a
// breadcrumb holds (409 cloud_token_in_use) is shown at that file's token.

import { describe, expect, it } from "vitest";
import { ApiError } from "../../api.js";
import {
  SENSOR_FIELDS,
  fieldsFor,
  kindOffer,
  loadedTokens,
  placeRefusal,
  placedSaveRefusal,
  rowIssue,
  sensorSummary,
  winlogCapNote,
  winlogCanAdd,
  winlogRefusal,
  winlogSelectAll,
  winlogAccountRows,
  FILE_TOKENS,
  rowKey,
  searchesOfRows,
  type SensorRowState,
} from "./sensor-form.js";
import { TOKEN_LIST_TYPES_MAX, type TokenListRow } from "@f0/deception-shared";
import { FILE_TOKEN_TYPES } from "@/lib/token-types";
import { WINLOG_MAX_ACCOUNTS } from "@f0/deception-shared";
import { WINLOG_NO_TOKENS, WINLOG_ONE_PER_AGENT, WINLOG_WINDOWS_ONLY, winlogTooMany } from "@/lib/directory";

const row: SensorRowState = {
  kind: "smb",
  enabled: true,
  port: "",
  path: "",
  label: "",
  token_id: "",
  persona: "",
  domain: "",
  hostname: "",
  banner: "",
  stored: {},
  tokens: [],
  share: "files",
  files: [
    { name: "notes.txt", text: "x" },
    { name: "plan.docx", token_id: "abcdefabcdef" },
  ],
  advanced: false,
};

describe("a sensor save's refusals", () => {
  it("a 409 cloud_token_in_use is placed like a 400, at the file's token", () => {
    const message =
      'sensor "smb" file "plan.docx": a breadcrumb already carries the key of cloud token abcdefabcdef (planted now, or at some time before): a key is planted in one place only; make a new cloud token for this file';
    const err = new ApiError(409, message, "cloud_token_in_use");
    expect(placedSaveRefusal(err)).toBe(true);
    expect(placeRefusal(err.detail, [row])).toEqual({ row: 0, field: "file.1.token", message });
  });

  it("a port clash and a port that is no port are placed at the sensor's port", () => {
    const ssh: SensorRowState = { ...row, kind: "ssh", share: "", files: [] };
    const clash = "sensors.1 and sensors.0 of group web tier both listen on port 2222";
    expect(placeRefusal(clash, [ssh, ssh])).toEqual({ row: 1, field: "port", message: clash });
    const invalid = "sensors.0.config.port: a port is a whole number from 1 to 65535 (or leave it out for the sensor's default)";
    expect(placeRefusal(invalid, [ssh])).toEqual({ row: 0, field: "port", message: invalid });
    // A row with no port field: said with the form, not at a field.
    expect(placeRefusal("sensors.0 and sensors.1 both listen on port 1", [{ ...row, kind: "file_watch" }])).toEqual({
      row: null,
      field: null,
      message: "sensors.0 and sensors.1 both listen on port 1",
    });
  });

  it("other answers are not placed: a 409 of another code, a 500, a plain error", () => {
    expect(placedSaveRefusal(new ApiError(409, "x", "agent_too_old"))).toBe(false);
    expect(placedSaveRefusal(new ApiError(500, "x", "internal"))).toBe(false);
    expect(placedSaveRefusal(new Error("x"))).toBe(false);
    expect(placedSaveRefusal(new ApiError(400, "x", "Bad Request"))).toBe(true);
    expect(placedSaveRefusal(new ApiError(409, "x", "breadcrumb_path"))).toBe(true);
  });
});

describe("a winlog sensor's form", () => {
  const winlog = (over: Partial<SensorRowState> = {}): SensorRowState => ({ ...row, kind: "winlog", share: "", files: [], tokens: ["abcdefabcdef"], ...over });

  it("shows the account list and no port, share or banner", () => {
    expect(SENSOR_FIELDS.winlog).toEqual(["tokens"]);
    expect(fieldsFor("winlog")).toEqual(["tokens"]);
  });

  it("is offered for a Windows agent only, with the reason otherwise", () => {
    expect(kindOffer("winlog", "windows/amd64")).toEqual({ offered: true, reason: null });
    expect(kindOffer("winlog", "linux/amd64")).toEqual({ offered: false, reason: WINLOG_WINDOWS_ONLY });
    expect(kindOffer("ssh", "linux/amd64").offered).toBe(true);
  });

  it("blocks an enabled winlog on a non-Windows agent, with no account, or as a second one; not a disabled one", () => {
    expect(rowIssue(winlog(), "windows/amd64")).toBeNull();
    expect(rowIssue(winlog(), "linux/amd64")).toEqual({ field: "kind", message: WINLOG_WINDOWS_ONLY });
    expect(rowIssue(winlog({ tokens: [] }), "windows/amd64")).toEqual({ field: "tokens", message: WINLOG_NO_TOKENS });
    const two = [winlog(), winlog({ tokens: ["bcdefabcdefa"] })];
    expect(rowIssue(two[0]!, "windows/amd64", two)).toEqual({ field: "tokens", message: WINLOG_ONE_PER_AGENT });
    const off = [winlog(), winlog({ enabled: false })];
    expect(rowIssue(off[0]!, "windows/amd64", off)).toBeNull();
    expect(rowIssue(winlog({ enabled: false, tokens: [] }), "linux/amd64")).toBeNull();
  });

  it("places the API's three refusals at the sensor, in the API's words", () => {
    const rows = [row, winlog()];
    for (const [code, field] of [
      ["winlog_windows_only", "kind"],
      ["winlog_token_invalid", "tokens"],
      ["winlog_one_per_agent", "tokens"],
    ] as const) {
      expect(winlogRefusal(code, "the API's sentence", rows)).toEqual({ row: 1, field, message: "the API's sentence" });
    }
    expect(winlogRefusal("winlog_windows_only", "sensors.1: a winlog sensor reads", rows)?.row).toBe(1);
    expect(winlogRefusal("other", "x", rows)).toBeNull();
    expect(winlogRefusal(null, "x", rows)).toBeNull();
    expect(winlogRefusal("winlog_token_invalid", "x", [row])).toEqual({ row: null, field: null, message: "x" });
  });

  it("leaves a winlog_token_invalid about another sensor's file or own token to the general placement", () => {
    const ssh: SensorRowState = { ...row, kind: "ssh", token_id: "abcdefabcdef", share: "" };
    const rows = [row, winlog(), ssh];
    const file = 'sensor "smb" file "plan.docx": ad_account token abcdefabcdef is an account in the directory, not a file: it is listed in a winlog sensor\'s tokens';
    expect(winlogRefusal("winlog_token_invalid", file, rows)).toBeNull();
    expect(placeRefusal(file, rows)).toEqual({ row: 0, field: "file.1.token", message: file });
    const own = 'sensor "ssh" names ad_account token abcdefabcdef as its own token_id: an ad_account token is listed in a winlog sensor\'s tokens';
    expect(winlogRefusal("winlog_token_invalid", own, rows)).toBeNull();
    expect(placeRefusal(own, rows)).toEqual({ row: 2, field: "token_id", message: own });
    // The winlog sensor's own list stays on its tokens field.
    const listed = "winlog token abcdefabcdef: no such token";
    expect(winlogRefusal("winlog_token_invalid", listed, rows)).toEqual({ row: 1, field: "tokens", message: listed });
  });

  it("chooses at most WINLOG_MAX_ACCOUNTS accounts, and says why when there are more", () => {
    const ids = Array.from({ length: WINLOG_MAX_ACCOUNTS + 6 }, (_, i) => `t${i}`);
    const all = winlogSelectAll([], ids);
    expect(all).toEqual(ids.slice(0, WINLOG_MAX_ACCOUNTS));
    // Everything that fits is chosen: "select all" becomes "select none".
    expect(winlogSelectAll(all, ids)).toEqual([]);
    expect(winlogSelectAll([], ["a", "b"])).toEqual(["a", "b"]);
    expect(winlogSelectAll(["a", "b"], ["a", "b"])).toEqual([]);
    expect(winlogCanAdd(all)).toBe(false);
    expect(winlogCanAdd(all.slice(1))).toBe(true);
    expect(winlogCapNote(10, 20)).toBeNull();
    expect(winlogCapNote(10, ids.length)).toBe(
      `A winlog sensor watches at most ${WINLOG_MAX_ACCOUNTS} accounts: select all chooses the first ${WINLOG_MAX_ACCOUNTS} of the ${ids.length}.`,
    );
    expect(winlogCapNote(WINLOG_MAX_ACCOUNTS, ids.length)).toBe(
      `A winlog sensor watches at most ${WINLOG_MAX_ACCOUNTS} accounts: take one off to add another.`,
    );
    // A loaded list over the cap is blocked with the same reason.
    expect(rowIssue(winlog({ tokens: ids }), "windows/amd64")).toEqual({ field: "tokens", message: winlogTooMany(ids.length) });
  });

  it("reads the listed tokens of a config and counts them in the summary", () => {
    expect(loadedTokens(["a", 3, "b"])).toEqual(["a", "b"]);
    expect(loadedTokens(undefined)).toEqual([]);
    expect(sensorSummary({ tokens: ["a", "b"] })).toBe("2 accounts");
    expect(sensorSummary({ tokens: ["a"] })).toBe("1 account");
  });
});

describe("the decoy files' token picker", () => {
  it("asks the API for the file token types only, every one of them within the list's bound", () => {
    expect(FILE_TOKENS.status).toBe("active");
    expect([...FILE_TOKENS.type].sort()).toEqual([...FILE_TOKEN_TYPES].sort());
    expect(FILE_TOKEN_TYPES.size).toBeLessThanOrEqual(TOKEN_LIST_TYPES_MAX);
  });
});

describe("a winlog sensor's account list (winlogAccountRows)", () => {
  const account = (id: string, name: string): TokenListRow => ({
    id,
    type: "ad_account",
    memo: null,
    status: "active",
    config: { sam_account_name: name, kind: "user" },
    createdAt: "2026-12-01T00:00:00.000Z",
    hitCount: 0,
    cloud: null,
    tags: [],
    owner: null,
    placement: null,
    reviewAt: null,
    reviewDue: false,
  });
  const none = new Map<string, TokenListRow>();

  it("a read that is not whole (a search, or more than one page) keeps every chosen account, chosen first", () => {
    const read = [account("aaaaaaaaaaaa", "svc_a"), account("bbbbbbbbbbbb", "svc_b")];
    const { rows, allIds } = winlogAccountRows(read, ["cccccccccccc", "bbbbbbbbbbbb"], none, false);
    expect(rows.map((r) => [r.id, r.name, r.active])).toEqual([
      ["aaaaaaaaaaaa", "svc_a", true],
      ["bbbbbbbbbbbb", "svc_b", true],
      ["cccccccccccc", "cccccccccccc", true],
    ]);
    expect(allIds).toEqual(["cccccccccccc", "bbbbbbbbbbbb", "aaaaaaaaaaaa"]);
  });

  it("a whole read shows a chosen account it lacks as not active, and select all leaves it out", () => {
    const read = [account("aaaaaaaaaaaa", "svc_a")];
    const { rows, allIds } = winlogAccountRows(read, ["cccccccccccc"], none, true);
    expect(rows.find((r) => r.id === "cccccccccccc")).toEqual({ id: "cccccccccccc", name: "cccccccccccc", kind: "", active: false });
    expect(allIds).toEqual(["aaaaaaaaaaaa"]);
    expect(winlogSelectAll(["cccccccccccc"], allIds)).toEqual(["aaaaaaaaaaaa"]);
  });

  it("gives a chosen account outside the read the name it was seen under", () => {
    const known = new Map([["cccccccccccc", account("cccccccccccc", "svc_backup")]]);
    const { rows } = winlogAccountRows([], ["cccccccccccc"], known, false);
    expect(rows).toEqual([{ id: "cccccccccccc", name: "svc_backup", kind: "user", active: true }]);
    // Not read at all yet (loading): the chosen ones, by what is known.
    expect(winlogAccountRows(null, ["cccccccccccc"], known, false).rows).toHaveLength(1);
  });

  it("select all never drops a chosen account for the cap: the chosen ones come first", () => {
    const chosen = Array.from({ length: 60 }, (_, i) => `c${String(i).padStart(11, "0")}`);
    const read = Array.from({ length: 50 }, (_, i) => account(`r${String(i).padStart(11, "0")}`, `svc_${i}`));
    const { allIds } = winlogAccountRows(read, chosen, none, false);
    expect(allIds).toHaveLength(110);
    const all = winlogSelectAll(chosen, allIds);
    expect(all).toHaveLength(WINLOG_MAX_ACCOUNTS);
    expect(chosen.every((c) => all.includes(c))).toBe(true);
  });
});

describe("a sensor row's key (rowKey)", () => {
  it("follows the row through its edits and tells two rows apart, so each files block keeps its own search", () => {
    const one: SensorRowState = { ...row, stored: {} };
    const two: SensorRowState = { ...row, stored: {} };
    expect(rowKey(one)).not.toBe(rowKey(two));
    // An edit spreads the row: the same row, the same key.
    expect(rowKey({ ...one, share: "other" })).toBe(rowKey(one));
    // A row removed before it: still its key.
    const after = [one, two].filter((r) => r !== one);
    expect(rowKey(after[0]!)).toBe(rowKey(two));
  });

  it("a removed row's files search is dropped with it; the rest keep theirs, and nothing removed keeps the same map", () => {
    const one: SensorRowState = { ...row, stored: {} };
    const two: SensorRowState = { ...row, stored: {} };
    const searches: ReadonlyMap<string, string> = new Map([
      [rowKey(one), "payroll"],
      [rowKey(two), "vpn"],
    ]);
    expect(searchesOfRows(searches, [one, { ...two, share: "other" }])).toBe(searches);
    const left = searchesOfRows(searches, [two]);
    expect([...left]).toEqual([[rowKey(two), "vpn"]]);
    expect([...searchesOfRows(searches, [])]).toEqual([]);
  });
});
