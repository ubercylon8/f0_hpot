// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// The enrol file and the package commands the Add agent dialog shows: the
// file is the agent's KEY=VALUE format (agent/enrollfile.go), taken as
// written, and the server rule is the agent's (agent/enrollserver.go).

import { describe, expect, it } from "vitest";
import {
  ENROLL_FILE_PATH,
  enrollFileProblem,
  enrollFileText,
  enrollServerProblem,
  packageCommands,
} from "./enroll.js";

// Built at run time so the file holds no token-shaped literal (gitleaks).
const TOKEN = ["f0et", "abcDEF123-_"].join("_");

describe("enrollFileText", () => {
  it("is the two lines, values as given, with no quoting", () => {
    expect(enrollFileText("https://console.example.test", TOKEN)).toBe(
      `F0_AGENT_SERVER=https://console.example.test\nF0_AGENT_ENROLL_TOKEN=${TOKEN}\n`,
    );
  });

  it("keeps an = or a / in a value, which the agent takes as written", () => {
    expect(enrollFileText("https://console.example.test:8443", "a/b+c==")).toBe(
      "F0_AGENT_SERVER=https://console.example.test:8443\nF0_AGENT_ENROLL_TOKEN=a/b+c==\n",
    );
  });

  it("names the file the deb and rpm read", () => {
    expect(ENROLL_FILE_PATH).toBe("/etc/f0-deception-agent/enroll.env");
  });
});

describe("enrollFileProblem", () => {
  it("is null for an https server and a managed token", () => {
    expect(enrollFileProblem("https://console.example.test", "f0et_abc123")).toBeNull();
  });

  it.each([
    ["a double quote", 'tok"en'],
    ["a single quote", "tok'en"],
    ["a dollar", "tok$en"],
    ["a backtick", "tok`en"],
    ["a backslash", "tok\\en"],
    ["a space", "tok en"],
    ["a tab", "tok\ten"],
    ["a non-ASCII character", "tokén"],
    ["nothing", ""],
  ])("refuses a token holding %s, as the agent's parser does", (_why, token) => {
    expect(enrollFileProblem("https://console.example.test", token)).toMatch(/^This token holds/);
  });

  it.each([
    ["a space", "https://console.example.test/a b"],
    ["a quote", 'https://console.example.test/"'],
    ["a dollar", "https://console.example.test/$x"],
    ["a non-ASCII character", "https://cönsole.example.test"],
  ])("refuses a server holding %s, which the enrol file cannot carry", (_why, server) => {
    expect(enrollFileProblem(server, "f0et_abc123")).toBe("The console's address holds a character the enrol file refuses.");
  });
});

describe("enrollServerProblem", () => {
  it.each([
    "https://console.example.test",
    "https://192.0.2.10:8443",
    "http://127.0.0.1:18443",
    "http://127.1.2.3",
    "http://localhost:5173",
    "http://[::1]:8080",
  ])("allows %s", (server) => {
    expect(enrollServerProblem(server)).toBeNull();
  });

  it.each(["http://console.example.test", "http://192.0.2.10:8080", "ftp://console.example.test", "not a url"])(
    "refuses %s, as every enrolment does",
    (server) => {
      expect(enrollServerProblem(server)).toBe(
        "This console is not reached over https: an agent enrols only over https, or over http to its own loopback address. Open the console over https to enrol another host.",
      );
    },
  );
});

describe("packageCommands", () => {
  it("installs the deb with apt and the rpm with dnf, from the file beside the command", () => {
    expect(packageCommands("linux-amd64", "https://console.example.test")).toEqual({
      kind: "linux",
      deb: "sudo apt install ./f0-deception-agent-<version>-linux-amd64.deb",
      rpm: "sudo dnf install ./f0-deception-agent-<version>-linux-amd64.rpm",
    });
    expect(packageCommands("linux-arm64", "https://console.example.test")).toEqual({
      kind: "linux",
      deb: "sudo apt install ./f0-deception-agent-<version>-linux-arm64.deb",
      rpm: "sudo dnf install ./f0-deception-agent-<version>-linux-arm64.rpm",
    });
  });

  it("runs the MSI with the server and the token file, paths quoted, and deletes the file only when msiexec succeeds (0, or 3010/1641 with a reboot)", () => {
    expect(packageCommands("windows-amd64", "https://console.example.test")).toEqual({
      kind: "windows",
      msi:
        "$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/i \"f0-deception-agent-<version>-windows-amd64.msi\" /qn " +
        "SERVER=https://console.example.test ENROLL_TOKEN_FILE=\"<path>\\enroll.env\"'; " +
        "if (0, 3010, 1641 -contains $p.ExitCode) { Remove-Item -LiteralPath '<path>\\enroll.env' } else { \"msiexec exited $($p.ExitCode)\" }",
    });
  });

  it("has no package for macOS", () => {
    expect(packageCommands("darwin-arm64", "https://console.example.test")).toEqual({ kind: "none" });
    expect(packageCommands("darwin-amd64", "https://console.example.test")).toEqual({ kind: "none" });
  });
});
