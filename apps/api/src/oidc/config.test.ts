/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import { StartupError } from "../auth.js";
import { loadConsoleSettings, parseRoleMap, roleFor } from "./config.js";

const env = {
  F0_OIDC_ISSUER: "https://example.com/tenant",
  F0_OIDC_CLIENT_ID: "console",
  F0_OIDC_CLIENT_SECRET: "test-only",
  F0_OIDC_ROLE_MAP: "viewer=read",
  F0_CONSOLE_URL: "https://console.example.com/",
};

describe("console settings", () => {
  it("ignores provider settings without an issuer", () => {
    expect(loadConsoleSettings({ F0_OIDC_ISSUER: "", F0_OIDC_SCOPES: "bad" }))
      .toEqual({ oidc: null, keySignIn: true, achillesUrl: null });
    expect(loadConsoleSettings({ F0_CONSOLE_KEY_SIGN_IN: "off" }).keySignIn).toBe(false);
  });

  it("applies provider defaults", () => {
    expect(loadConsoleSettings(env)).toEqual({
      oidc: {
        issuer: env.F0_OIDC_ISSUER, clientId: "console", clientSecret: env.F0_OIDC_CLIENT_SECRET,
        tokenAuthMethod: "basic", scopes: "openid profile email", roleClaim: "roles",
        roleMap: new Map([["read", "viewer"]]), providerName: "your organization",
        consoleUrl: "https://console.example.com",
        redirectUri: "https://console.example.com/api/v1/auth/oidc/callback",
      },
      keySignIn: false, achillesUrl: null,
    });
  });

  it("reads the secret file and honours overrides", () => {
    const settings = loadConsoleSettings({
      ...env, F0_OIDC_CLIENT_SECRET: undefined, F0_OIDC_CLIENT_SECRET_FILE: "fixture",
      F0_OIDC_TOKEN_AUTH_METHOD: "post", F0_OIDC_SCOPES: "openid", F0_OIDC_ROLE_CLAIM: "groups",
      F0_OIDC_PROVIDER_NAME: "x".repeat(64), F0_CONSOLE_KEY_SIGN_IN: "on",
      F0_ACHILLES_URL: "https://example.com/",
    }, path => " " + path + "\n");
    expect(settings).toMatchObject({
      oidc: { clientSecret: "fixture", tokenAuthMethod: "post", scopes: "openid",
        roleClaim: "groups", providerName: "x".repeat(64) },
      keySignIn: true, achillesUrl: "https://example.com",
    });
  });

  it.each(["localhost", "127.0.0.1", "[::1]"])("allows loopback HTTP on %s", host => {
    const origin = "http://" + host + ":8080";
    expect(loadConsoleSettings({ ...env, F0_OIDC_ISSUER: origin, F0_CONSOLE_URL: origin }).oidc)
      .toMatchObject({ issuer: origin, consoleUrl: origin });
  });

  it.each([
    ["F0_OIDC_CLIENT_ID", ""], ["F0_OIDC_CLIENT_SECRET", ""], ["F0_OIDC_CLIENT_SECRET_FILE", "file"],
    ["F0_OIDC_TOKEN_AUTH_METHOD", "none"], ["F0_OIDC_SCOPES", "notopenid profile"],
    ["F0_OIDC_ROLE_CLAIM", " "], ["F0_OIDC_ROLE_MAP", ""], ["F0_OIDC_ROLE_MAP", "invalid"],
    ["F0_OIDC_PROVIDER_NAME", "p".repeat(65)], ["F0_CONSOLE_KEY_SIGN_IN", "true"],
    ["F0_CONSOLE_URL", ""], ["F0_ACHILLES_URL", "http://localhost"], ["F0_OPEN_MODE", "1"],
  ])("reports invalid %s", (key, value) => {
    expect(() => loadConsoleSettings({ ...env, [key]: value })).toThrow(key);
  });

  for (const key of ["F0_OIDC_ISSUER", "F0_CONSOLE_URL", "F0_ACHILLES_URL"]) {
    it.each(["bad", "http://example.com", "https://a@example.com", "https://example.com?q",
      "https://example.com#x", ...(key === "F0_OIDC_ISSUER" ? [] : ["https://example.com/path"])])
    ("refuses %s for " + key, value => {
      expect(() => loadConsoleSettings({ ...env, [key]: value })).toThrow(key);
    });
  }

  it("requires a specific Entra tenant", () => {
    const load = (tenant: string) => loadConsoleSettings({
      ...env, F0_OIDC_ISSUER: "https://login.microsoftonline.com/" + tenant + "/v2.0",
    });
    for (const tenant of ["common", "organizations", "consumers", "COMMON", ""]) {
      expect(() => load(tenant)).toThrow("F0_OIDC_ISSUER");
    }
    expect(load("00000000-0000-0000-0000-000000000001").oidc).toBeTruthy();
  });

  it("reports problems together without disclosing secrets or file errors", () => {
    const load = () => loadConsoleSettings({
      ...env, F0_OIDC_CLIENT_ID: "", F0_OIDC_ROLE_MAP: "", F0_OIDC_CLIENT_SECRET: undefined,
      F0_OIDC_CLIENT_SECRET_FILE: "file",
    }, () => { throw new Error(env.F0_OIDC_CLIENT_SECRET); });
    expect(load).toThrow(StartupError);
    for (const key of ["F0_OIDC_CLIENT_ID", "F0_OIDC_ROLE_MAP", "F0_OIDC_CLIENT_SECRET_FILE"]) {
      expect(load).toThrow(key);
    }
    expect(load).not.toThrow(env.F0_OIDC_CLIENT_SECRET);
  });
});

describe("role mapping", () => {
  it.each(["", "root=a", "admin", "admin= ", "viewer=x,admin=x", "admin=" + "x".repeat(257)])
  ("refuses invalid mapping %s", text => expect(() => parseRoleMap(text)).toThrow());

  it("splits once, trims values, allows repeated roles and applies precedence", () => {
    const map = parseRoleMap("admin=a,admin= b=c ,operator=o,analyst=n,viewer=v");
    expect(roleFor("b=c", map)).toBe("admin");
    expect(roleFor(["v", "n", "o", "a"], map)).toBe("admin");
    expect(roleFor(["v", "n", "o"], map)).toBe("operator");
    expect(roleFor(["v", "n"], map)).toBe("analyst");
    expect(roleFor([null, "v"], map)).toBe("viewer");
  });

  it("examines only the first 256 entries and skips nonstrings and long values", () => {
    const long = "x".repeat(257);
    const map = new Map([["a", "admin"], [long, "admin"]] as const);
    for (const claim of [undefined, 1, {}, ["unknown"], long, [long], [...Array(256).fill("x"), ...Array(9744).fill("a")]]) {
      expect(roleFor(claim, map)).toBeNull();
    }
    expect(roleFor([...Array(255).fill("x"), "a"], map)).toBe("admin");
  });
});

it("uses the configured sign-in defaults for empty Compose substitutions", () => {
  expect(loadConsoleSettings({ F0_CONSOLE_KEY_SIGN_IN: "" }).keySignIn).toBe(true);
  expect(loadConsoleSettings({ ...env, F0_CONSOLE_KEY_SIGN_IN: "", F0_OIDC_TOKEN_AUTH_METHOD: "",
    F0_OIDC_PROVIDER_NAME: "", F0_OIDC_SCOPES: "", F0_OIDC_ROLE_CLAIM: "" })).toEqual(loadConsoleSettings(env));
});
