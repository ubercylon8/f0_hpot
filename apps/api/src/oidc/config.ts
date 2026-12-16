/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { readFileSync } from "node:fs";
import { roleSchema, type Role } from "@f0/deception-shared";
import { StartupError } from "../startup-error.js";

export interface OidcConfig {
  issuer: string;            // as written, validated
  clientId: string;
  clientSecret: string;
  tokenAuthMethod: "basic" | "post";
  scopes: string;            // space-separated, includes "openid"
  roleClaim: string;
  roleMap: ReadonlyMap<string, Role>;  // provider value -> role
  providerName: string;      // <= 64 characters
  consoleUrl: string;        // an origin, no trailing slash
  redirectUri: string;       // `${consoleUrl}/api/v1/auth/oidc/callback`
}
export interface ConsoleSettings {
  oidc: OidcConfig | null;
  keySignIn: boolean;        // may an access key open a console session
  achillesUrl: string | null;
}

export function parseRoleMap(text: string): ReadonlyMap<string, Role> {
  const map = new Map<string, Role>();
  for (const pair of text.split(",")) {
    const split = pair.indexOf("=");
    const role = roleSchema.safeParse(pair.slice(0, split).trim());
    const value = pair.slice(split + 1).trim();
    if (split < 1 || !role.success || !value || value.length > 256) {
      throw new Error("expected role=value pairs with values of 1 to 256 characters");
    }
    if (map.has(value) && map.get(value) !== role.data) {
      throw new Error("one provider value cannot name two roles");
    }
    map.set(value, role.data);
  }
  return map;
}

export function roleFor(claim: unknown, map: ReadonlyMap<string, Role>): Role | null {
  const matches = new Set<Role>();
  for (const value of Array.isArray(claim) ? claim.slice(0, 256) : [claim]) {
    if (typeof value !== "string" || value.length > 256) continue;
    const role = map.get(value);
    if (role) matches.add(role);
  }
  const order: Role[] = ["admin", "operator", "analyst", "viewer"];
  return order.find(role => matches.has(role)) ?? null;
}

function validUrl(value: string, kind: "issuer" | "console" | "achilles"): URL | null {
  try {
    if (!/^https?:\/\//i.test(value) || /[?#\\\s]/.test(value)) return null;
    const url = new URL(value);
    if (url.username || url.password) return null;
    if (url.protocol !== "https:" &&
        (kind === "achilles" || !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))) return null;
    if (kind !== "issuer" && url.pathname !== "/") return null;
    if (kind === "issuer" && url.hostname === "login.microsoftonline.com") {
      const tenant = decodeURIComponent(url.pathname.split("/")[1] ?? "").toLowerCase();
      if (!tenant || ["common", "organizations", "consumers", "v2.0"].includes(tenant)) return null;
    }
    return url;
  } catch {
    return null;
  }
}

export function validConsoleOrigin(value: string): string | undefined {
  return validUrl(value, "console")?.origin;
}

export function loadConsoleSettings(
  env: NodeJS.ProcessEnv,
  readFile: (path: string) => string = path => readFileSync(path, "utf8"),
): ConsoleSettings {
  const problems: string[] = [];
  const issuer = env.F0_OIDC_ISSUER;
  const consoleUrl = validConsoleOrigin(env.F0_CONSOLE_URL ?? "");
  if ((issuer || env.F0_CONSOLE_URL) && !consoleUrl) {
    problems.push("F0_CONSOLE_URL must be an HTTPS origin (HTTP allowed on loopback)");
  }
  const achillesUrl = validUrl(env.F0_ACHILLES_URL ?? "", "achilles")?.origin ?? null;
  if (env.F0_ACHILLES_URL && !achillesUrl) problems.push("F0_ACHILLES_URL must be an HTTPS origin");
  // Compose passes an empty string for unset optional settings.
  const policy = env.F0_CONSOLE_KEY_SIGN_IN || (issuer ? "off" : "on");
  if (policy !== "on" && policy !== "off") problems.push("F0_CONSOLE_KEY_SIGN_IN must be on or off");

  let oidc: OidcConfig | null = null;
  if (issuer) {
    if (!validUrl(issuer, "issuer")) problems.push("F0_OIDC_ISSUER must be a valid tenant-specific issuer URL");
    if (env.F0_OPEN_MODE === "1") problems.push("F0_OPEN_MODE cannot be enabled with F0_OIDC_ISSUER");
    const clientId = env.F0_OIDC_CLIENT_ID?.trim();
    if (!clientId) problems.push("F0_OIDC_CLIENT_ID is required");
    let clientSecret = env.F0_OIDC_CLIENT_SECRET;
    const file = env.F0_OIDC_CLIENT_SECRET_FILE;
    if (file && clientSecret) {
      problems.push("Set only one of F0_OIDC_CLIENT_SECRET and F0_OIDC_CLIENT_SECRET_FILE");
    } else if (file) {
      try {
        clientSecret = readFile(file).trim();
      } catch {
        clientSecret = undefined;
      }
      if (!clientSecret) problems.push("F0_OIDC_CLIENT_SECRET_FILE must be readable and nonempty");
    } else if (!clientSecret?.trim()) {
      problems.push("F0_OIDC_CLIENT_SECRET or F0_OIDC_CLIENT_SECRET_FILE is required");
    }
    const tokenAuthMethod = env.F0_OIDC_TOKEN_AUTH_METHOD || "basic";
    if (tokenAuthMethod !== "basic" && tokenAuthMethod !== "post") {
      problems.push("F0_OIDC_TOKEN_AUTH_METHOD must be basic or post");
    }
    const scopes = (env.F0_OIDC_SCOPES || "openid profile email").trim().split(/\s+/);
    if (!scopes.includes("openid")) problems.push("F0_OIDC_SCOPES must include openid");
    const roleClaim = (env.F0_OIDC_ROLE_CLAIM || "roles").trim();
    if (!roleClaim) problems.push("F0_OIDC_ROLE_CLAIM must name a claim");
    let roleMap: ReadonlyMap<string, Role> | undefined;
    try {
      roleMap = parseRoleMap(env.F0_OIDC_ROLE_MAP ?? "");
    } catch (err) {
      problems.push("F0_OIDC_ROLE_MAP " + (err as Error).message);
    }
    const providerName = env.F0_OIDC_PROVIDER_NAME || "your organization";
    if (providerName.length > 64) problems.push("F0_OIDC_PROVIDER_NAME exceeds 64 characters");
    if (consoleUrl && clientId && clientSecret && roleMap &&
        (tokenAuthMethod === "basic" || tokenAuthMethod === "post")) {
      oidc = {
        issuer, clientId, clientSecret, tokenAuthMethod, scopes: scopes.join(" "),
        roleClaim, roleMap, providerName, consoleUrl,
        redirectUri: consoleUrl + "/api/v1/auth/oidc/callback",
      };
    }
  }
  if (problems.length) throw new StartupError(problems.join("\n"));
  return { oidc, keySignIn: policy === "on", achillesUrl };
}
