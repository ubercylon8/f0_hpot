/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { FastifyBaseLogger } from "fastify";
import type { Configuration } from "openid-client";
import type { OidcConfig } from "./config.js";

export interface ProviderIdentity {
  issuer: string;
  subject: string;
  email: string | null;
  name: string | null;
  roleClaim: unknown;
  authTime: number | null;
}

export class ProviderError extends Error {
  constructor(readonly category: "unreachable" | "rejected", cause: unknown) {
    super(category === "unreachable" ? "The identity provider is unavailable." : "The sign-in was rejected.", { cause });
  }
}

type Proof = { state: string; nonce: string; verifier: string };
export interface OidcClient {
  begin(opts: { stepUp: boolean }): Promise<Proof & { url: string }>;
  complete(callbackUrl: URL, tx: Proof): Promise<ProviderIdentity>;
}

function display(value: unknown): string | null {
  return typeof value === "string" ? value.slice(0, 256) : null;
}

export function createOidcClient(config: OidcConfig, log: FastifyBaseLogger): OidcClient {
  let cached: Promise<Configuration> | undefined;
  async function discover() {
    const oidc = await import("openid-client");
    const issuer = new URL(config.issuer);
    const authenticate = config.tokenAuthMethod === "basic" ? oidc.ClientSecretBasic : oidc.ClientSecretPost;
    const execute = [oidc.enableNonRepudiationChecks];
    if (issuer.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(issuer.hostname)) {
      execute.push(oidc.allowInsecureRequests);
    }
    return oidc.discovery(issuer, config.clientId, undefined, authenticate(config.clientSecret), {
      timeout: 10, execute,
    });
  }

  async function run<T>(operation: (server: Configuration, oidc: typeof import("openid-client")) => Promise<T>): Promise<T> {
    try {
      cached ??= discover().catch(error => {
        cached = undefined;
        throw error;
      });
      return await operation(await cached, await import("openid-client"));
    } catch (error) {
      const name = error instanceof Error && /^[A-Za-z]{1,64}$/.test(error.name) ? error.name : "Error";
      const code = error instanceof Error && "code" in error && typeof error.code === "string" &&
        /^[A-Z_0-9]{1,64}$/.test(error.code) ? error.code : undefined;
      log.warn({ name, code }, "OIDC request failed");
      throw new ProviderError(!cached || name === "TimeoutError" || name === "TypeError" ? "unreachable" : "rejected", error);
    }
  }

  return {
    begin({ stepUp }) {
      return run(async (server, oidc) => {
        const verifier = oidc.randomPKCECodeVerifier();
        const state = oidc.randomState();
        const nonce = oidc.randomNonce();
        const url = oidc.buildAuthorizationUrl(server, {
          redirect_uri: config.redirectUri, scope: config.scopes, state, nonce,
          code_challenge: await oidc.calculatePKCECodeChallenge(verifier), code_challenge_method: "S256",
          ...(stepUp ? { prompt: "login", max_age: "0" } : {}),
        });
        return { url: url.href, state, nonce, verifier };
      });
    },
    complete(callbackUrl, tx) {
      return run(async (server, oidc) => {
        const tokens = await oidc.authorizationCodeGrant(server, callbackUrl, {
          pkceCodeVerifier: tx.verifier, expectedState: tx.state, expectedNonce: tx.nonce,
        });
        const claims = tokens.claims();
        if (!claims || typeof claims.sub !== "string" || !claims.sub || claims.iss !== config.issuer) {
          throw new Error("Invalid identity.");
        }
        return {
          issuer: claims.iss, subject: claims.sub, email: display(claims.email), name: display(claims.name),
          roleClaim: Object.hasOwn(claims, config.roleClaim) ? claims[config.roleClaim] : undefined,
          authTime: typeof claims.auth_time === "number" && Number.isFinite(claims.auth_time) ? claims.auth_time : null,
        };
      });
    },
  };
}
