/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
export function startFakeProvider(opts?: { clientId: string; clientSecret: string }): Promise<{
  issuer: string;
  setUser(user: { sub: string; email?: string; name?: string; roles?: unknown; authTime?: number | null }): void;
  fail(at: "discovery" | "token" | "bad_signature" | "hang" | null): void;
  authorizeRequests: URLSearchParams[];
  close(): Promise<void>;
}>;
