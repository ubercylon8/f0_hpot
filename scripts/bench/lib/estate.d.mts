/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Types of estate.mjs, for the API's tests that build an estate in-process.
 * The modules are the API's own (its sources in a test, its build in
 * seed.mjs); they are typed loosely here so the declaration depends on no
 * package.
 */

export interface EstateSize {
  tokens: number;
  agents: number;
  incidents: number;
  networks: number;
}

export declare const SIZES: { full: EstateSize; small: EstateSize };
export declare const FIXED: { days: number; sensorsPerAgent: number; channels: number; enabledChannels: number; suppressions: number };

export declare function sizeOf(size: "full" | "small" | { scale: number }): EstateSize;

/** The API modules the estate is written through (see lib/api-modules.mjs loadApi). */
export interface EstateApi {
  schema: unknown;
  initSealing: unknown;
  backfillVault: unknown;
  splitCaptured: unknown;
  storeSecrets: unknown;
  ensureCloudDecoy: unknown;
  armCloudDecoy: unknown;
  enqueueAlert: unknown;
  incidentTechniques: unknown;
  hashAgentKey: unknown;
  backfillIncidentGroups: unknown;
  getTokenType: unknown;
  eq: unknown;
}

export interface EstateResult {
  seed: number;
  anchor: string;
  size: EstateSize;
  tokens: number;
  agents: number;
  sensors: number;
  incidents: number;
  groups: number;
  networks: number;
  channels: number;
  enabledChannels: number;
  suppressions: number;
  secrets: number;
  alerts: number;
  seconds: number;
}

export declare function buildEstate(
  db: unknown,
  api: EstateApi,
  opts: { size: "full" | "small" | { scale: number }; seed?: number; anchor: number; log?: (message: string) => void },
): EstateResult;

export declare function estateChecksum(client: unknown): { counts: Record<string, number>; checksum: string };

export declare function agentKeyFor(seed: number, i: number): string;
