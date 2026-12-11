/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { RenderError, SendError } from "./types.js";

/** Delay before retry n (1-based); the last step repeats. */
export const RETRY_STEPS_MS = [5_000, 30_000, 120_000, 600_000, 1_800_000, 3_600_000] as const;

/** Delay after `failures` failed attempts (≥ 1), jittered ±20 %. */
export function retryDelayMs(failures: number, rand: () => number = Math.random): number {
  const step = Math.min(Math.max(failures, 1), RETRY_STEPS_MS.length) - 1;
  const base = RETRY_STEPS_MS[step] ?? RETRY_STEPS_MS[5];
  return Math.round(base * (0.8 + 0.4 * rand()));
}

/**
 * Whether a failure means the endpoint is down, so later deliveries on the
 * channel wait behind it. A 4xx answer other than 408/429 is the receiver
 * rejecting this one delivery, and a `RenderError` is this one payload
 * failing to render; everything else (network error, timeout, 5xx, 408,
 * 429) blocks.
 */
export function blocksQueue(err: unknown): boolean {
  if (err instanceof RenderError) return false;
  if (!(err instanceof SendError) || err.status === undefined) return true;
  const s = err.status;
  return !(s >= 400 && s <= 499 && s !== 408 && s !== 429);
}
