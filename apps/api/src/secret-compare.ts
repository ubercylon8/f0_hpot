/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createHash, timingSafeEqual } from "node:crypto";

/**
 * Constant-time comparisons. This file is the only place in apps/api that
 * calls `timingSafeEqual` (a test enforces it), so every secret comparison
 * goes through one of the two functions below.
 */

const sha256 = (value: string): Buffer => createHash("sha256").update(value, "utf8").digest();

/**
 * A presented secret against a stored one. Both sides are hashed first, so
 * the comparison always runs over 32 bytes: the stored secret's length is
 * not leaked and unequal lengths never throw. An empty side never matches.
 */
export function secretEquals(presented: string, stored: string): boolean {
  if (presented.length === 0 || stored.length === 0) return false;
  return timingSafeEqual(sha256(presented), sha256(stored));
}

const HEX = /^(?:[0-9a-f]{2})+$/i;

/**
 * Two hex digests (e.g. a stored SHA-256 against the hash of a presented
 * key). Anything that is not non-empty, even-length hex never matches —
 * a failed decode must not turn into two equal empty buffers.
 */
export function hashEquals(a: string, b: string): boolean {
  if (!HEX.test(a) || !HEX.test(b) || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}
