// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * What goes in one heartbeat answer, within MAX_HEARTBEAT_ANSWER_BYTES.
 *
 * `base` is the size of the answer without any bytes: the sensor
 * configuration with every owed file's data left out, and no deployments.
 * `deployments` are the sizes of the pending deployments, oldest first, and
 * `owed` the sizes of the decoy file bytes the agent does not hold, in
 * sensor order. Deployments go first, while they fit with room kept for the
 * first owed file; always at least one. If that one alone takes the answer
 * over the bound, nothing else that carries bytes goes. Otherwise the first
 * owed file always goes, so a beat with any owed carries at least one, and
 * then each later one that fits. What does not go stays for a later beat.
 * The answer is over the bound only by one deployment that alone is, or by
 * the first owed file (at most 256 KiB of bytes).
 */
export function packAnswer(
  base: number,
  deployments: readonly number[],
  owed: readonly number[],
  bound: number,
): { deployments: number; owed: number[] } {
  const reserve = owed[0] ?? 0;
  let used = base;
  let taken = 0;
  for (const size of deployments) {
    if (taken > 0 && used + size + reserve > bound) break;
    used += size;
    taken++;
  }
  if (used > bound) return { deployments: taken, owed: [] };
  const picked: number[] = [];
  owed.forEach((size, i) => {
    if (i === 0 || used + size <= bound) {
      picked.push(i);
      used += size;
    }
  });
  return { deployments: taken, owed: picked };
}

/** The bytes `"data":"…"` adds to a delivered file: the base64 and its key. */
export const dataFieldSize = (base64Length: number): number => base64Length + ',"data":""'.length;

/** The bytes a deployment adds to the answer's list: its JSON and a comma. */
export const deploymentSize = (meta: Record<string, unknown>, payloadLength: number): number =>
  Buffer.byteLength(JSON.stringify({ ...meta, payload: "" })) + payloadLength + 1;
