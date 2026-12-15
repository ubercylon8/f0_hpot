// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { incidentSeveritySchema, type IncidentSeverity } from "@f0/deception-shared";

/** Every severity, highest first: the order of each list the console shows. */
export const SEVERITIES_HIGHEST_FIRST: readonly IncidentSeverity[] = [...incidentSeveritySchema.options].reverse();

/** A channel threshold the form offers; `low` is the same as none. */
export type SeverityThreshold = Exclude<IncidentSeverity, "low">;

export const SEVERITY_THRESHOLDS: readonly SeverityThreshold[] = SEVERITIES_HIGHEST_FIRST.filter(
  (s): s is SeverityThreshold => s !== "low",
);

/** What a channel with this `minSeverity` receives, as the channel card says it. */
export function thresholdLine(min: IncidentSeverity | undefined): string {
  if (min === undefined || min === "low") return "all severities";
  if (min === SEVERITIES_HIGHEST_FIRST[0]) return `${min} only`;
  return `${min} and above`;
}
