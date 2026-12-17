// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { watchConfigSchema, watchEventSchema } from "@f0/deception-shared";
import type { TokenTypeDefinition } from "./types.js";

export const auditWatch: TokenTypeDefinition = {
  id: "audit_watch", label: "Audit watch", group: "network",
  description: "Match a scoped provider audit record imported by an authenticated operator.",
  configSchema: watchConfigSchema,
  generate: () => [],
  matchTrigger(event, tokenId, context) {
    if (event.kind !== "audit" || event.tokenHint !== tokenId || !context?.watchConfig) return { matched: false };
    const row = watchEventSchema.safeParse(event);
    const watch = watchConfigSchema.safeParse(context.watchConfig);
    if (!row.success || !watch.success) return { matched: false };
    const { source, scope, resource } = row.data.detail;
    return source === watch.data.source && scope === watch.data.scope && resource === watch.data.resource
      ? { matched: true, severity: "high" } : { matched: false };
  },
};
