// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { sql } from "drizzle-orm";
import { campaignRowsSchema } from "@f0/deception-shared";
import { recordAudit, SYSTEM_ACTOR } from "./audit.js";
import type { Db } from "./db/index.js";

export function campaignRows(db: Db) {
  const rows = db.all<Record<string, unknown>>(sql`
    WITH recent AS MATERIALIZED (
      SELECT p.*, (SELECT id FROM incidents WHERE token_id=p.token ORDER BY rowid DESC LIMIT 1) AS incident
      FROM campaign_placements p ORDER BY ended, rowid DESC LIMIT 1000
    )
    SELECT p.*, coalesce(t.status,'deleted') AS status,
      CASE WHEN d.note IS NOT NULL AND d.status='done' THEN 'preserved'
           ELSE coalesce(d.status,'unqueued') END AS state, d.error,
      EXISTS(SELECT 1 FROM alerts a JOIN alert_deliveries ad ON ad.alert_id=a.id
        WHERE a.incident_id=p.incident AND a.kind='incident' AND ad.status='sent') AS delivered,
      EXISTS(SELECT 1 FROM token_checks c WHERE c.token_id=p.token AND c.incident_id=p.incident
        AND c.outcome IN ('fixture','observed')) AS checked
    FROM recent p LEFT JOIN tokens t ON t.id=p.token
    LEFT JOIN agent_deployments d ON d.id=p.deployment AND d.agent_id=p.agent AND d.token_id=p.token`);
  return campaignRowsSchema.parse(rows.map(r => ({ ...r, ended: !!r["ended"], delivered: !!r["delivered"], checked: !!r["checked"] })));
}

// Keep the assignment immutable. Editing an ordinary tag or review date must
// never enroll a token in this job or change the destination of a removal.
export function endCampaigns(db: Db, at: number, tag?: string) {
  const timestamp = new Date(at);
  return db.transaction(tx => {
    const rows = tx.all<{ token: string; deployment: string | null; agent: string }>(sql`
      SELECT token, deployment, agent FROM campaign_placements WHERE ended=0
      AND ${tag ? sql`tag=${tag}` : sql`expires<=${timestamp.toISOString()}`}
      ORDER BY expires LIMIT 300`);
    for (const row of rows) {
      const paused = tx.run(sql`UPDATE tokens SET status='paused' WHERE id=${row.token} AND status='active'`).changes;
      if (paused) recordAudit(tx, { actor: SYSTEM_ACTOR, action: "token.status", outcome: "ok",
        target: { type: "token", id: row.token }, detail: { campaign: tag ? "retirement" : "expired" } }, timestamp);
      if (row.deployment) {
        const queued = tx.run(sql`UPDATE agent_deployments SET status='retiring'
          WHERE id=${row.deployment} AND token_id=${row.token} AND agent_id=${row.agent}
          AND status IN ('pending','done') AND note IS NULL AND substr(filename,1,length(id)+1)=id||'-'`).changes;
        if (queued) recordAudit(tx, { actor: SYSTEM_ACTOR, action: "agent.deployment.retire", outcome:"ok",
          target: { type:"agent", id:row.agent }, detail:{ deploymentId:row.deployment } }, timestamp);
      }
      tx.run(sql`UPDATE campaign_placements SET ended=1 WHERE token=${row.token}`);
    }
    return rows.length;
  });
}
