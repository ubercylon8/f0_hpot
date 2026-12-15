/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { discard, postToReceiver, quotedReply } from "./http.js";
import {
  alertAttack,
  alertBreadcrumb,
  breadcrumbLine,
  cloudLine,
  cloudSummary,
  ecsThreat,
  oneLine,
  rendering,
  reportingAgent,
  sourceText,
  summaryLine,
  techniqueIds,
} from "./render.js";
import { SendError, type AlertSender } from "./types.js";

interface ElasticConfig {
  url: string; // e.g. https://elastic.internal:9200
  index?: string;
  username?: string;
  password?: string;
}

/** Elasticsearch channel: indexes each alert as a document. */
export const elasticsearchSender: AlertSender = {
  async send(config, alert) {
    const cfg = config as unknown as ElasticConfig;
    if (typeof cfg.url !== "string" || !/^https?:\/\//.test(cfg.url)) {
      throw new SendError("elasticsearch config requires an http(s) url");
    }
    const index = typeof cfg.index === "string" && cfg.index ? cfg.index : "f0_deception";
    const pair = cfg.username && cfg.password ? `${cfg.username}:${cfg.password}` : undefined;
    const basic = pair !== undefined ? Buffer.from(pair).toString("base64") : undefined;
    const auth = basic !== undefined ? `Basic ${basic}` : undefined;
    // What a reply quoted in last_error must not hold: the Basic value and
    // the password. The user name is not a secret: a reply may name it.
    const credentials = {
      secrets: [basic, cfg.password].filter((c): c is string => typeof c === "string"),
    };

    const reporter = reportingAgent(alert);
    const crumb = alertBreadcrumb(alert);
    const cloud = alert.kind === "incident" ? cloudSummary(alert) : null;
    const attack = alertAttack(alert);
    const threat = ecsThreat(alert);
    const body = rendering(() =>
      JSON.stringify({
        "@timestamp": alert.seenAt,
        token_id: alert.tokenId,
        token_type: alert.tokenType,
        severity: alert.severity,
        incident_id: alert.incidentId,
        source_ip: alert.event.sourceIp,
        event: alert.event,
        kind: alert.kind,
        alert_id: alert.alertId,
        ...(alert.digest ? { digest: alert.digest } : {}),
        ...(alert.system ? { system: alert.system } : {}),
        ...(reporter ? { agent_id: reporter.id, agent_hostname: reporter.hostname } : {}),
        ...(crumb ? { breadcrumb: crumb, message: breadcrumbLine(alert) } : {}),
        ...(cloud !== null ? { cloud_summary: cloud } : {}),
        // The techniques as stored, and as ECS reads them.
        ...(attack !== null ? { attack } : {}),
        ...(threat !== null ? { threat } : {}),
      }),
    );
    const res = await postToReceiver("elasticsearch", `${cfg.url}/${index}/_doc`, {
      headers: {
        "content-type": "application/json",
        ...(auth ? { authorization: auth } : {}),
      },
      body,
    });
    if (!res.ok) {
      // The reply is quoted for the console (last_error) only; channel
      // health and system alerts say the failure's class.
      throw new SendError(`elasticsearch responded ${res.status}: ${await quotedReply(res, cfg.url, credentials)}`, res.status);
    }
    await discard(res);
  },
};

interface LokiConfig {
  url: string; // e.g. https://loki.internal:3100
  labels?: Record<string, string>;
  tenant_id?: string;
}

/**
 * One value of the incident line's `key=value` pairs: one line, and no
 * space, `=` or `"`, so a value cannot add a field.
 */
function lokiValue(v: unknown): string {
  return oneLine(v).replace(/[\s="]/g, "_");
}

/** Grafana Loki channel: pushes a log line per alert via /loki/api/v1/push. */
export const lokiSender: AlertSender = {
  async send(config, alert) {
    const cfg = config as unknown as LokiConfig;
    if (typeof cfg.url !== "string" || !/^https?:\/\//.test(cfg.url)) {
      throw new SendError("loki config requires an http(s) url");
    }
    const reporter = reportingAgent(alert);
    const crumb = alertBreadcrumb(alert);
    const cloud = cloudLine(alert);
    const techniques = techniqueIds(alert);
    const body = rendering(() => {
      const said =
        summaryLine(alert) ??
        `canary_triggered token=${alert.tokenId} type=${alert.tokenType} ` +
          `severity=${alert.severity} source=${lokiValue(sourceText(alert) ?? "not_stated")} ` +
          `incident=${alert.incidentId}` +
          (reporter ? ` agent=${lokiValue(reporter.hostname)} agent_id=${lokiValue(reporter.id)}` : "") +
          (crumb ? ` breadcrumb=${lokiValue(crumb.id)} breadcrumb_match=${lokiValue(crumb.match)}; ${breadcrumbLine(alert)}` : "") +
          (cloud ? `; ${cloud}` : "");
      // Last, so it ends the line: ids only (attackTechniqueIdSchema), no space in them.
      const line = said + (techniques !== null ? ` techniques=${techniques}` : "");
      return JSON.stringify({
        streams: [
          {
            stream: { app: "f0_deception", severity: alert.severity, ...(cfg.labels ?? {}) },
            values: [[String(Date.now() * 1e6), line]],
          },
        ],
      });
    });
    const res = await postToReceiver("loki", `${cfg.url.replace(/\/$/, "")}/loki/api/v1/push`, {
      headers: {
        "content-type": "application/json",
        ...(cfg.tenant_id ? { "x-scope-orgid": cfg.tenant_id } : {}),
      },
      body,
    });
    if (!res.ok) {
      throw new SendError(`loki responded ${res.status}: ${await quotedReply(res, cfg.url)}`, res.status);
    }
    await discard(res);
  },
};
