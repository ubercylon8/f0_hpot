import dgram from "node:dgram";
import {
  alertBreadcrumb,
  breadcrumbLine,
  cloudLine,
  oneLine,
  reportedByLine,
  reportingAgent,
  rendering,
  sourceText,
  summaryLine,
  techniqueIds,
} from "./render.js";
import type { IncidentSeverity } from "@f0/deception-shared";
import { SendError, type AlertPayload, type AlertSender } from "./types.js";

const FACILITY_USER = 1; // RFC5424 facility 1 = user-level
/** RFC 5424 severities. `high` keeps 2 so rules written for it keep their meaning. */
const SEVERITY_MAP: Record<IncidentSeverity, number> = {
  low: 6, // informational
  medium: 4, // warning
  high: 2, // critical
  critical: 1, // alert
};

/** RFC5424 PARAM-VALUE: no line breaks, and `"`, `\\` and `]` escaped. */
function sdValue(v: unknown): string {
  return oneLine(v).replace(/["\\\]]/g, (c) => `\\${c}`);
}

/**
 * Syslog channel: UDP RFC5424 messages.
 * Config: { host, port?, app_name? }
 */
export const syslogSender: AlertSender = {
  async send(config, alert) {
    const host = config["host"];
    if (typeof host !== "string") throw new SendError("syslog config requires host");
    const port = typeof config["port"] === "number" ? config["port"] : 514;
    const appName = typeof config["app_name"] === "string" ? config["app_name"] : "f0_deception";

    const pri = FACILITY_USER * 8 + (SEVERITY_MAP[alert.severity] ?? 4);
    const msgId = "canary";
    const message = rendering(() => {
      const reporter = reportingAgent(alert);
      const agent = reporter
        ? ` agent_id="${sdValue(reporter.id)}" agent_hostname="${sdValue(reporter.hostname)}"`
        : "";
      const crumb = alertBreadcrumb(alert);
      const planted = crumb
        ? ` breadcrumb_id="${sdValue(crumb.id)}" breadcrumb_match="${sdValue(crumb.match)}"` +
          ` breadcrumb_agent_id="${sdValue(crumb.plantedOn.agentId)}" breadcrumb_hostname="${sdValue(crumb.plantedOn.hostname)}"`
        : "";
      const ids = techniqueIds(alert);
      const attack = ids !== null ? ` attack_techniques="${sdValue(ids)}"` : "";
      const sd = `[f0_deception@61836 token_id="${alert.tokenId}" token_type="${alert.tokenType}" source_ip="${sdValue(sourceText(alert) ?? "-")}"${agent}${planted}${attack}]`;
      const reportedBy = reportedByLine(alert);
      const breadcrumb = breadcrumbLine(alert);
      const cloud = cloudLine(alert);
      return (
        `<${pri}>1 ${new Date().toISOString()} ${appName} - ${msgId} ${sd} ` +
        (summaryLine(alert) ??
          `Canarytoken ${alert.tokenType} (${alert.tokenId}) triggered from ${sourceText(alert) ?? "a source not stated"}` +
            (cloud ? `; ${cloud}` : "") +
            (reportedBy ? `; ${reportedBy}` : "") +
            (breadcrumb ? `; ${breadcrumb}` : ""))
      );
    });

    try {
      await sendDatagram(message, host, port);
    } catch (err) {
      // dgram's text names the host and port; the syslog config has no URL.
      throw new SendError(`syslog send failed: ${err instanceof Error ? err.message : String(err)}`, undefined, err);
    }
  },
};

/** One UDP datagram; settles after 2 s at most. */
function sendDatagram(message: string, host: string, port: number): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const sock = dgram.createSocket("udp4");
    const buf = Buffer.from(message, "utf8");
    sock.send(buf, port, host, (err) => {
      sock.close();
      if (err) reject(err);
      else resolve();
    });
    // UDP is fire-and-forget: settle after 2 s so the send never holds the channel's queue.
    setTimeout(() => {
      try {
        sock.close();
      } catch {
        /* already closed */
      }
      resolve();
    }, 2000).unref();
  });
}
