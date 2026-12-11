import nodemailer from "nodemailer";
import { oneLine, reportedByLine, rendering, summaryLine } from "./render.js";
import { SendError, type AlertPayload, type AlertSender } from "./types.js";

interface EmailConfig {
  smtp_host: string;
  smtp_port?: number;
  smtp_user?: string;
  smtp_pass?: string;
  from: string;
  to: string;
  subject_prefix?: string;
}

function isEmailConfig(
  config: Record<string, unknown>,
): config is Record<string, unknown> & EmailConfig {
  return (
    typeof config["smtp_host"] === "string" &&
    typeof config["from"] === "string" &&
    typeof config["to"] === "string"
  );
}

/** Plain SMTP email channel (STARTTLS when offered). */
export const emailSender: AlertSender = {
  async send(config, alert) {
    if (!isEmailConfig(config)) {
      throw new SendError("email channel requires smtp_host, from, to");
    }
    const transport = nodemailer.createTransport({
      host: config.smtp_host,
      port: config.smtp_port ?? 587,
      secure: false,
      auth:
        config.smtp_user && config.smtp_pass
          ? { user: config.smtp_user, pass: config.smtp_pass }
          : undefined,
      connectionTimeout: 10_000,
    });
    const prefix = config.subject_prefix ?? "[f0_deception]";
    const { subject, text } = rendering(() => {
      const summary = summaryLine(alert);
      return {
        // One line whatever the stored prefix or token type holds.
        subject: oneLine(
          summary ? `${prefix} ${summary}` : `${prefix} canary triggered: ${alert.tokenType} (${alert.tokenId})`,
        ),
        text: renderText(alert),
      };
    });
    try {
      await transport.sendMail({
        from: config.from,
        to: config.to,
        subject,
        text,
      });
    } catch (err) {
      // nodemailer's text names the SMTP host or quotes the server's reply
      // (shown in the console only); the email config has no URL.
      throw new SendError(`email delivery failed: ${err instanceof Error ? err.message : String(err)}`, undefined, err);
    }
  },
};

/**
 * The plain-text body. Every value taken from the event goes through
 * `oneLine`: a source address, an HTTP field or a DNS name is chosen by
 * whoever tripped the token (a DNS label may hold a line break), and must
 * not be able to add a line of its own, such as a second "Reported by".
 */
export function renderText(alert: AlertPayload): string {
  const summary = summaryLine(alert);
  if (summary) {
    const lines = [summary, ``];
    if (alert.kind === "digest") lines.push(`Token:   ${alert.tokenType} (${alert.tokenId})`);
    lines.push(`Severity: ${alert.severity}`, `Seen at:  ${alert.seenAt}`);
    return lines.join("\n");
  }
  const e = alert.event;
  const lines = [
    `A canarytoken was triggered.`,
    ``,
    `Token:   ${alert.tokenType} (${alert.tokenId})`,
    `Severity: ${alert.severity}`,
    `Seen at:  ${alert.seenAt}`,
    `Source IP: ${oneLine(e.sourceIp)}`,
  ];
  const reportedBy = reportedByLine(alert);
  if (reportedBy) lines.push(reportedBy);
  if (e.http) {
    lines.push(`HTTP: ${oneLine(e.http.method)} ${oneLine(e.http.host)}${oneLine(e.http.path)}`);
    if (e.http.userAgent) lines.push(`User-Agent: ${oneLine(e.http.userAgent)}`);
    if (e.http.referer) lines.push(`Referer: ${oneLine(e.http.referer)}`);
  }
  if (e.dns) {
    lines.push(`DNS query: ${oneLine(e.dns.queryName)} (${oneLine(e.dns.queryType)})`);
  }
  return lines.join("\n");
}
