import { emailSubject, incidentLink, renderHtml, testMessage } from "./email-template.js";
import nodemailer from "nodemailer";
import type SMTPConnection from "nodemailer/lib/smtp-connection/index.js";
import { scrubbedReply, type SentCredentials } from "./http.js";
import { guardedSmtpSocket } from "./smtp-socket.js";
import { breadcrumbLine, cloudLine, oneLine, reportedByLine, rendering, sourceText, summaryLine, techniquesLine } from "./render.js";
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

/** Multipart SMTP email channel (STARTTLS when offered). */
export const emailSender: AlertSender = {
  async send(config, alert) {
    if (!isEmailConfig(config)) {
      throw new SendError("email channel requires smtp_host, from, to");
    }
    // The session runs on a socket that bounds what the server can make it
    // read or wait for, and that turns a fault in nodemailer's handling of
    // an answer into a failed delivery (smtp-socket.ts).
    const guard = guardedSmtpSocket();
    const transport = nodemailer.createTransport({
      host: config.smtp_host,
      port: config.smtp_port ?? 587,
      secure: false,
      auth:
        config.smtp_user && config.smtp_pass
          ? { user: config.smtp_user, pass: config.smtp_pass }
          : undefined,
      connectionTimeout: 10_000,
      socket: guard.socket,
      customAuth: { XOAUTH2: refuseXoauth2 },
    });
    const prefix = config.subject_prefix ?? "[f0_deception]";
    const message = rendering(() => ({
      subject: emailSubject(alert, prefix),
      text: renderText(alert),
      html: renderHtml(alert),
    }));
    try {
      await Promise.race([transport.sendMail({ from: config.from, to: config.to, ...message }), guard.failed]);
    } catch (thrown) {
      // When the guard stopped the session, nodemailer saw only a closed
      // connection: the guard's reason is the one that says why.
      const err = guard.failure() ?? thrown;
      // nodemailer's text names the SMTP host or quotes the server's reply
      // (shown in the console only), which may echo the AUTH argument: it
      // is scrubbed of every form of the credential the client sent. The
      // email config has no URL.
      const reason = err instanceof Error ? err.message : String(err);
      throw new SendError(`email delivery failed: ${scrubbedReply(reason, "", smtpCredentials(config))}`, undefined, err);
    } finally {
      // Ends the connection however the send ended; the transport holds
      // no pool to close.
      guard.dispose();
    }
  },
};

/**
 * nodemailer picks XOAUTH2 when a server offers it and no mechanism it
 * prefers (PLAIN, LOGIN, CRAM-MD5); without an OAuth2 client its own
 * XOAUTH2 code throws from the socket's event handler, which stopped the
 * API. The sender has no OAuth2 client: the delivery fails instead.
 */
function refuseXoauth2(ctx: SMTPConnection.CustomAuthenticationContext): void {
  ctx.reject(new Error("the SMTP server offers no sign-in method this sender supports (PLAIN, LOGIN, CRAM-MD5), only XOAUTH2"));
}

/**
 * Every form in which the SMTP client sends the password: as is, and in
 * base64 for AUTH LOGIN, and `\0user\0password` in base64 for AUTH PLAIN.
 * AUTH LOGIN also sends the user name in base64, which is not a secret
 * alone. CRAM-MD5 sends no secret: its answer is a keyed digest.
 */
function smtpCredentials(config: EmailConfig): SentCredentials {
  const pass = typeof config.smtp_pass === "string" ? config.smtp_pass : "";
  const user = typeof config.smtp_user === "string" ? config.smtp_user : "";
  if (pass === "") return {};
  const b64 = (v: string) => Buffer.from(v, "utf8").toString("base64");
  return {
    secrets: [pass, b64(pass), ...(user ? [b64(`\0${user}\0${pass}`)] : [])],
    sent: user ? [b64(user)] : [],
  };
}

/**
 * The plain-text body. Every value taken from the event goes through
 * `oneLine`: a source address, an HTTP field or a DNS name is chosen by
 * whoever tripped the token (a DNS label may hold a line break), and must
 * not be able to add a line of its own, such as a second "Reported by".
 */
export function renderText(alert: AlertPayload): string {
  if (testMessage(alert)) {
    return "Email delivery test. No incident was created.";
  }
  const link = incidentLink(alert);
  const summary = summaryLine(alert);
  if (summary) {
    const lines = [summary, ``];
    if (alert.kind === "digest") lines.push(`Token:   ${alert.tokenType} (${alert.tokenId})`);
    lines.push(`Severity: ${alert.severity}`, `Seen at:  ${alert.seenAt}`);
    const techniques = techniquesLine(alert);
    if (techniques) lines.push(techniques);
    if (link) lines.push("", "Review latest incident in f0_hpot", link);
    return lines.join("\n");
  }
  const e = alert.event;
  const lines = [
    `A canarytoken was triggered.`,
    ``,
    `Token:   ${alert.tokenType} (${alert.tokenId})`,
    `Severity: ${alert.severity}`,
    `Seen at:  ${alert.seenAt}`,
    `Source IP: ${sourceText(alert) ?? "not stated"}`,
  ];
  const cloud = cloudLine(alert);
  if (cloud) lines.push(cloud);
  const reportedBy = reportedByLine(alert);
  if (reportedBy) lines.push(reportedBy);
  const breadcrumb = breadcrumbLine(alert);
  if (breadcrumb) lines.push(breadcrumb);
  const techniques = techniquesLine(alert);
  if (techniques) lines.push(techniques);
  if (e.http) {
    lines.push(`HTTP: ${oneLine(e.http.method)} ${oneLine(e.http.host)}${oneLine(e.http.path)}`);
    if (e.http.userAgent) lines.push(`User-Agent: ${oneLine(e.http.userAgent)}`);
    if (e.http.referer) lines.push(`Referer: ${oneLine(e.http.referer)}`);
  }
  if (e.dns) {
    lines.push(`DNS query: ${oneLine(e.dns.queryName)} (${oneLine(e.dns.queryType)})`);
  }
  if (link) lines.push("", "Review incident in f0_hpot", link);
  return lines.join("\n");
}
