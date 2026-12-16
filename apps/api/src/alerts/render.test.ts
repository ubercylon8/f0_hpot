/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import dgram from "node:dgram";
import nodemailer from "nodemailer";
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderText, emailSender } from "./email.js";
import { syslogSender } from "./syslog.js";
import { elasticsearchSender, lokiSender } from "./siem.js";
import { alertAttack, breadcrumbLine, CLOUD_KEY_MATCH_WORDS, cloudLine, oneLine, reportedByLine, summaryLine } from "./render.js";
import { signatureFor, SIGNATURE_HEADER, webhookSender } from "./webhook.js";
import { techniquesFor } from "@f0/deception-shared";
import { blocksQueue } from "./backoff.js";
import { RenderError, type AlertPayload } from "./types.js";

const base = {
  alertId: "alr_1",
  tokenId: "abc234def567",
  tokenType: "web_bug",
  severity: "medium" as const,
  incidentId: "inc_1",
  seenAt: "2026-12-10T12:04:59.000Z",
  receivedAt: "2026-12-10T12:05:00.000Z",
};
const event = {
  kind: "http" as const,
  tokenHint: "abc234def567",
  timestamp: "2026-12-10T12:04:59.000Z",
  sourceIp: "203.0.113.9",
  http: { method: "GET", host: "abc234def567.t.example.com", path: "/abc234def567/pixel.gif", userAgent: "ua/1" },
};
const incident: AlertPayload = { ...base, kind: "incident", event };
const window = { firstAt: "2026-12-10T12:00:00.000Z", lastAt: "2026-12-10T12:04:59.000Z" };
const digest: AlertPayload = {
  ...base,
  kind: "digest",
  event,
  digest: { suppressedCount: 37, ...window },
};
const tokenDigest: AlertPayload = {
  ...base,
  kind: "digest",
  event,
  digest: {
    suppressedCount: 120,
    ...window,
    sources: {
      distinct: 9,
      top: [
        { ip: "203.0.113.9", count: 80 },
        { ip: "198.51.100.4", count: 20 },
      ],
    },
  },
};
const system: AlertPayload = {
  ...base,
  kind: "system",
  tokenId: "system",
  tokenType: "system",
  event,
  system: {
    code: "channel_failing",
    subject: "webhook",
    message: 'Alert channel "webhook" is failing: webhook responded 503. 3 alert(s) queued.',
  },
};

afterEach(() => vi.restoreAllMocks());

/** Captures the datagram the syslog sender writes; no socket is opened. */
async function syslogMessage(alert: AlertPayload): Promise<string> {
  let out = "";
  vi.spyOn(dgram, "createSocket").mockReturnValue({
    send: (buf: Buffer, _p: number, _h: string, cb: (e: Error | null) => void) => {
      out = buf.toString("utf8");
      cb(null);
    },
    close: () => {},
  } as unknown as dgram.Socket);
  await syslogSender.send({ host: "127.0.0.1" }, alert);
  return out;
}

async function emailSent(alert: AlertPayload): Promise<{ subject: string; text: string; html: string }> {
  let sent = { subject: "", text: "", html: "" };
  vi.spyOn(nodemailer, "createTransport").mockReturnValue({
    sendMail: async (m: { subject: string; text: string; html: string }) => {
      sent = m;
    },
  } as never);
  await emailSender.send({ smtp_host: "x", from: "a@x", to: "b@x" }, alert);
  return sent;
}

async function fetched(
  send: (alert: AlertPayload) => Promise<void>,
  alert: AlertPayload,
): Promise<unknown> {
  let body = "";
  vi.stubGlobal("fetch", async (_u: string, init: { body: string }) => {
    body = init.body;
    return new Response("{}", { status: 200 });
  });
  await send(alert);
  vi.unstubAllGlobals();
  return JSON.parse(body);
}
const es = (a: AlertPayload) => fetched((x) => elasticsearchSender.send({ url: "http://es" }, x), a);
const loki = (a: AlertPayload) => fetched((x) => lokiSender.send({ url: "http://loki" }, x), a);

describe("summaryLine", () => {
  it("returns null for an incident", () => expect(summaryLine(incident)).toBeNull());
  it("renders a single-source digest", () =>
    expect(summaryLine(digest)).toBe(
      "37 more hit(s) on web_bug (abc234def567) from 203.0.113.9 between 2026-12-10T12:00:00.000Z and 2026-12-10T12:04:59.000Z",
    ));
  it("renders an unknown source when a single-source digest has none", () => {
    const a = { ...digest, event: {} as AlertPayload["event"] };
    expect(summaryLine(a)).toBe(
      "37 more hit(s) on web_bug (abc234def567) from an unknown source between 2026-12-10T12:00:00.000Z and 2026-12-10T12:04:59.000Z",
    );
  });
  it("renders a token-level digest with its top sources", () =>
    expect(summaryLine(tokenDigest)).toBe(
      "120 more hit(s) on web_bug (abc234def567) from 9 source(s) between 2026-12-10T12:00:00.000Z and 2026-12-10T12:04:59.000Z; top: 203.0.113.9 ×80, 198.51.100.4 ×20",
    ));
  it("renders a system alert", () =>
    expect(summaryLine(system)).toBe(
      '[pipeline] Alert channel "webhook" is failing: webhook responded 503. 3 alert(s) queued.',
    ));
  it("strips line breaks and control characters from attacker-influenced text", () => {
    const a = { ...digest, event: { ...event, sourceIp: "1.2.3.4\r\n<13>1 forged" } };
    expect(summaryLine(a)).not.toMatch(/[\r\n]/);
    const s = { ...system, system: { ...system.system!, message: "a\nb\u0000c" } };
    expect(summaryLine(s)).toBe("[pipeline] a b c");
  });
});

describe("incident output", () => {
  it("keeps the incident text fallback", async () => {
    const sent = await emailSent(incident);
    expect(sent.subject).toBe("[f0_deception] [MEDIUM] Tracking pixel triggered (abc234def567)");
    expect(renderText(incident)).toBe(
      [
        "A canarytoken was triggered.",
        "",
        "Token:   web_bug (abc234def567)",
        "Severity: medium",
        "Seen at:  2026-12-10T12:04:59.000Z",
        "Source IP: 203.0.113.9",
        "HTTP: GET abc234def567.t.example.com/abc234def567/pixel.gif",
        "User-Agent: ua/1",
      ].join("\n"),
    );
    expect(sent.text).toBe(renderText(incident));
  });
  it("an incident syslog message is unchanged", async () => {
    const m = await syslogMessage(incident);
    expect(m.replace(/ \S+Z f0_deception/, " <ts> f0_deception")).toBe(
      '<12>1 <ts> f0_deception - canary [f0_deception@61836 token_id="abc234def567" token_type="web_bug" source_ip="203.0.113.9"] Canarytoken web_bug (abc234def567) triggered from 203.0.113.9',
    );
  });
  it("an incident Loki line is unchanged", async () => {
    const b = (await loki(incident)) as { streams: { values: string[][] }[] };
    expect(b.streams[0]!.values[0]![1]).toBe(
      "canary_triggered token=abc234def567 type=web_bug severity=medium source=203.0.113.9 incident=inc_1",
    );
  });
  it("an incident Elasticsearch document keeps its fields", async () => {
    expect(await es(incident)).toEqual({
      "@timestamp": "2026-12-10T12:04:59.000Z",
      token_id: "abc234def567",
      token_type: "web_bug",
      severity: "medium",
      incident_id: "inc_1",
      source_ip: "203.0.113.9",
      event,
      kind: "incident",
      alert_id: "alr_1",
    });
  });
});

describe("a critical alert", () => {
  const critical: AlertPayload = { ...incident, severity: "critical" };
  const pri = (m: string) => Number(/^<(\d+)>1 /.exec(m)?.[1]);
  const hook = (a: AlertPayload) => fetched((x) => webhookSender.send({ url: "http://hook" }, x), a);

  it("syslog sends critical as severity 1 (Alert), and high stays 2", async () => {
    // PRI = facility (1, user-level) * 8 + severity.
    expect(pri(await syslogMessage(critical))).toBe(1 * 8 + 1);
    expect(pri(await syslogMessage({ ...incident, severity: "high" }))).toBe(1 * 8 + 2);
    expect(pri(await syslogMessage({ ...incident, severity: "medium" }))).toBe(1 * 8 + 4);
    expect(pri(await syslogMessage({ ...incident, severity: "low" }))).toBe(1 * 8 + 6);
    expect(pri(await syslogMessage({ ...digest, severity: "critical" }))).toBe(9);
  });

  it("webhook, email and SIEM payloads carry critical", async () => {
    expect(await hook(critical)).toMatchObject({ severity: "critical", alertId: "alr_1" });
    const mail = await emailSent(critical);
    expect(mail.text).toContain("Severity: critical");
    expect((await emailSent({ ...digest, severity: "critical" })).text).toContain("Severity: critical");
    expect(await es(critical)).toMatchObject({ severity: "critical" });
    const b = (await loki(critical)) as { streams: { stream: Record<string, string>; values: string[][] }[] };
    expect(b.streams[0]!.stream["severity"]).toBe("critical");
    expect(b.streams[0]!.values[0]![1]).toContain(" severity=critical ");
  });
});

describe("digest and system output", () => {
  it("keeps the full summary in plain text and shortens the subject", async () => {
    const sent = await emailSent(digest);
    const line = summaryLine(digest)!;
    expect(sent.subject).toBe("[f0_deception] [MEDIUM] 37 more hits on Tracking pixel (abc234def567)");
    expect(sent.text.split("\n")[0]).toBe(line);
    const sys = await emailSent(system);
    expect(sys.subject).toBe("[f0_deception] [MEDIUM] channel failing");
    expect(sys.text.split("\n")[0]).toBe(summaryLine(system));
  });
  it("syslog carries the summary as the message", async () => {
    const m = await syslogMessage(system);
    expect(m.endsWith(`] ${summaryLine(system)}`)).toBe(true);
    expect(m).not.toContain("triggered from");
  });
  it("syslog cannot be split by a hostile source address", async () => {
    const m = await syslogMessage({ ...digest, event: { ...event, sourceIp: "1.1.1.1\n<13>1 forged" } });
    expect(m).not.toMatch(/[\r\n]/);
  });
  it("Loki line is the summary", async () => {
    const b = (await loki(tokenDigest)) as { streams: { values: string[][] }[] };
    expect(b.streams[0]!.values[0]![1]).toBe(summaryLine(tokenDigest));
  });
  it("the Elasticsearch document carries kind and alert_id", async () => {
    expect(await es(digest)).toMatchObject({ kind: "digest", alert_id: "alr_1", digest: digest.digest });
    const s = await es(system);
    expect(s).toMatchObject({ kind: "system", alert_id: "alr_1", system: system.system });
    expect(s).not.toHaveProperty("digest");
  });
});

describe("an incident whose credential came from a breadcrumb says where it was planted", () => {
  const link = {
    id: "brc_0a1b",
    kind: "ssh_config",
    plantedOn: { agentId: "agt_0a1b", hostname: "ws01" },
    match: "password",
    proof: "password",
    confidence: "confirmed",
    ambiguous: false,
    state: "planted",
    onTarget: true,
  } as const;
  const crumb: AlertPayload = { ...incident, severity: "critical", agent: { id: "agt_0c2d", hostname: "srv02" }, breadcrumb: link };
  const hostile: AlertPayload = {
    ...crumb,
    breadcrumb: { ...link, plantedOn: { agentId: "agt_0a1b", hostname: 'ws01\r\nSubject: forged" x=1]\u2028\u202e' } },
  };
  const LINE = "Credential from breadcrumb ssh_config brc_0a1b planted on ws01 (agt_0a1b); the password matched";
  const hook = (a: AlertPayload) => fetched((x) => webhookSender.send({ url: "http://hook" }, x), a);
  const likelyLink = { ...link, match: "username", proof: "username", confidence: "likely", passwordCheck: "no_match" } as const;
  const likely: AlertPayload = { ...crumb, severity: "high", breadcrumb: likelyLink };
  const NAME = "The user name of breadcrumb ssh_config brc_0a1b (planted on ws01, agt_0a1b) was tried";
  const LIKELY = `${NAME}; the password did not match the planted one`;
  const UNCHECKED = `${NAME}; the password could not be checked against the planted one (treat as possibly the planted credential)`;

  it("breadcrumbLine says which breadcrumb, where and by which proof; null without one", () => {
    expect(breadcrumbLine(crumb)).toBe(LINE);
    expect(breadcrumbLine(incident)).toBeNull();
    expect(breadcrumbLine({ ...crumb, breadcrumb: null })).toBeNull();
    expect(breadcrumbLine({ ...crumb, breadcrumb: { ...link, proof: "ntlm", onTarget: false, state: "retired" } })).toBe(
      `${LINE} (NTLM response); used on another honeypot than its target; breadcrumb retired`,
    );
  });
  it("a user name match says only what the password check did", () => {
    expect(breadcrumbLine(likely)).toBe(LIKELY);
    expect(breadcrumbLine({ ...likely, breadcrumb: { ...likelyLink, ambiguous: true, state: "abandoned" } })).toBe(
      `${LIKELY}; more than one breadcrumb had that user name on this target: the live one, else the newest, is named; breadcrumb abandoned`,
    );
    expect(breadcrumbLine({ ...likely, breadcrumb: { ...likelyLink, passwordCheck: "nothing_captured" } })).toBe(
      `${NAME}; no password was captured to check`,
    );
    expect(breadcrumbLine({ ...likely, breadcrumb: { ...likelyLink, passwordCheck: "not_checkable" } })).toBe(UNCHECKED);
    // A link stored before the check was recorded: the weakest claim.
    const { passwordCheck: _p, ...older } = likelyLink;
    expect(breadcrumbLine({ ...likely, breadcrumb: older })).toBe(UNCHECKED);
    // The event's captured list no longer decides it.
    expect(breadcrumbLine({ ...likely, event: { ...likely.event, captured: [] } as AlertPayload["event"] })).toBe(LIKELY);
  });
  it("every channel's text says it so; the machine fields are those of any link", async () => {
    const text = (await emailSent(likely)).text.split("\n");
    expect(text[text.indexOf("Reported by agent srv02 (agt_0c2d)") + 1]).toBe(LIKELY);
    const m = await syslogMessage(likely);
    expect(m.endsWith(`; Reported by agent srv02 (agt_0c2d); ${LIKELY}`)).toBe(true);
    expect(m).toContain('breadcrumb_id="brc_0a1b" breadcrumb_match="username" breadcrumb_agent_id="agt_0a1b" breadcrumb_hostname="ws01"');
    const line = ((await loki(likely)) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1];
    expect(line).toContain(" breadcrumb=brc_0a1b breadcrumb_match=username; " + LIKELY);
    expect(await es(likely)).toMatchObject({ breadcrumb: likelyLink, message: LIKELY });
    expect(await hook(likely)).toMatchObject({ breadcrumb: likelyLink });
    for (const out of [(await emailSent(likely)).text, m, line, JSON.stringify(await es(likely))]) {
      expect(out).not.toMatch(/credential from breadcrumb|the password matched|likely: the user name matched/i);
    }
    const unchecked: AlertPayload = { ...likely, breadcrumb: { ...likelyLink, passwordCheck: "not_checkable" } };
    const uText = (await emailSent(unchecked)).text.split("\n");
    expect(uText[uText.indexOf("Reported by agent srv02 (agt_0c2d)") + 1]).toBe(UNCHECKED);
    expect((await syslogMessage(unchecked)).endsWith(`; ${UNCHECKED}`)).toBe(true);
    expect(((await loki(unchecked)) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1]).toContain(`; ${UNCHECKED}`);
    expect(await es(unchecked)).toMatchObject({ message: UNCHECKED, breadcrumb: { passwordCheck: "not_checkable" } });
    expect(await hook(unchecked)).toMatchObject({ breadcrumb: { passwordCheck: "not_checkable" } });
  });
  it("email and syslog put it after the reporting agent; one line whatever the host name holds", async () => {
    const text = (await emailSent(crumb)).text.split("\n");
    expect(text[text.indexOf("Reported by agent srv02 (agt_0c2d)") + 1]).toBe(LINE);
    const m = await syslogMessage(crumb);
    expect(m.endsWith(`; Reported by agent srv02 (agt_0c2d); ${LINE}`)).toBe(true);
    expect(m).toContain('breadcrumb_id="brc_0a1b" breadcrumb_match="password" breadcrumb_agent_id="agt_0a1b" breadcrumb_hostname="ws01"');
    for (const out of [(await emailSent(hostile)).text, await syslogMessage(hostile), breadcrumbLine(hostile) ?? ""]) {
      expect(out).not.toMatch(/[\r\u2028\u202e]/);
      expect(out.split("\n").filter((l) => l.startsWith("Subject"))).toEqual([]);
    }
    expect(breadcrumbLine(hostile)).toContain("planted on ws01\\u{000D}\\u{000A}Subject");
  });
  it("Loki, Elasticsearch and the webhook carry it, the host as a label", async () => {
    const line = ((await loki(crumb)) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1];
    expect(line).toContain(" breadcrumb=brc_0a1b breadcrumb_match=password; " + LINE);
    expect(await es(crumb)).toMatchObject({ breadcrumb: link, message: LINE });
    expect(await hook(crumb)).toMatchObject({ breadcrumb: link });
    const labelled = (await hook(hostile)) as { breadcrumb: { plantedOn: { hostname: string } } };
    expect(labelled.breadcrumb.plantedOn.hostname).not.toMatch(/[\r\n\u2028\u202e]/);
    expect(await es(incident)).not.toHaveProperty("breadcrumb");
    expect(await hook(incident)).not.toHaveProperty("breadcrumb");
  });
});

describe("an incident an agent reported names the host", () => {
  const byAgent: AlertPayload = { ...incident, agent: { id: "agt_0a1b", hostname: "host-a" } };
  const hostile: AlertPayload = {
    ...incident,
    agent: { id: "agt_0a1b", hostname: 'host-a\r\nSubject: forged" x=1]\u2028<13>1 more' },
  };
  const LINE = "Reported by agent host-a (agt_0a1b)";
  const hook = (a: AlertPayload) => fetched((x) => webhookSender.send({ url: "http://hook" }, x), a);

  it("reportedByLine names the host, and is null for an alert with no agent", () => {
    expect(reportedByLine(byAgent)).toBe(LINE);
    expect(reportedByLine(incident)).toBeNull();
    expect(reportedByLine(hostile)).not.toMatch(/[\r\n\u2028]/);
  });
  it("the email text carries the line; the subject is unchanged", async () => {
    const sent = await emailSent(byAgent);
    // Right after the source address it vouches for.
    const lines = renderText(incident).split("\n");
    lines.splice(lines.indexOf("Source IP: 203.0.113.9") + 1, 0, LINE);
    expect(sent.text).toBe(lines.join("\n"));
    expect(sent.subject).toBe("[f0_deception] [MEDIUM] Tracking pixel triggered (abc234def567)");
    const forged = await emailSent(hostile);
    expect(forged.text.split("\n").filter((l) => l.startsWith("Subject"))).toEqual([]);
    expect(forged.text.split("\n")).toHaveLength(renderText(incident).split("\n").length + 1);
  });
  it("syslog carries the agent as structured data and in the text", async () => {
    const m = await syslogMessage(byAgent);
    expect(m.replace(/ \S+Z f0_deception/, " <ts> f0_deception")).toBe(
      '<12>1 <ts> f0_deception - canary [f0_deception@61836 token_id="abc234def567" token_type="web_bug" source_ip="203.0.113.9" agent_id="agt_0a1b" agent_hostname="host-a"] Canarytoken web_bug (abc234def567) triggered from 203.0.113.9; ' +
        LINE,
    );
    const forged = await syslogMessage(hostile);
    expect(forged).not.toMatch(/[\r\n\u2028]/);
    // Shown as escapes (the SD value escapes each backslash again), never as a break.
    expect(forged).toContain('agent_hostname="host-a\\\\u{000D}\\\\u{000A}Subject: forged\\" x=1\\]\\\\u{2028}<13>1 more"');
  });
  it("Loki and Elasticsearch carry the agent as fields", async () => {
    const line = ((await loki(byAgent)) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1];
    expect(line).toBe(
      "canary_triggered token=abc234def567 type=web_bug severity=medium source=203.0.113.9 incident=inc_1 agent=host-a agent_id=agt_0a1b",
    );
    const forged = ((await loki(hostile)) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1] ?? "";
    expect(forged).not.toMatch(/[\r\n\u2028]/);
    expect(forged.split(" ").filter((f) => f.startsWith("x="))).toEqual([]);
    expect(await es(byAgent)).toMatchObject({ agent_id: "agt_0a1b", agent_hostname: "host-a", token_id: "abc234def567" });
    expect(await es(incident)).not.toHaveProperty("agent_id");
  });
  it("every channel shows an invisible or bidi character in the hostname as a visible escape", async () => {
    const spoof: AlertPayload = { ...incident, agent: { id: "agt_0a1b", hostname: "host-a\u202e\u200e" } };
    const label = "host-a\\u{202E}\\u{200E}";
    const invisible = /[\u202e\u200e]/;
    expect(reportedByLine(spoof)).toBe(`Reported by agent ${label} (agt_0a1b)`);
    const mail = await emailSent(spoof);
    expect(mail.text).toContain(`Reported by agent ${label} (agt_0a1b)`);
    const m = await syslogMessage(spoof);
    expect(m).not.toMatch(invisible);
    expect(m).toContain('agent_hostname="host-a\\\\u{202E}\\\\u{200E}"'); // `\` escaped in an SD value
    expect(m.endsWith(`; Reported by agent ${label} (agt_0a1b)`)).toBe(true);
    const line = ((await loki(spoof)) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1] ?? "";
    expect(line).not.toMatch(invisible);
    expect(line).toContain(` agent=${label} agent_id=agt_0a1b`);
    expect(await es(spoof)).toMatchObject({ agent_id: "agt_0a1b", agent_hostname: label });
    expect(await hook(spoof)).toMatchObject({ agent: { id: "agt_0a1b", hostname: label } });
  });
  it("the webhook JSON carries the agent", async () => {
    expect(await hook(byAgent)).toMatchObject({ agent: { id: "agt_0a1b", hostname: "host-a" } });
    expect(await hook(incident)).not.toHaveProperty("agent");
  });
});

describe("hostile or malformed stored events", () => {
  /** A payload stored before ingest checked the event's shape. */
  const withIp = (sourceIp: unknown): AlertPayload =>
    ({ ...incident, event: { ...event, sourceIp } }) as unknown as AlertPayload;

  it("syslog sends an incident whose sourceIp is not a string", async () => {
    const expected: Array<[unknown, string]> = [
      [12345, "12345"],
      [true, "true"],
      [["x"], "x"],
      [{}, "[object Object\\]"], // `]` is escaped in an SD-PARAM value
    ];
    for (const [ip, text] of expected) {
      const m = await syslogMessage(withIp(ip));
      expect(m).toContain(`source_ip="${text}"`);
    }
  });

  it("syslog's incident line cannot be split by a hostile source address", async () => {
    const m = await syslogMessage(withIp("1.1.1.1\r\n<13>1 forged"));
    expect(m).not.toMatch(/[\r\n]/);
    expect(m.endsWith("triggered from 1.1.1.1  <13>1 forged")).toBe(true);
  });

  it("a Loki incident line cannot gain fields or lines from the source address", async () => {
    const line = async (ip: unknown) =>
      ((await loki(withIp(ip))) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1];
    expect(await line("1.2.3.4 severity=low incident=inc_x")).toBe(
      "canary_triggered token=abc234def567 type=web_bug severity=medium " +
        "source=1.2.3.4_severity_low_incident_inc_x incident=inc_1",
    );
    expect(await line("1.2.3.4\nforged=1")).not.toMatch(/[\r\n]/);
    expect(await line(12345)).toContain(" source=12345 ");
  });

  it("an email's lines cannot be forged by a DNS query name", () => {
    // A label of a DNS name may hold any byte, a line break included.
    const forged = "x\nReported by agent dc01 (agt_0123456789abcdef).abc234def567.tokens.example.com";
    const dns: AlertPayload = {
      ...base,
      kind: "incident",
      tokenType: "dns",
      event: {
        kind: "dns",
        tokenHint: "abc234def567",
        timestamp: event.timestamp,
        sourceIp: "203.0.113.6",
        dns: { queryName: forged, queryType: "A\r\nSeverity: low" },
      },
    };
    const lines = renderText(dns).split("\n");
    expect(lines).toHaveLength(7);
    expect(lines.filter((l) => l.startsWith("Reported by agent"))).toEqual([]);
    expect(lines.filter((l) => l.startsWith("Severity:"))).toEqual(["Severity: medium"]);
    expect(lines.at(-1)).toBe(
      "DNS query: x Reported by agent dc01 (agt_0123456789abcdef).abc234def567.tokens.example.com (A  Severity: low)",
    );
  });

  it("an email's lines cannot be forged by a source address or an HTTP field", () => {
    const hostile = (v: string) => `${v}\r\nReported by agent dc01 (agt_x)\u2028Severity: low`;
    const http: AlertPayload = {
      ...incident,
      agent: { id: "agt_real", hostname: "real-host" },
      event: {
        ...event,
        sourceIp: hostile("203.0.113.9"),
        http: {
          method: hostile("GET"),
          host: hostile("h.example.com"),
          path: hostile("/p"),
          userAgent: hostile("ua/1"),
          referer: hostile("https://ref.example.com/"),
        },
      },
    };
    const lines = renderText(http).split("\n");
    // The same lines an honest event gives: two header lines, token, severity,
    // seen at, source, the real reporter, HTTP, user agent, referer.
    expect(lines).toHaveLength(10);
    expect(lines.filter((l) => l.startsWith("Reported by agent"))).toEqual(["Reported by agent real-host (agt_real)"]);
    expect(lines.filter((l) => l.startsWith("Severity:"))).toEqual(["Severity: medium"]);
    expect(renderText(http)).not.toMatch(/[\r\u2028]/);
  });

  it("a payload a sender cannot render fails with a RenderError, which does not block", async () => {
    // JSON cannot carry a BigInt; a value whose text form throws stands for any other render bug.
    const unjsonable = { ...incident, event: { ...event, sourcePort: 1n } } as unknown as AlertPayload;
    const untextable = withIp({
      toString() {
        throw new Error("boom");
      },
    });
    vi.stubGlobal("fetch", async () => new Response("{}", { status: 200 }));
    vi.spyOn(nodemailer, "createTransport").mockReturnValue({ sendMail: async () => {} } as never);
    const cases: Array<[string, Promise<void>]> = [
      ["webhook", webhookSender.send({ url: "http://hook" }, unjsonable)],
      ["elasticsearch", elasticsearchSender.send({ url: "http://es" }, unjsonable)],
      ["loki", lokiSender.send({ url: "http://loki" }, untextable)],
      ["syslog", syslogSender.send({ host: "127.0.0.1" }, untextable)],
      ["email", emailSender.send({ smtp_host: "x", from: "a@x", to: "b@x" }, untextable)],
    ];
    for (const [kind, p] of cases) {
      const err = await p.then(
        () => null,
        (e: unknown) => e,
      );
      expect(err, kind).toBeInstanceOf(RenderError);
      expect(blocksQueue(err), kind).toBe(false);
    }
    vi.unstubAllGlobals();
  });
});

describe("a cloud token's event says what happened, and an address it did not state is said so", () => {
  const cloudBase = { ...base, tokenId: "abc234def567", tokenType: "aws_keys", severity: "critical" as const };
  const awsEvent = (detail: Record<string, unknown>, sourceIp?: string) =>
    ({
      kind: "http",
      tokenHint: "abc234def567",
      timestamp: "2026-12-10T12:04:59.000Z",
      ...(sourceIp !== undefined ? { sourceIp } : {}),
      http: { method: "POST", host: "abc234def567.t.example.com", path: "/abc234def567/aws", userAgent: "Amazon/EventBridge/ApiDestinations" },
      detail,
    }) as unknown as AlertPayload["event"];
  const fields = { eventName: "ListBuckets", eventSource: "s3.amazonaws.com", sourceIPAddress: "198.51.100.7", accessKeyId: "AK" + "IAEXAMPLEEXAMPLE00" };
  const used = (keyMatches: boolean | null | undefined, sourceIp?: string, aws: Record<string, unknown> = fields): AlertPayload => ({
    ...cloudBase,
    kind: "incident",
    event: awsEvent(
      { event: "key_used", secret: "matched", cloud: { provider: "aws", body: "read", aws, ...(keyMatches !== undefined ? { keyMatches } : {}), forwarder: "192.0.2.1" } },
      sourceIp,
    ),
  });
  const LINE =
    "Cloud event: AWS key used: ListBuckets on s3.amazonaws.com; caller 198.51.100.7; made as the decoy's identity with another key id (for example a temporary one)";

  it("the words of keyMatches", () => {
    expect(CLOUD_KEY_MATCH_WORDS).toEqual({
      true: "made with the armed key id",
      false: "made as the decoy's identity with another key id (for example a temporary one)",
      null: "the event did not state a key",
    });
  });

  it("a key_used: the outcome, the call, the stated caller and the key id's words", () => {
    expect(cloudLine(used(false, "198.51.100.7"))).toBe(LINE);
    expect(cloudLine(used(true, "198.51.100.7"))).toBe(
      "Cloud event: AWS key used: ListBuckets on s3.amazonaws.com; caller 198.51.100.7; made with the armed key id",
    );
    // No address stated, no key stated, no call stated.
    expect(cloudLine(used(null, undefined, {}))).toBe(
      "Cloud event: AWS key used: a call not stated on a service not stated; caller not stated; the event did not state a key",
    );
    // The body was not read: no call, and nothing of the body said.
    const unread: AlertPayload = { ...cloudBase, kind: "incident", event: awsEvent({ event: "key_used", secret: "matched", cloud: { provider: "aws", body: "too_large", aws: fields } }) };
    expect(cloudLine(unread)).toBe("Cloud event: AWS key used: a call not stated on a service not stated; caller not stated");
    // Azure: the resource signed in to.
    const azure: AlertPayload = {
      ...cloudBase,
      tokenType: "azure_config",
      kind: "incident",
      event: awsEvent(
        { event: "key_used", secret: "matched", cloud: { provider: "azure", body: "read", azure: { resourceDisplayName: "Microsoft Graph", appId: "x" }, keyMatches: true } },
        "198.51.100.8",
      ),
    };
    expect(cloudLine(azure)).toBe("Cloud event: Azure sign-in by the decoy app to Microsoft Graph; caller 198.51.100.8; made with the armed key id");
  });

  it("a probe states nothing of its cloud fields; other events and other tokens get no line", () => {
    const probe: AlertPayload = {
      ...cloudBase,
      severity: "low",
      kind: "incident",
      event: awsEvent({ event: "probe", secret: "absent", cloud: { provider: "aws", body: "read", aws: { ...fields, eventName: "PutUserPolicy" } } }, "203.0.113.50"),
    };
    const line = cloudLine(probe);
    expect(line).toBe("Cloud event: a probe of the AWS decoy URL: no use of the key is established (what the request carries is its claim, not shown here)");
    for (const v of Object.values(fields)) expect(line).not.toContain(v);
    expect(line).not.toContain("PutUserPolicy");
    // key_used without the matched verdict is no key_used.
    const unmatched = used(true, "198.51.100.7");
    (unmatched.event.detail as Record<string, unknown>)["secret"] = "wrong";
    expect(cloudLine(unmatched)).toMatch(/^Cloud event: a probe of the AWS decoy URL/);
    expect(cloudLine(incident)).toBeNull();
    // An agent's report on a cloud token: its detail is the agent's.
    expect(cloudLine({ ...used(true, "198.51.100.7"), event: { ...used(true, "198.51.100.7").event, kind: "agent" } as unknown as AlertPayload["event"] })).toBeNull();
    // A detail that is not the stored shape (a field over its cap): no fields said.
    const odd = used(true, "198.51.100.7", { eventName: "x".repeat(200) });
    expect(cloudLine(odd)).toBe("Cloud event: AWS key used: a call not stated on a service not stated; caller 198.51.100.7");
  });

  it("inert: one line, whatever the fields hold, and bounded", () => {
    const hostile = used(true, "198.51.100.7", { eventName: "List\r\nSubject: x\u2028y", eventSource: "s3\u0000.amazonaws.com" });
    const line = cloudLine(hostile) ?? "";
    expect(line).not.toMatch(/[\r\n\u0000\u2028]/);
    expect(line).toContain("List  Subject: x y on s3 .amazonaws.com");
    const long = used(false, "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", { eventName: "n".repeat(128), eventSource: "s".repeat(128) });
    expect(Array.from(cloudLine(long) ?? "").length).toBeLessThanOrEqual(600);
    // A stored event is only as well-formed as what was stored: the line stays bounded whatever its address holds.
    const huge = cloudLine(used(true, "9".repeat(5000))) ?? "";
    expect(Array.from(huge)).toHaveLength(600);
    expect(huge.startsWith("Cloud event: AWS key used: ListBuckets on s3.amazonaws.com; caller 999")).toBe(true);
  });

  it("every text channel says it, and a missing address reads not stated, never undefined", async () => {
    const none = used(true);
    const text = (await emailSent(none)).text;
    expect(text).toContain("\nSource IP: not stated\n");
    expect(text).toContain("\nCloud event: AWS key used: ListBuckets on s3.amazonaws.com; caller not stated; made with the armed key id");
    const m = await syslogMessage(none);
    expect(m).toContain('source_ip="-"');
    expect(m).toContain("triggered from a source not stated; Cloud event: AWS key used: ListBuckets on s3.amazonaws.com; caller not stated;");
    const line = ((await loki(none)) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1];
    expect(line).toContain(" source=not_stated ");
    expect(line).toContain("; Cloud event: AWS key used: ListBuckets on s3.amazonaws.com; caller not stated; made with the armed key id");
    for (const out of [text, m, line]) expect(out).not.toContain("undefined");
    // The JSON channels carry the stored event, its detail with it, and leave out an address it has none of.
    const doc = (await es(none)) as Record<string, unknown>;
    expect(doc).not.toHaveProperty("source_ip");
    expect(doc["cloud_summary"]).toBe("AWS key used: ListBuckets on s3.amazonaws.com; caller not stated; made with the armed key id");
    expect(JSON.stringify(doc)).not.toContain("undefined");
    const hook = await fetched((x) => webhookSender.send({ url: "http://hook" }, x), none);
    expect(JSON.stringify(hook)).not.toContain("undefined");
    expect((hook as { event: Record<string, unknown> }).event).not.toHaveProperty("sourceIp");
    // A web_bug incident's output is as it was.
    expect(renderText(incident)).not.toContain("Cloud event");
  });
});

describe("oneLine strips the bidirectional controls with the other controls", () => {
  const BIDI = ["\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f", "\u061c"];
  it("each becomes a space, so no alert line can be shown reordered", () => {
    for (const c of BIDI) expect(oneLine(`a${c}b`), c.codePointAt(0)!.toString(16)).toBe("a b");
    // Neighbours stay: a zero-width joiner is no control of direction, and text in a right-to-left script is kept.
    expect(oneLine("a\u200db \u05d0")).toBe("a\u200db \u05d0");
  });
  it("every channel's text is free of them", async () => {
    const hostile: AlertPayload = { ...incident, event: { ...event, sourceIp: "203.0.113.9\u202e1.2", http: { ...event.http, userAgent: "ua\u2066x\u2069" } } };
    const outs = [
      (await emailSent(hostile)).text,
      await syslogMessage(hostile),
      ((await loki(hostile)) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1],
    ];
    for (const out of outs) expect(out).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]/);
  });
});

describe("an alert's ATT&CK techniques: each channel renders what the payload holds", () => {
  // An agent's SSH hit on a honeypot token, as the pipeline queues it.
  const attack = { techniques: techniquesFor({ tokenType: "honeypot", sensorKind: "ssh" }) };
  const ssh: AlertPayload = { ...incident, tokenType: "honeypot", attack };
  const sshDigest: AlertPayload = { ...digest, tokenType: "honeypot", attack };
  /** The body the webhook sender posted, and its headers. */
  async function posted(config: Record<string, unknown>, alert: AlertPayload) {
    let body = "";
    let headers: Record<string, string> = {};
    vi.stubGlobal("fetch", async (_u: string, init: { body: Buffer | string; headers: Record<string, string> }) => {
      body = Buffer.from(init.body).toString("utf8");
      headers = init.headers;
      return new Response("{}", { status: 200 });
    });
    await webhookSender.send(config, alert);
    vi.unstubAllGlobals();
    return { body, headers };
  }

  it("alertAttack reads a well-formed attack; an older payload, a malformed one and a system alert have none", () => {
    expect(alertAttack(ssh)).toEqual(attack);
    expect(alertAttack(incident)).toBeNull();
    expect(alertAttack({ ...incident, attack: { techniques: [{ id: "nope", name: "x", tactics: [] }] } })).toBeNull();
    expect(alertAttack({ ...incident, attack: "T1110" } as unknown as AlertPayload)).toBeNull();
    expect(alertAttack({ ...system, attack })).toBeNull();
  });

  it("the webhook body has attack.techniques, and the HMAC signature verifies over the body sent", async () => {
    const key = "k".repeat(32);
    const { body, headers } = await posted({ url: "http://hook", secret: key, signing: "hmac" }, ssh);
    expect((JSON.parse(body) as { attack: unknown }).attack).toEqual(attack);
    const t = Number(/^t=(\d+),/.exec(headers[SIGNATURE_HEADER] ?? "")?.[1]);
    expect(headers[SIGNATURE_HEADER]).toBe(signatureFor(key, t, Buffer.from(body, "utf8")));
  });

  it("the Elasticsearch document has attack.techniques and ECS threat.*: parents as techniques, sub-techniques apart", async () => {
    const doc = (await es(ssh)) as Record<string, unknown>;
    expect(doc["attack"]).toEqual(attack);
    expect(doc["threat"]).toEqual({
      framework: "MITRE ATT&CK",
      technique: {
        id: ["T1021", "T1110"],
        name: ["Remote Services", "Brute Force"],
        subtechnique: { id: ["T1021.004"], name: ["SSH"] },
      },
      tactic: { name: ["Credential Access", "Lateral Movement"] },
    });
    // A parent named twice (itself and through a sub-technique) is listed once; no sub-technique, no subtechnique field.
    const kerberos = { techniques: techniquesFor({ tokenType: "ad_account", adAccountKind: "kerberoast", sensorKind: "winlog" }) };
    expect(((await es({ ...incident, tokenType: "ad_account", attack: kerberos })) as Record<string, unknown>)["threat"]).toEqual({
      framework: "MITRE ATT&CK",
      technique: {
        id: ["T1087", "T1110", "T1558"],
        name: ["Account Discovery", "Brute Force", "Steal or Forge Kerberos Tickets"],
        subtechnique: { id: ["T1087.002", "T1558.003"], name: ["Domain Account", "Kerberoasting"] },
      },
      tactic: { name: ["Credential Access", "Discovery"] },
    });
    const dns = { techniques: techniquesFor({ tokenType: "dns" }) };
    expect(((await es({ ...incident, attack: dns })) as Record<string, unknown>)["threat"]).toEqual({
      framework: "MITRE ATT&CK",
      technique: { id: ["T1018"], name: ["Remote System Discovery"] },
      tactic: { name: ["Discovery"] },
    });
    // A stored sub-technique the table no longer names keeps its parent's id, and the name it was stored with.
    const older = { techniques: [{ id: "T1003.001", name: "OS Credential Dumping: LSASS Memory", tactics: ["credential-access" as const] }] };
    expect(((await es({ ...incident, attack: older })) as Record<string, unknown>)["threat"]).toMatchObject({
      technique: { id: ["T1003"], name: ["OS Credential Dumping"], subtechnique: { id: ["T1003.001"], name: ["LSASS Memory"] } },
    });
    // A digest carries its token's.
    expect(((await es(sshDigest)) as Record<string, unknown>)["threat"]).toMatchObject({ framework: "MITRE ATT&CK" });
    // A payload holding an empty list says so, and claims no threat.
    const none = (await es({ ...incident, attack: { techniques: [] } })) as Record<string, unknown>;
    expect(none["attack"]).toEqual({ techniques: [] });
    expect(none).not.toHaveProperty("threat");
  });

  it("the syslog structured data has attack_techniques", async () => {
    const m = await syslogMessage(ssh);
    expect(m).toContain(' source_ip="203.0.113.9" attack_techniques="T1021.004,T1110"]');
    expect(await syslogMessage(sshDigest)).toContain(' attack_techniques="T1021.004,T1110"]');
  });

  it("the Loki line ends with techniques=", async () => {
    const line = async (a: AlertPayload) => ((await loki(a)) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1];
    expect(await line(ssh)).toBe(
      "canary_triggered token=abc234def567 type=honeypot severity=medium source=203.0.113.9 incident=inc_1 techniques=T1021.004,T1110",
    );
    // After the agent's fields too.
    expect(await line({ ...ssh, agent: { id: "agt_1", hostname: "h1" } })).toMatch(/ agent_id=agt_1 techniques=T1021\.004,T1110$/);
    expect(await line(sshDigest)).toBe(`${summaryLine(sshDigest)} techniques=T1021.004,T1110`);
  });

  it("the email has a Techniques: line", async () => {
    const text = (await emailSent(ssh)).text.split("\n");
    expect(text).toContain("Techniques: T1021.004 Remote Services: SSH, T1110 Brute Force");
    expect((await emailSent(sshDigest)).text.split("\n")).toContain(
      "Techniques: T1021.004 Remote Services: SSH, T1110 Brute Force",
    );
    // A stored name stays on its line.
    const forged = { techniques: [{ id: "T1110", name: "Brute Force\nReported by agent x", tactics: ["credential-access"] }] };
    const lines = (await emailSent({ ...incident, attack: forged } as AlertPayload)).text.split("\n");
    expect(lines.filter((l) => l.startsWith("Reported by"))).toEqual([]);
  });

  it("the webhook sends the attack alertAttack reads: none for a malformed one or a system alert", async () => {
    const malformed = await posted({ url: "http://hook" }, { ...incident, attack: { techniques: [{ id: "nope" }] } } as unknown as AlertPayload);
    expect(JSON.parse(malformed.body)).not.toHaveProperty("attack");
    const sys = await posted({ url: "http://hook" }, { ...system, attack } as AlertPayload);
    expect(JSON.parse(sys.body)).not.toHaveProperty("attack");
    expect(JSON.parse(sys.body)).toMatchObject({ kind: "system", system: system.system });
  });

  it("a system alert has none on any channel", async () => {
    const withAttack = { ...system, attack } as AlertPayload;
    expect(await syslogMessage(withAttack)).not.toContain("attack_techniques");
    expect(((await loki(withAttack)) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1]).not.toContain(
      "techniques=",
    );
    expect(await es(withAttack)).not.toHaveProperty("threat");
    expect(await es(withAttack)).not.toHaveProperty("attack");
    expect((await emailSent(withAttack)).text).not.toContain("Techniques:");
  });

  it("a payload stored without attack (an older queued alert) is sent by every sender without the field", async () => {
    for (const older of [incident, digest]) {
      expect(older).not.toHaveProperty("attack");
      const { body } = await posted({ url: "http://hook" }, older);
      expect(JSON.parse(body)).not.toHaveProperty("attack");
      const doc = (await es(older)) as Record<string, unknown>;
      expect(doc).not.toHaveProperty("attack");
      expect(doc).not.toHaveProperty("threat");
      expect(await syslogMessage(older)).not.toContain("attack_techniques");
      expect(((await loki(older)) as { streams: { values: string[][] }[] }).streams[0]!.values[0]![1]).not.toContain(
        "techniques=",
      );
      expect((await emailSent(older)).text).not.toContain("Techniques:");
    }
  });
});

describe("multipart alert email", () => {
  afterEach(() => vi.unstubAllEnvs());
  it("distinguishes digest scope, shows the sensor and explains loopback", async () => {
    vi.stubEnv("F0_CONSOLE_URL", "https://console.example/");
    const mail = await emailSent({ ...digest, tokenType: "honeypot", severity: "high",
      event: { ...event, detail: { sensor: "smb" }, sourceIp: "127.0.0.1" } });
    expect(mail.subject).toContain("[HIGH] 37 more hits on SMB honeypot");
    expect(mail.html).toContain("tunnel or proxy logs");
    expect(mail.html).toContain("2026-12-10 12:00:00 UTC");
    expect(mail.html).toContain("Latest incident");
    for (const body of [mail.html, mail.text]) expect(body).toContain("https://console.example/incidents?expanded=inc_1");
    const multi = await emailSent(tokenDigest);
    expect(multi.html).toContain("Distinct sources");
    expect(multi.html).toContain("198.51.100.4 × 20");
    expect(multi.html).not.toContain("Source IP");
  });
  it("escapes markup, isolates untrusted text and only links a configured secure console", async () => {
    vi.stubEnv("F0_CONSOLE_URL", "https://console.example");
    const a = { ...incident, incidentId: 'x&q="><img>', tokenId: "id\r\nBcc: invalid",
      event: { ...event, sourceIp: '<a href="https://bogus">click</a>', detail: { password: "never-send", sensor: "fake" } } };
    const mail = await emailSent(a);
    expect(mail.subject).not.toMatch(/[\r\n]/);
    expect(mail.html).toContain("&lt;a href=&quot;");
    expect(mail.html).toContain("expanded=x%26q%3D%22%3E%3Cimg%3E");
    expect(mail.html.match(/<a /g)).toHaveLength(1);
    expect(mail.html).not.toMatch(/<img|never-send|fake|pixel\.gif/);
    for (const origin of ["", "http://127.0.0.1", "https://user:pass@bad.example", "https://bad.example/other"]) {
      vi.stubEnv("F0_CONSOLE_URL", origin);
      expect((await emailSent(a)).html).not.toContain("<a ");
    }
  });
  it("sends one multipart message with a bounded, redacted evidence summary", async () => {
    const transport = nodemailer.createTransport({ streamTransport: true, buffer: true });
    const a = { ...incident, event: { ...event, captured: [{ name: "password", length: 10 }],
      detail: { password: "never-send" } } };
    const mail = await emailSent(a);
    expect(mail.html).toContain("Captured values omitted");
    expect(mail.html + mail.text).not.toContain("never-send");
    const raw = (await transport.sendMail(mail)).message.toString();
    expect(raw).toContain("multipart/alternative");
    expect(raw).toContain("text/plain");
    expect(raw).toContain("text/html");
  });
  it("keeps incident evidence out of system and test messages", async () => {
    vi.stubEnv("F0_CONSOLE_URL", "https://console.example");
    const sys = await emailSent(system);
    expect(sys.html).toContain("webhook responded 503");
    const test = await emailSent({ ...incident, alertId: "test", tokenType: "test" });
    expect(test.text).toContain("No incident was created");
    for (const mail of [test, sys]) expect(mail.html).not.toMatch(/<a |203\.0\.113\.9|abc234def567/);
  });
});
