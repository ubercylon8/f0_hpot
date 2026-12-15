import dgram from "node:dgram";
import packet from "dns-packet";
import { EVENT_CAPS, type TriggerEvent } from "@f0/deception-shared";

export interface DnsServerOptions {
  port: number;
  host: string;
  /** Domains this gateway is authoritative for, e.g. ["tokens.example.com"]. */
  baseDomains: string[];
  onEvent(event: TriggerEvent): void;
  /** Test seam: how responses are encoded. Defaults to `packet.encode`. */
  encode?: typeof packet.encode;
}

let lastDropLog = -Infinity;
/** One line a minute at most: a flood of bad queries must not become a log flood. */
function logDrop(err: unknown): void {
  const now = Date.now();
  if (now - lastDropLog < 60_000) return;
  lastDropLog = now;
  console.error(`dns: dropped a query (${err instanceof Error ? err.message : String(err)})`);
}

/**
 * Minimal authoritative DNS server: answers every query for the configured
 * base domains (and subdomains) with a fixed A record, and emits a
 * TriggerEvent so token rules can match on the query name.
 *
 * Queries outside our domains get REFUSED — we are not a resolver.
 */
export function startDnsServer(opts: DnsServerOptions): dgram.Socket {
  const sock = dgram.createSocket("udp4");

  const encode = opts.encode ?? packet.encode;

  sock.on("message", (msg, rinfo) => {
    try {
      let query: packet.Packet;
      try {
        query = packet.decode(msg);
      } catch {
        return;
      }
      // Exactly one question or no answer: echoing several would let a small
      // spoofed query draw a large response, and encoding them costs CPU.
      if (query.questions?.length !== 1) {
        logDrop(new Error(`${query.questions?.length ?? 0} questions`));
        return;
      }
      const question = query.questions[0]!;

      const qname = question.name.toLowerCase().replace(/\.$/, "");
      const isOurs = opts.baseDomains.some(
        (d) => qname === d || qname.endsWith(`.${d}`),
      );

      if (isOurs) {
        opts.onEvent({
          kind: "dns",
          // Candidate token ids; tokens-core does label-aware matching.
          tokenHint: extractTokenHints(qname, opts.baseDomains)[0] ?? "",
          timestamp: new Date().toISOString(),
          sourceIp: rinfo.address,
          sourcePort: rinfo.port,
          dns: { queryName: qname.slice(0, EVENT_CAPS.dnsName), queryType: String(question.type).toUpperCase() },
        });
      }

      const response: packet.Packet = {
        id: query.id,
        type: "response",
        // Echo RD, never offer recursion. Only our delegated zones are authoritative.
        flags: ((query.flags ?? 0) & packet.RECURSION_DESIRED) | (isOurs ? packet.AUTHORITATIVE_ANSWER : 0x0005),
        questions: [question],
        answers:
          isOurs && question.type === "A"
            ? [
                {
                  name: question.name,
                  type: "A",
                  class: "IN",
                  ttl: 60,
                  data: opts.host,
                },
              ]
            : [],
      };
      const buf = encode(response);
      sock.send(buf, rinfo.port, rinfo.address);
    } catch (err) {
      logDrop(err);
    }
  });

  sock.on("error", (err) => {
    throw err;
  });

  sock.bind(opts.port, "0.0.0.0");
  return sock;
}

/**
 * `abc123.sub.tokens.example.com` -> candidate token ids: every label
 * before the base domain, since a DNS token may sit at any depth.
 */
export function extractTokenHints(
  qname: string,
  baseDomains: string[],
): string[] {
  for (const domain of baseDomains) {
    if (qname === domain) continue;
    if (qname.endsWith(`.${domain}`)) {
      return qname.slice(0, -(domain.length + 1)).split(".");
    }
  }
  return [];
}
