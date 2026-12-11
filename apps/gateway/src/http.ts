import http from "node:http";
import type net from "node:net";
import type { TriggerEvent } from "@f0/deception-shared";
import { resolveClient } from "./client-ip.js";
import { cap, capHeaders, MAX_HEADER_BYTES } from "./event-caps.js";
import { EVENT_CAPS } from "@f0/deception-shared";

export interface HttpServerOptions {
  port: number;
  baseDomains: string[];
  /** Proxies whose X-Forwarded-For is believed (F0_TRUSTED_PROXIES). */
  trustedProxies: net.BlockList;
  /** Called for every request that belongs to one of our token domains. */
  onEvent(event: TriggerEvent): void;
  /**
   * Serves the actual artifact response (pixel gif, redirect, document...).
   * Return false if the request should be answered with a generic 404.
   */
  respond(req: http.IncomingMessage, res: http.ServerResponse): Promise<boolean>;
}

/** How long the 431 for an over-long head may take to write before the connection is destroyed. */
const REFUSAL_WRITE_TIMEOUT_MS = 1_000;

/**
 * Catch-all HTTP listener for token trigger URLs. Every request under a
 * configured base domain is normalized into a TriggerEvent and then handed
 * to `respond` for artifact delivery.
 *
 * Hardening: strict size caps, trusts only F0_TRUSTED_PROXIES, no dynamic file access.
 */
export function startHttpServer(opts: HttpServerOptions): http.Server {
  const server = http.createServer({ maxHeaderSize: MAX_HEADER_BYTES }, async (req, res) => {
    const host = (req.headers.host ?? "").toLowerCase().split(":")[0] ?? "";
    const isOurs = opts.baseDomains.some(
      (d) => host === d || host.endsWith(`.${d}`),
    );

    if (!isOurs) {
      res.writeHead(421, { "content-type": "text/plain" });
      res.end("misdirected request");
      return;
    }

    const { ip: sourceIp, forwarded } = resolveClient(
      req.socket.remoteAddress,
      req.headers["x-forwarded-for"],
      opts.trustedProxies,
    );
    const event: TriggerEvent = {
      kind: "http",
      tokenHint:
        extractTokenHints(host, opts.baseDomains)[0] ?? "",
      timestamp: new Date().toISOString(),
      sourceIp,
      // The peer's port belongs to the proxy when the address was forwarded.
      sourcePort: forwarded ? undefined : req.socket.remotePort,
      http: {
        method: req.method ?? "?",
        host: host.slice(0, EVENT_CAPS.dnsName),
        path: (req.url ?? "/").slice(0, EVENT_CAPS.path),
        userAgent: cap(req.headers["user-agent"], EVENT_CAPS.headerValue),
        referer: cap(req.headers.referer, EVENT_CAPS.headerValue),
        acceptLanguage: cap(req.headers["accept-language"], EVENT_CAPS.headerValue),
        headers: capHeaders(req.headers),
      },
    };
    opts.onEvent(event);

    let served = false;
    try {
      served = await opts.respond(req, res);
    } catch {
      served = false;
    }
    if (!served && !res.writableEnded) {
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("not found");
    }
  });

  // No header-count limit here: Node refuses a request over `maxHeadersCount`
  // as a header overflow (the 431 below), so the trigger would never become
  // an event. MAX_HEADER_BYTES bounds the parser; `capHeaders` keeps 32.
  server.maxHeadersCount = 0;
  server.on("clientError", (err: NodeJS.ErrnoException, socket) => {
    // A head over MAX_HEADER_BYTES is told so; any other malformed request
    // is dropped without an answer.
    // The connection is then closed from this side: a peer that keeps its
    // side open would otherwise hold it until Node's header-timeout sweep.
    if (err.code === "HPE_HEADER_OVERFLOW" && socket.writable) {
      const stop = setTimeout(() => socket.destroy(), REFUSAL_WRITE_TIMEOUT_MS);
      stop.unref();
      socket.end("HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", () => {
        clearTimeout(stop);
        socket.destroy();
      });
      return;
    }
    socket.destroy();
  });
  return server;
}

/** `abc123.tokens.example.com` -> candidate token ids (any label depth). */
export function extractTokenHints(
  host: string,
  baseDomains: string[],
): string[] {
  for (const domain of baseDomains) {
    if (host === domain) continue;
    if (host.endsWith(`.${domain}`)) {
      return host.slice(0, -(domain.length + 1)).split(".");
    }
  }
  return [];
}
