import { bearerDetail, simulateMcp } from "./developer.js";
import http from "node:http";
import type net from "node:net";
import type { TriggerEvent } from "@f0/deception-shared";
import { resolveClient } from "./client-ip.js";
import { cap, capHeaders, MAX_HEADER_BYTES } from "./event-caps.js";
import { CLOUD_SECRET_HEADER, EVENT_CAPS, tokenIdSchema } from "@f0/deception-shared";
import { cloudDetail, cloudPath, cloudPathPrefix, cloudSourceKey, readCloudBody, type CloudPath } from "./cloud-body.js";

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
  /**
   * Called when a cloud request's handling threw (it was answered 400 and
   * made no event). Given nothing of the request or the error, so that no
   * part of either, a presented secret included, can reach a log line.
   */
  onHandlerError?(): void;
}

/** How long a refusal (431, or a cloud body's 400, 408, 413 or 503) may take to write before the connection is destroyed. */
const REFUSAL_WRITE_TIMEOUT_MS = 1_000;

const REFUSAL_TEXT: Record<400 | 408 | 413 | 503, string> = {
  400: "bad request",
  408: "request timeout",
  413: "payload too large",
  503: "service unavailable",
};

/**
 * Answers `status` and closes the connection once the answer is written
 * (or after REFUSAL_WRITE_TIMEOUT_MS if the peer does not take it), so an
 * unread or partly read body is never read on or kept.
 */
function refuse(req: http.IncomingMessage, res: http.ServerResponse, status: keyof typeof REFUSAL_TEXT): void {
  const socket = req.socket;
  const stop = setTimeout(() => socket.destroy(), REFUSAL_WRITE_TIMEOUT_MS);
  stop.unref?.();
  const text = REFUSAL_TEXT[status];
  res.writeHead(status, {
    "content-type": "text/plain",
    "content-length": String(Buffer.byteLength(text)),
    connection: "close",
  });
  res.end(text, () => {
    clearTimeout(stop);
    socket.destroy();
  });
}

/** A header's one value: repeated values joined, as Node does for unknown names. */
function headerText(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v.join(", ") : v;
}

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
    const hostLabels = extractTokenHints(host, opts.baseDomains);
    // Under a cloud provider segment (`/<first>/aws`, `/<first>/azure`),
    // nothing that follows is forwarded, whatever the shape.
    const cloudPrefix = cloudPathPrefix(req.url ?? "/");
    const event: TriggerEvent = {
      kind: "http",
      tokenHint: hostLabels[0] ?? "",
      timestamp: new Date().toISOString(),
      sourceIp,
      // The peer's port belongs to the proxy when the address was forwarded.
      sourcePort: forwarded ? undefined : req.socket.remotePort,
      http: {
        method: req.method ?? "?",
        host: host.slice(0, EVENT_CAPS.dnsName),
        path: (cloudPrefix?.path ?? req.url ?? "/").slice(0, EVENT_CAPS.path),
        userAgent: cap(req.headers["user-agent"], EVENT_CAPS.headerValue),
        referer: cap(req.headers.referer, EVENT_CAPS.headerValue),
        acceptLanguage: cap(req.headers["accept-language"], EVENT_CAPS.headerValue),
        headers: capHeaders(req.headers),
      },
    };

    // Reserve these prefixes before generic forwarding. Never include client
    // headers, query strings, operation paths or input data in decoy events.
    const [id, service, ...suffix] = (req.url ?? "").split(/[?#]/, 1)[0]!.split("/").slice(1);
    if ((service === "mcp" || service === "bearer" || service === "kube") && id && tokenIdSchema.safeParse(id).success) {
      const emit = (detail: Record<string, unknown>) => opts.onEvent({
        ...event, tokenHint: id, detail,
        http: { method: req.method ?? "?", host: host.slice(0, EVENT_CAPS.dnsName), path: `/${id}/${service}` },
      });
      res.setHeader("cache-control", "no-store");
      try {
        if (!opts.baseDomains.includes(host)) {
          res.writeHead(404).end();
        } else if (service === "bearer" || service === "kube") {
          emit(bearerDetail(req.headers.authorization));
          res.writeHead(401).end();
        } else if (req.method !== "POST" || suffix.length) {
          // Streamable HTTP clients can open an optional SSE stream at startup.
          // Refuse it without generating a second discovery alert.
          if (req.method !== "GET" || !req.headers.accept?.includes("text/event-stream")) {
            emit({ event: "probe" });
          }
          res.writeHead(405, { allow: "POST" }).end();
        } else {
          const body = await readCloudBody(req, cloudSourceKey(sourceIp), "mcp");
          if (body.refusal) return refuse(req, res, body.refusal);
          const result = simulateMcp(body.json);
          if (result.stage) emit({ event: result.stage });
          if (result.reply === undefined) res.writeHead(result.status).end();
          else res.writeHead(result.status, { "content-type": "application/json" }).end(JSON.stringify(result.reply));
        }
      } catch {
        if (!res.headersSent) refuse(req, res, 400);
        else res.destroy();
        opts.onHandlerError?.();
      }
      return;
    }

    // Cloud events also wait for the bounded body reader. Everything else is as before: no body, the event
    // first, then the artifact. A cloud path is one only when its token id
    // is one the event can be for (a request to a base domain itself, or a
    // host label naming the same id): an event on another host's token
    // gets no body and no presented secret.
    const cloud = cloudPath(req.url ?? "/");
    if (cloud && (opts.baseDomains.includes(host) || hostLabels.includes(cloud.tokenId))) {
      await serveCloud(req, res, cloud, event, cloudSourceKey(sourceIp));
      return;
    }

    opts.onEvent(event);
    await serveArtifact(req, res);
  });

  async function serveArtifact(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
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
  }

  /**
   * A cloud path: read the body (bounded, cloud-body.ts), then forward the
   * event with the secret taken out of the path and headers and put in
   * `detail.cloud_secret` alone. A refused body (413, 408, 503) is still an
   * event, sent once the answer is written. A throw anywhere here answers
   * 400 and makes no event.
   */
  async function serveCloud(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    cloud: CloudPath,
    event: TriggerEvent,
    sourceKey: string,
  ): Promise<void> {
    try {
      const body = await readCloudBody(req, sourceKey);
      const presented = cloud.provider === "aws" ? headerText(req.headers[CLOUD_SECRET_HEADER]) : cloud.pathSecret;
      const cloudEvent: TriggerEvent = {
        ...event,
        http: { ...event.http!, path: cloud.path },
        detail: cloudDetail(cloud.provider, body, presented),
      };
      if (body.refusal !== undefined) {
        if (!res.writableEnded) refuse(req, res, body.refusal);
        opts.onEvent(cloudEvent);
        return;
      }
      opts.onEvent(cloudEvent);
      await serveArtifact(req, res);
    } catch {
      opts.onHandlerError?.();
      if (!res.headersSent) refuse(req, res, 400);
      else req.socket.destroy();
    }
  }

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
