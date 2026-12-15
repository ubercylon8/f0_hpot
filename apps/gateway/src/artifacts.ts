import type http from "node:http";
import type net from "node:net";
import { clientIp } from "./client-ip.js";
import QRCode from "qrcode";
import { BoundedCache } from "./bounded-cache.js";
import { isTokenId } from "./candidates.js";

const PIXEL_GIF = Buffer.from(
  "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
  "base64",
);

export interface ArtifactResponderOptions {
  gatewayOrigin: string;
  /** Base URL of the API, for internal token-config lookups. */
  apiBaseUrl: string;
  /** Shared secret authorizing gateway→API internal calls (F0_INTERNAL_SECRET). */
  apiInternalSecret?: string;
  /** Proxies whose X-Forwarded-For is believed (F0_TRUSTED_PROXIES). */
  trustedProxies: net.BlockList;
}

function apiHeaders(secret?: string): Record<string, string> {
  return secret ? { authorization: `Bearer ${secret}` } : {};
}

interface CachedConfig {
  type: string;
  config: Record<string, unknown>;
  expiresAt: number;
}

const CONFIG_TTL_MS = 60_000;

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const FAKE_CMD_OUTPUTS = new Map<string, (ip: string) => string>([
  ["ifconfig", (ip) => `eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255
lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
# request from ${ip}
`],
  ["ipconfig", (ip) => `Ethernet adapter Ethernet0:

   IPv4 Address. . . . . . . . . . . : 192.168.1.50
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.1.1
<!-- request from ${ip} -->
`],
  ["whoami", (ip) => `svc_backup
<!-- request from ${ip} -->
`],
  ["cat_etc_shadow", (ip) => `root:*:19700:0:99999:7:::
daemon:*:19700:0:99999:7:::
svc_backup:$6$rounds=...:19724:0:99999:7:::
<!-- request from ${ip} -->
`],
]);

interface CachedPage {
  body: Buffer;
  contentType: string;
  expiresAt: number;
}

/**
 * Serves token artifacts for matched requests. Mirrors the trigger rules in
 * tokens-core: `/tok/pixel.gif`, `/tok/image` (custom image), `/tok/r`
 * (redirect), `/tok/qr`, `/tok/cmd/:name`, `/tok/sqli`, `/tok/site`
 * (cloned page), `/tok/aws` and `/tok/azure[/<secret>]` (cloud events).
 */
export function artifactResponder(opts: ArtifactResponderOptions) {
  const configCache = new BoundedCache<CachedConfig>();
  const pageCache = new BoundedCache<CachedPage>();

  /** Fetch a stored file from the API and serve it (with a short cache). */
  async function serveApiFile(
    res: http.ServerResponse,
    cacheKey: string,
    url: string,
  ): Promise<boolean> {
    const cached = pageCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      res.writeHead(200, {
        "content-type": cached.contentType,
        "cache-control": "no-store",
      });
      res.end(cached.body);
      return true;
    }
    try {
      const pres = await fetch(url, {
        signal: AbortSignal.timeout(5000),
        headers: apiHeaders(opts.apiInternalSecret),
      });
      if (!pres.ok) return false;
      const body = Buffer.from(await pres.arrayBuffer());
      const entry: CachedPage = {
        body,
        contentType: pres.headers.get("content-type") ?? "application/octet-stream",
        expiresAt: Date.now() + CONFIG_TTL_MS,
      };
      pageCache.set(cacheKey, entry);
      res.writeHead(200, {
        "content-type": entry.contentType,
        "cache-control": "no-store",
      });
      res.end(body);
      return true;
    } catch {
      return false;
    }
  }

  async function lookupToken(
    tokenId: string,
  ): Promise<CachedConfig | null> {
    const hit = configCache.get(tokenId);
    if (hit && hit.expiresAt > Date.now()) return hit;
    try {
      const res = await fetch(
        `${opts.apiBaseUrl}/api/v1/tokens/${encodeURIComponent(tokenId)}/internal-config`,
        {
          signal: AbortSignal.timeout(3000),
          headers: apiHeaders(opts.apiInternalSecret),
        },
      );
      if (!res.ok) return null;
      const data = (await res.json()) as CachedConfig;
      const entry = { ...data, expiresAt: Date.now() + CONFIG_TTL_MS };
      configCache.set(tokenId, entry);
      return entry;
    } catch {
      return null;
    }
  }

  return async function respond(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<boolean> {
    const path = (req.url ?? "/").split("?")[0]!;
    const segments = path.split("/").filter(Boolean);
    if (segments.length < 2) return false;

    const [tokenId, action] = segments as [string, string];
    // The first segment goes into an API path only when it has the shape of
    // a token id. Anything else (`..`, an encoded dot, an over-long or
    // upper-case label) is answered as an unknown token is, with no lookup.
    const known = isTokenId(tokenId);
    const sourceIp = clientIp(req.socket.remoteAddress, req.headers["x-forwarded-for"], opts.trustedProxies);

    if (action === "pixel.gif") {
      res.writeHead(200, {
        "content-type": "image/gif",
        "cache-control": "no-store",
      });
      res.end(PIXEL_GIF);
      return true;
    }

    if (action === "r") {
      // Redirect to the configured target; fall back to a neutral page.
      const info = known ? await lookupToken(tokenId) : null;
      const target =
        info?.type === "fast_redirect" &&
        typeof info.config["target_url"] === "string"
          ? String(info.config["target_url"])
          : `${opts.gatewayOrigin}/landed`;
      res.writeHead(302, { location: target, "cache-control": "no-store" });
      res.end();
      return true;
    }

    if (action === "qr") {
      // Encode the full token URL, not the bare request path: a QR holding
      // "/tok/qr" is not scannable into anything that reaches the gateway.
      const png = await QRCode.toBuffer(`${opts.gatewayOrigin}${path}`, {
        width: 512,
        margin: 1,
        errorCorrectionLevel: "L",
      });
      res.writeHead(200, {
        "content-type": "image/png",
        "cache-control": "no-store",
      });
      res.end(png);
      return true;
    }

    if (action === "cmd") {
      const cmdName = segments[2] ?? "ifconfig";
      const render = FAKE_CMD_OUTPUTS.get(cmdName);
      const body =
        render !== undefined
          ? `<html><body><pre>${escapeHtml(render(sourceIp))}</pre></body></html>`
          : "<html><body><pre>command not found</pre></body></html>";
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-robots-tag": "noindex",
      });
      res.end(body);
      return true;
    }

    if (action === "site") {
      // Cloned page served from API storage; beacon inside triggers the hit.
      if (!known) return false;
      return serveApiFile(
        res,
        `site:${tokenId}`,
        `${opts.apiBaseUrl}/api/v1/tokens/${encodeURIComponent(tokenId)}/internal-page`,
      );
    }

    if (action === "image") {
      // Operator-uploaded custom image, served from API storage.
      if (!known) return false;
      return serveApiFile(
        res,
        `img:${tokenId}`,
        `${opts.apiBaseUrl}/api/v1/tokens/${encodeURIComponent(tokenId)}/internal-image`,
      );
    }

    if (action === "aws" || action === "azure") {
      // The cloud paths (an EventBridge API destination, an Azure Monitor
      // action group webhook): accept anything. The body was read, or
      // refused with 413, 408 or 503, by the HTTP listener before this
      // (cloud-body.ts); the secret is never echoed.
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"accepted":true}');
      return true;
    }

    if (action === "sqli") {
      // Decoy "vulnerable" search page so scanners keep probing.
      res.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-robots-tag": "noindex",
      });
      res.end(
        `<html><body><h1>Search</h1>` +
          `<form><input name="q" placeholder="Search..."><button>Go</button></form>` +
          `<p>No results.</p></body></html>`,
      );
      return true;
    }

    return false;
  };
}
