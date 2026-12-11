/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { SendError, TransportError } from "./types.js";

/** How long one sender request may take, connect to last byte of the answer's head. */
export const RECEIVER_TIMEOUT_MS = 10_000;
/** Characters of a receiver's reply a failure may quote (shown in the console only). */
const REPLY_QUOTE_CHARS = 200;

/**
 * POSTs `body` to an operator-configured receiver. Redirects are not
 * followed: a 3xx is a failed delivery. No error this throws holds the URL
 * or any part of it (a hook URL can be a bearer credential): an unparsable
 * URL, a refused URL and a failed connection are reported in fixed words.
 */
export async function postToReceiver(
  kind: string,
  url: string,
  init: { headers: Record<string, string>; body: string | Buffer },
): Promise<Response> {
  let target: URL;
  try {
    target = new URL(url);
  } catch {
    throw new SendError(`${kind} url is not a valid http(s) url`);
  }
  if (target.protocol !== "http:" && target.protocol !== "https:") {
    throw new SendError(`${kind} url is not a valid http(s) url`);
  }
  let res: Response;
  try {
    res = await fetch(target, {
      method: "POST",
      headers: init.headers,
      body: init.body,
      redirect: "manual",
      signal: AbortSignal.timeout(RECEIVER_TIMEOUT_MS),
    });
  } catch (err) {
    throw new TransportError(kind, err);
  }
  if (res.status >= 300 && res.status <= 399) {
    await discard(res);
    throw new SendError(`refused redirect (HTTP ${res.status})`, res.status);
  }
  return res;
}

/** Releases an answer's body unread. */
export async function discard(res: Response): Promise<void> {
  try {
    await res.body?.cancel();
  } catch {
    // Already gone.
  }
}

/**
 * Parts of the channel URL shorter than this are not scrubbed: a segment or
 * name of one to three characters (`v1`, `api`, `en`) carries no secret
 * worth the name and matches ordinary words, so removing it everywhere
 * would shred the reply the operator needs to read.
 */
const MIN_SCRUB_CHARS = 4;
/**
 * A run of this many characters of a longer secret-bearing part, still found
 * after scrubbing, is a partial echo: the reply is withheld. Shorter runs
 * would match ordinary words too often, and give away at most seven
 * characters of a part.
 */
const PARTIAL_ECHO_CHARS = 8;
/** What `last_error` quotes instead of a reply that may still echo the URL. */
export const REPLY_WITHHELD = "reply withheld";
/**
 * The most bytes of a receiver's reply read for a quote: far more than the
 * 200 characters kept, and a bound on memory whatever the receiver sends.
 * The rest is never read; the connection is cancelled.
 */
export const REPLY_READ_MAX_BYTES = 64 * 1024;
/**
 * A channel URL longer than this, or with more scrubbable parts than
 * MAX_SCRUB_PARTS, is not scrubbed: the reply is withheld. A real hook URL
 * has a handful of segments and query pairs; the caps bound the work (one
 * small pattern per part, over at most REPLY_READ_MAX_BYTES of text) and
 * keep every pattern far below the engine's size limit.
 */
const MAX_SCRUB_URL_CHARS = 8192;
const MAX_SCRUB_PARTS = 256;

/**
 * What a sender sent with its request or holds in its config, which a
 * reply quoted in `last_error` must not show (see `scrubbedReply`).
 */
export interface SentCredentials {
  /**
   * Secret values, each in every form it was sent (a password, a Basic
   * value, an AUTH argument). Replaced by `[redacted]` wherever echoed; a
   * run of PARTIAL_ECHO_CHARS of one still found withholds the reply, and
   * one shorter than MIN_SCRUB_CHARS withholds it outright, since replacing
   * it would shred ordinary words and show which characters it is.
   */
  secrets?: readonly string[];
  /**
   * Values sent beside a secret that are not secret alone (an encoded user
   * name): replaced where echoed whole, nothing more.
   */
  sent?: readonly string[];
}

/**
 * The first characters of a receiver's reply, for `last_error`, scrubbed of
 * the channel URL and of `credentials`: a receiver may echo the request's
 * headers in its error page (see `scrubbedReply`).
 */
export async function quotedReply(
  res: Response,
  channelUrl: string,
  credentials: SentCredentials = {},
): Promise<string> {
  let text: string;
  try {
    text = await readCapped(res, REPLY_READ_MAX_BYTES);
  } catch {
    return "(reply unreadable)";
  }
  return scrubbedReply(text, channelUrl, credentials);
}

/**
 * At most `maxBytes` of `res`'s body, decoded as UTF-8; the rest is not
 * read and the body is cancelled, which closes the connection.
 */
export async function readCapped(res: Response, maxBytes: number): Promise<string> {
  const reader = res.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      const take = value.subarray(0, maxBytes - total);
      chunks.push(take);
      total += take.length;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

/** `raw`, and what it decodes to as a URL component and as a form value. */
function decodings(raw: string): string[] {
  const out = [raw];
  for (const decode of [(x: string) => decodeURIComponent(x), (x: string) => decodeURIComponent(x.replace(/\+/g, " "))]) {
    try {
      out.push(decode(raw));
    } catch {
      // Not valid percent-encoding: the raw form stands alone.
    }
  }
  return out;
}

/**
 * The parts of a channel URL a reply must not quote. `secret` holds the
 * parts that may carry a credential (every path segment, every query name
 * and value, the user information), raw and decoded; `all` adds the whole
 * URL and its larger pieces, and the host.
 */
function urlParts(url: string): { all: string[]; secret: string[] } {
  const all = new Set<string>();
  const secret = new Set<string>();
  const add = (into: Set<string>[], raw: string) => {
    for (const d of decodings(raw)) {
      if (d.length < MIN_SCRUB_CHARS) continue;
      for (const set of into) set.add(d);
    }
  };
  const both = [all, secret];
  add([all], url);
  try {
    const u = new URL(url);
    for (const p of [u.href, u.host, u.hostname, `${u.pathname}${u.search}`, u.pathname, u.search, u.search.slice(1)]) {
      add([all], p);
    }
    add(both, u.username);
    add(both, u.password);
    for (const seg of u.pathname.split("/")) add(both, seg);
    for (const pair of `${u.search.slice(1)}&${u.hash.slice(1)}`.split("&")) {
      add(both, pair);
      const eq = pair.indexOf("=");
      if (eq !== -1) {
        add(both, pair.slice(0, eq));
        add(both, pair.slice(eq + 1));
      }
    }
  } catch {
    // Not a URL: every piece between separators is treated as secret.
    for (const piece of url.split(/[/?&=#@:]/)) add(both, piece);
  }
  return { all: [...all], secret: [...secret] };
}

/** Each value as sent and as a JSON string would hold it; none empty. */
function forms(values: readonly string[]): string[] {
  const out = new Set<string>();
  for (const v of values) {
    if (v.length === 0) continue;
    out.add(v);
    out.add(JSON.stringify(v).slice(1, -1));
  }
  return [...out];
}

/**
 * The first characters of `text` for `last_error`. Every secret and sent
 * value in `credentials` the text echoes (as sent or JSON-escaped, in any
 * case) is replaced by `[redacted]`, then every part of `url` (raw or
 * decoded, in any case) by `[url]`, both before the text is cut. The whole
 * reply is withheld instead when a secret is shorter than MIN_SCRUB_CHARS,
 * or when a secret or a secret-bearing part of the URL, or a run of
 * PARTIAL_ECHO_CHARS of one, can still be found, in the text as cut or in
 * a copy of it with SMTP line prefixes and all whitespace removed. Never throws: any
 * failure, and a URL past the caps, withholds the reply. `url` may be empty
 * for a sender that has none.
 */
export function scrubbedReply(text: string, url: string, credentials: SentCredentials = {}): string {
  try {
    return scrub(text, url, credentials);
  } catch {
    return REPLY_WITHHELD;
  }
}

function scrub(text: string, url: string, credentials: SentCredentials): string {
  if (url.length > MAX_SCRUB_URL_CHARS) return REPLY_WITHHELD;
  const rawSecrets = (credentials.secrets ?? []).filter((c) => c.length > 0);
  if (rawSecrets.some((c) => c.length < MIN_SCRUB_CHARS)) return REPLY_WITHHELD;
  const secrets = forms(rawSecrets);
  const sent = forms((credentials.sent ?? []).filter((c) => c.length >= MIN_SCRUB_CHARS));
  const parts = urlParts(url);
  const all = parts.all;
  const secret = [...parts.secret, ...secrets];
  if (all.length + secrets.length + sent.length > MAX_SCRUB_PARTS) return REPLY_WITHHELD;
  const escape = (p: string) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // One small pattern per part, longest first, so a longer part is
  // replaced before a shorter part inside it; the credentials first, so a
  // URL part inside one cannot break it apart.
  let out = text;
  for (const credential of [...secrets, ...sent].sort((a, b) => b.length - a.length)) {
    out = out.replace(new RegExp(escape(credential), "gi"), "[redacted]");
  }
  for (const part of [...all].sort((a, b) => b.length - a.length)) {
    out = out.replace(new RegExp(escape(part), "gi"), "[url]");
  }
  const quoted = out.slice(0, REPLY_QUOTE_CHARS);
  // Searched as quoted, and joined up: an SMTP server may quote an AUTH
  // argument a few characters a line, each line led by its reply code (and
  // an enhanced status code), which a reader can put back together.
  const haystacks = [quoted, quoted.replace(SMTP_CONTINUATION, "").replace(/\s+/g, "")].map((h) => h.toLowerCase());
  for (const part of secret) {
    const p = part.toLowerCase();
    const run = Math.min(p.length, PARTIAL_ECHO_CHARS);
    for (let i = 0; i + run <= p.length; i += 1) {
      const piece = p.slice(i, i + run);
      if (haystacks.some((h) => h.includes(piece))) return REPLY_WITHHELD;
    }
  }
  return quoted;
}

/** The start of an SMTP reply's next line: a newline, the code, a space or dash, maybe an enhanced status code. */
const SMTP_CONTINUATION = /\r?\n\d{3}[ -](?:\d\.\d{1,3}\.\d{1,3}\s+)?/g;
