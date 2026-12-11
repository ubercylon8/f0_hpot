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
 * The first characters of a receiver's reply, for `last_error`, scrubbed of
 * the channel URL (see `scrubbedReply`).
 */
export async function quotedReply(res: Response, channelUrl: string): Promise<string> {
  let text: string;
  try {
    text = await res.text();
  } catch {
    return "(reply unreadable)";
  }
  return scrubbedReply(text, channelUrl);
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

/**
 * The first characters of `text` for `last_error`. Every part of `url` the
 * text echoes (raw or decoded, in any case) is replaced by `[url]`; if a
 * secret-bearing part, or a run of PARTIAL_ECHO_CHARS of one, can still be
 * found, the whole reply is withheld instead.
 */
export function scrubbedReply(text: string, url: string): string {
  const { all, secret } = urlParts(url);
  const escape = (p: string) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern =
    all.length === 0 ? null : new RegExp([...all].sort((a, b) => b.length - a.length).map(escape).join("|"), "gi");
  const quoted = (pattern ? text.replace(pattern, "[url]") : text).slice(0, REPLY_QUOTE_CHARS);
  const haystack = quoted.toLowerCase();
  for (const part of secret) {
    const p = part.toLowerCase();
    const run = Math.min(p.length, PARTIAL_ECHO_CHARS);
    for (let i = 0; i + run <= p.length; i += 1) {
      if (haystack.includes(p.slice(i, i + run))) return REPLY_WITHHELD;
    }
  }
  return quoted;
}
