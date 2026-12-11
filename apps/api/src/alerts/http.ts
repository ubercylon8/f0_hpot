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
 * The first characters of a receiver's reply, for `last_error`, with every
 * part of the channel's URL path, query and user information that the reply
 * echoes replaced by `[url]`.
 */
export async function quotedReply(res: Response, channelUrl: string): Promise<string> {
  let text: string;
  try {
    text = await res.text();
  } catch {
    return "(reply unreadable)";
  }
  return withoutUrlParts(text, channelUrl).slice(0, REPLY_QUOTE_CHARS);
}

/** `text` with the parts of `url` that may carry a secret replaced by `[url]`. */
export function withoutUrlParts(text: string, url: string): string {
  const parts = new Set<string>([url]);
  try {
    const u = new URL(url);
    const add = (p: string) => {
      if (p.length >= 4) parts.add(p);
    };
    add(u.href);
    add(`${u.pathname}${u.search}`);
    add(u.pathname);
    add(u.search);
    add(u.search.slice(1));
    add(u.username);
    add(u.password);
    for (const seg of u.pathname.split("/")) {
      add(seg);
      try {
        add(decodeURIComponent(seg));
      } catch {
        // Not percent-encoded text.
      }
    }
    for (const [, v] of u.searchParams) add(v);
  } catch {
    // Not a URL: only the text as configured is removed.
  }
  let out = text;
  for (const p of [...parts].sort((a, b) => b.length - a.length)) out = out.split(p).join("[url]");
  return out;
}
