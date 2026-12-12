/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type http from "node:http";
import { CLOUD_SECRET_HEADER, EVENT_CAPS } from "@f0/deception-shared";

/**
 * Node's `maxHeaderSize` for the HTTP listener: the most bytes of request
 * line plus header names and values it parses (separators and line ends
 * are not counted, so the head on the wire may be several times this: a
 * head of many one-character headers, about 48 KB, still fits). A request
 * over it is answered 431 and becomes no event. Set explicitly, so the
 * bound does not move with Node's default.
 */
export const MAX_HEADER_BYTES = 16 * 1024;

/** Cut a string to `max` characters; `undefined` stays `undefined`. */
export function cap(value: string | undefined, max: number): string | undefined {
  return value === undefined ? undefined : value.slice(0, max);
}

/**
 * Request headers as the API's schema wants them: the first 32, one string
 * each (array values joined with ", "), each cut to 1 024 characters. The
 * gateway must do this itself: the API refuses an over-cap event outright
 * and the forward queue treats that refusal as final. The cloud secret's
 * header (`x-api-key`) is never one of them, on any path: on the AWS cloud
 * path it travels only as `detail.cloud_secret` (cloud-body.ts).
 */
export function capHeaders(headers: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  let count = 0;
  for (const [name, value] of Object.entries(headers)) {
    if (count >= EVENT_CAPS.headers) break;
    if (value === undefined || name === CLOUD_SECRET_HEADER) continue;
    const joined = Array.isArray(value) ? value.join(", ") : value;
    out[name] = joined.slice(0, EVENT_CAPS.headerValue);
    count += 1;
  }
  return out;
}
