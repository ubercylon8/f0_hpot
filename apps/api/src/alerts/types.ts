/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { AlertPayload as SharedAlertPayload, TriggerEvent } from "@f0/deception-shared";

/**
 * The alert every sender receives: the shared wire shape, with `event`
 * narrowed to the trigger event the senders read fields from.
 */
export type AlertPayload = Omit<SharedAlertPayload, "event"> & { event: TriggerEvent };

export interface AlertSender {
  /** Deliver the alert. Throws on failure. */
  send(config: Record<string, unknown>, alert: AlertPayload): Promise<void>;
}

/**
 * A failed delivery, with the receiver's HTTP status when it answered.
 * The status decides whether the failure blocks the channel's queue
 * (see `blocksQueue`). Its message is what `last_error` records, so a
 * sender builds it from words it chose; `cause` (never stored) lets
 * `failureClass` read the underlying error's code.
 *
 * Every failure a sender expects is a SendError. Anything else reaching
 * the worker or the test route is unexpected: its message is not stored
 * or returned (see `unexpectedFailure`).
 */
export class SendError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    cause?: unknown,
  ) {
    super(message, cause === undefined ? undefined : { cause });
    this.name = "SendError";
  }
}

/**
 * The fixed text stored and returned for an exception a sender did not
 * expect (not a SendError): its message may hold anything, the channel URL
 * included, so only the error's constructor name is kept.
 */
export function unexpectedFailure(kind: string, err: unknown): string {
  const name =
    err !== null && typeof err === "object" && typeof err.constructor?.name === "string" ? err.constructor.name : "";
  return `${kind} sender failed unexpectedly (${/^[A-Za-z][A-Za-z0-9_]{0,40}$/.test(name) ? name : "Error"})`;
}

/** The stack frames of `err` without its message, for a server log line. */
export function stackFrames(err: unknown): string {
  const stack = err instanceof Error && typeof err.stack === "string" ? err.stack : "";
  return stack
    .split("\n")
    .filter((line) => /^\s+at /.test(line))
    .join("\n");
}

/**
 * The sender could not build its message from the stored payload. The
 * endpoint was never contacted, so the failure says nothing about it and
 * does not block the channel's queue (see `blocksQueue`).
 */
export class RenderError extends SendError {
  constructor(message: string) {
    super(message);
    this.name = "RenderError";
  }
}

/**
 * The request never got an answer (refused, timed out, TLS, a URL fetch
 * would not take). The message names the class and, for `other`, the error
 * code only: never the URL, which may itself be a credential, and never the
 * underlying error's text, which can quote it.
 */
export class TransportError extends SendError {
  readonly reasonClass: string;

  constructor(kind: string, cause: unknown) {
    const reasonClass = failureClass(cause);
    const code = reasonClass === "other" ? errorCode(cause) : undefined;
    super(`${kind} request failed: ${reasonClass}${code ? ` (${code})` : ""}`);
    this.name = "TransportError";
    this.reasonClass = reasonClass;
  }
}

const TLS_CODES = new Set([
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
]);
const TIMEOUT_CODES = new Set(["UND_ERR_CONNECT_TIMEOUT", "UND_ERR_HEADERS_TIMEOUT", "UND_ERR_BODY_TIMEOUT", "ETIMEDOUT"]);

/** `err`, its causes and the members of an AggregateError, a few levels deep. */
function errorChain(err: unknown): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  const visit = (e: unknown, depth: number) => {
    if (depth > 4 || e === null || typeof e !== "object" || out.includes(e as Record<string, unknown>)) return;
    const rec = e as Record<string, unknown>;
    out.push(rec);
    visit(rec["cause"], depth + 1);
    const members = rec["errors"];
    if (Array.isArray(members)) for (const m of members.slice(0, 4)) visit(m, depth + 1);
  };
  visit(err, 0);
  return out;
}

/** A Node or undici error code in the chain: a fixed identifier, safe to show. */
function errorCode(err: unknown): string | undefined {
  for (const e of errorChain(err)) {
    const code = e["code"];
    if (typeof code === "string" && /^[A-Z][A-Z0-9_]{1,40}$/.test(code)) return code;
  }
  return undefined;
}

/**
 * What kind of failure `err` is, in words the API chose: `refused redirect`,
 * `HTTP <status>`, `timeout`, `connection refused`, `TLS error` or `other`.
 * System alerts and channel health say this, never the receiver's reply.
 */
export function failureClass(err: unknown): string {
  if (err instanceof TransportError) return err.reasonClass;
  if (err instanceof SendError && err.status !== undefined) {
    return err.status >= 300 && err.status <= 399 ? "refused redirect" : `HTTP ${err.status}`;
  }
  const chain = errorChain(err);
  const codes = chain.map((e) => e["code"]).filter((c): c is string => typeof c === "string");
  if (chain.some((e) => e["name"] === "AbortError" || e["name"] === "TimeoutError") || codes.some((c) => TIMEOUT_CODES.has(c))) {
    return "timeout";
  }
  if (codes.includes("ECONNREFUSED")) return "connection refused";
  if (
    codes.some(
      (c) => c.startsWith("ERR_TLS") || c.startsWith("ERR_SSL") || c.startsWith("CERT_") || TLS_CODES.has(c),
    )
  ) {
    return "TLS error";
  }
  return "other";
}
