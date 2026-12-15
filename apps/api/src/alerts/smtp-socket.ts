/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { Socket } from "node:net";

/**
 * The most bytes the email sender reads from an SMTP server in one session,
 * TLS handshake included. A session reads a few kilobytes: the greeting, two
 * EHLO answers, a certificate chain, one reply per command. nodemailer keeps
 * an unfinished reply in one growing string and re-reads it for every line,
 * so a server sending tens of thousands of continuation lines would hold the
 * event loop for seconds to minutes.
 */
export const SMTP_READ_MAX_BYTES = 32 * 1024;

/**
 * The longest an SMTP session may take, connection included: under the
 * worker's send timeout (15 s), so the failure says why, and a bound for the
 * send-test route, which has no timeout of its own. nodemailer alone waits
 * ten minutes for an idle server.
 */
export const SMTP_SESSION_MAX_MS = 12_000;

/** How often the byte count is checked once TLS reads the connection itself. */
const TLS_CHECK_MS = 20;

export interface GuardedSmtpSocket {
  /** Not yet connected: handed to nodemailer as its `socket` option. */
  socket: Socket;
  /**
   * Rejects, with the reason, when the session is stopped: the server sent
   * more than SMTP_READ_MAX_BYTES, the session outlived SMTP_SESSION_MAX_MS,
   * or a handler threw while a chunk of the server's answer was handled.
   * Never resolves; never rejects after `dispose`.
   */
  failed: Promise<never>;
  /** Why the session was stopped, once it was; undefined until then. */
  failure(): Error | undefined;
  /** Ends the guard and the connection once the send has settled. */
  dispose(): void;
}

/**
 * A socket for nodemailer's SMTP client that a server's answer cannot use
 * to stop the API. nodemailer handles each chunk synchronously in the
 * socket's `data` event, so a fault in it (one was a server offering only
 * XOAUTH2) would be an uncaught exception. Here every event of the socket
 * is emitted under a catch, and each plaintext chunk is counted before any
 * handler sees it. After STARTTLS the TLS layer reads the connection
 * directly: its byte count is then checked every TLS_CHECK_MS, and a fault
 * in a handler of the TLS socket is not caught here (the server there has
 * passed certificate checks).
 */
export function guardedSmtpSocket(): GuardedSmtpSocket {
  let reject: (err: Error) => void = () => undefined;
  const failed = new Promise<never>((_, r) => {
    reject = r;
  });
  // Nothing may be left unhandled when no one awaits it.
  failed.catch(() => undefined);
  let done = false;
  let reason: Error | undefined;

  const socket = new GuardSocket((err) => stop(err));
  // After STARTTLS nodemailer listens to the TLS socket only: an error on
  // the plain one must still have a listener.
  socket.on("error", () => undefined);

  const deadline = setTimeout(() => {
    const err = new Error(`the SMTP session took longer than ${SMTP_SESSION_MAX_MS / 1000} s`);
    // failureClass reads the name: the class is `timeout`.
    err.name = "TimeoutError";
    stop(err);
  }, SMTP_SESSION_MAX_MS);
  const tlsCheck = setInterval(() => {
    if (socket.bytesRead > SMTP_READ_MAX_BYTES) stop(readLimitError());
  }, TLS_CHECK_MS);
  deadline.unref();
  tlsCheck.unref();

  function end(): void {
    done = true;
    clearTimeout(deadline);
    clearInterval(tlsCheck);
    socket.destroy();
  }
  function stop(err: Error): void {
    if (done) return;
    end();
    reason = err;
    reject(err);
  }
  socket.once("close", () => {
    clearTimeout(deadline);
    clearInterval(tlsCheck);
  });
  return { socket, failed, failure: () => reason, dispose: end };
}

function readLimitError(): Error {
  return new Error(`the SMTP server sent more than ${SMTP_READ_MAX_BYTES / 1024} KiB`);
}

class GuardSocket extends Socket {
  constructor(private readonly onFault: (err: Error) => void) {
    super();
  }

  // A malformed success code can make Nodemailer fall back to AUTH PLAIN.
  // Check plaintext reply lines before dispatch, retaining only the prefix across chunks.
  private prefix = "";

  private validReplies(chunk: Buffer | string): boolean {
    const text = typeof chunk === "string" ? chunk : chunk.toString("latin1");
    for (const char of text) {
      if (char === "\n") {
        if (!/^[2-5][0-9]{2}(?:[ -]|\r?$)/.test(this.prefix)) return false;
        this.prefix = "";
      } else if (this.prefix.length < 4) {
        this.prefix += char;
      }
    }
    return true;
  }

  override emit(event: string | symbol, ...args: unknown[]): boolean {
    if (event === "data" && this.bytesRead > SMTP_READ_MAX_BYTES) {
      this.onFault(readLimitError());
      return false;
    }
    const chunk = args[0];
    if (event === "data" && (Buffer.isBuffer(chunk) || typeof chunk === "string") && !this.validReplies(chunk)) {
      this.onFault(new Error("malformed SMTP reply code"));
      return false;
    }
    try {
      return super.emit(event, ...args);
    } catch (err) {
      // The fault's own text is not kept: it is nodemailer's, not the server's.
      const name = err instanceof Error ? err.constructor.name : typeof err;
      this.onFault(new Error(`the SMTP client failed on the server's answer (${name})`, { cause: err }));
      return false;
    }
  }
}
