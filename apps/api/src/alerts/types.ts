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
 * (see `blocksQueue`).
 */
export class SendError extends Error {
  constructor(
    message: string,
    readonly status?: number,
  ) {
    super(message);
    this.name = "SendError";
  }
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
