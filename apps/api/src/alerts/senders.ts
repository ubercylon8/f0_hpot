/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import type { AlertSender } from "./types.js";
import { webhookSender } from "./webhook.js";
import { emailSender } from "./email.js";
import { syslogSender } from "./syslog.js";
import { elasticsearchSender, lokiSender } from "./siem.js";

/** The sender for each alert channel kind. */
export const senders: Record<string, AlertSender> = {
  webhook: webhookSender,
  email: emailSender,
  syslog: syslogSender,
  elasticsearch: elasticsearchSender,
  loki: lokiSender,
};
