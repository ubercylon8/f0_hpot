/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import { tokenIdSchema } from "./token.js";

/*
 * Active Directory decoys: an `ad_account` token is an account the operator
 * creates with a PowerShell script, and a `winlog` sensor on a Windows host
 * reports the domain controller's events that name it. Every string here
 * reaches a PowerShell script as a single-quoted literal, so each schema
 * admits only characters that mean nothing to PowerShell or to LDAP.
 */

export const adAccountKindSchema = z.enum(["kerberoast", "asrep", "admin_lookalike", "computer"]);
export type AdAccountKind = z.infer<typeof adAccountKindSchema>;

/** The longest sAMAccountName of a computer: the script appends `$`, and the limit is 20. */
export const AD_COMPUTER_SAM_MAX = 15;

export const adSamAccountNameSchema = z
  .string()
  .regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$/, "not a valid account name")
  .refine((s) => !s.endsWith("."), "an account name does not end in a dot");

export const adSpnSchema = z
  .string()
  .max(300)
  .regex(
    /^[A-Za-z][A-Za-z0-9]{0,31}\/[A-Za-z0-9]([A-Za-z0-9.-]{0,253}[A-Za-z0-9])?(:[0-9]{1,5})?$/,
    "not a valid service principal name",
  );

export const adDescriptionSchema = z
  .string()
  .max(200)
  .regex(/^[A-Za-z0-9 .,()/_:-]*$/, "the description holds a character that is not allowed");

export const adDnsHostNameSchema = z
  .string()
  .max(253)
  .regex(/^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/, "not a valid DNS name");

export const adAccountConfigSchema = z
  .object({
    sam_account_name: adSamAccountNameSchema,
    kind: adAccountKindSchema,
    description: adDescriptionSchema.optional(),
    spn: adSpnSchema.optional(),
    dns_host_name: adDnsHostNameSchema.optional(),
  })
  .strict()
  .superRefine((c, ctx) => {
    const need = (field: "spn" | "dns_host_name", wanted: boolean) => {
      const has = c[field] !== undefined;
      if (wanted && !has) ctx.addIssue({ code: "custom", path: [field], message: `${field} is required for this kind` });
      if (!wanted && has) ctx.addIssue({ code: "custom", path: [field], message: `${field} is not used by this kind` });
    };
    need("spn", c.kind === "kerberoast");
    need("dns_host_name", c.kind === "computer");
    if (c.kind === "computer") {
      const n = c.sam_account_name;
      if (n.length > AD_COMPUTER_SAM_MAX) {
        ctx.addIssue({
          code: "custom",
          path: ["sam_account_name"],
          message: `a computer name is at most ${AD_COMPUTER_SAM_MAX} characters`,
        });
      } else if (!/^[A-Za-z0-9-]+$/.test(n) || !/[A-Za-z]/.test(n) || n.startsWith("-") || n.endsWith("-")) {
        ctx.addIssue({
          code: "custom",
          path: ["sam_account_name"],
          message: "a computer name has letters, digits and inner hyphens only, and at least one letter",
        });
      }
    }
  });
export type AdAccountConfig = z.infer<typeof adAccountConfigSchema>;

/**
 * The Windows Security events the `winlog` sensor subscribes to. 4776 is a
 * domain controller's NTLM credential validation: an NTLM logon to a member
 * server with a decoy's name leaves only that event on the controller.
 */
export const WINLOG_EVENT_IDS = [4768, 4769, 4771, 4625, 4624, 4776] as const;
export const WINLOG_MAX_ACCOUNTS = 64;

export const winlogAccountSchema = z.object({
  token_id: tokenIdSchema,
  sam: z.string().min(1).max(64),
  kind: adAccountKindSchema,
});
export type WinlogAccount = z.infer<typeof winlogAccountSchema>;

/** What the console sends for a `winlog` sensor. */
export const winlogConfigInputSchema = z.object({
  tokens: z.array(tokenIdSchema).min(1).max(WINLOG_MAX_ACCOUNTS),
});
export type WinlogConfigInput = z.infer<typeof winlogConfigInputSchema>;

/** What the API stores and the agent reads: the input plus the accounts it resolved. */
export const winlogConfigStoredSchema = winlogConfigInputSchema.extend({
  accounts: z.array(winlogAccountSchema).max(WINLOG_MAX_ACCOUNTS),
});
export type WinlogConfigStored = z.infer<typeof winlogConfigStoredSchema>;

/** What a `winlog` incident calls itself in `detail.event`. */
export const WINLOG_EVENTS = [
  "asrep_roast",
  "tgt_requested",
  "tgt_request_failed",
  "service_ticket_requested",
  "preauth_failed",
  "logon_failed",
  "logon_succeeded",
  "events_truncated",
  "events_skipped",
  "bookmark_lost",
  "ntlm_validation_succeeded",
  "ntlm_validation_failed",
] as const;
export type WinlogEvent = (typeof WINLOG_EVENTS)[number];

export function isDirectoryTokenType(type: string): boolean {
  return type === "ad_account";
}
