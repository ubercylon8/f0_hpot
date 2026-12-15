// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * What the console says about Active Directory decoys: the `ad_account`
 * token (an account the operator creates with a script) and the `winlog`
 * sensor that watches such accounts. Shapes and limits are the shared ones
 * (packages/shared/src/directory.ts); this file holds only words and the
 * small rules that pick them.
 *
 * The rules the words keep:
 * - Every value of an event is text whoever sent the request to the domain
 *   controller chose (an account name as typed, a workstation): it is said
 *   as reported, clamped, and rendered as text by the caller.
 * - Only an AS-REP request names a technique outright; a weak ticket
 *   encryption type is said as "a sign of", never as a verdict.
 * - Nothing here says an incident is critical: an agent's report is at most high.
 */
import {
  WINLOG_EVENTS,
  WINLOG_MAX_ACCOUNTS,
  adAccountConfigSchema,
  adAccountKindSchema,
  hostPlatformOf,
  type AdAccountKind,
  type WinlogEvent,
} from "@f0/deception-shared";
import { ApiError } from "../api.js";
import { cloudRefusalWords } from "./cloud.js";

export const AD_KIND_WORDS: Readonly<Record<AdAccountKind, { label: string; hint: string }>> = {
  kerberoast: { label: "Kerberoastable service account", hint: "an account with a service principal name: asking for its service ticket is what Kerberoasting does" },
  asrep: { label: "AS-REP roastable account", hint: "an account that needs no Kerberos pre-authentication" },
  admin_lookalike: { label: "Admin look-alike", hint: "an ordinary account with an administrator-sounding name" },
  computer: { label: "Computer account", hint: "a decoy machine account" },
};

export const AD_RUN_NOTE =
  "You run the create script yourself, on a machine with the ActiveDirectory module and the right to create accounts. The product never contacts the domain.";
export const AD_GUID_NOTE = "Keep the GUID the create script prints: the remove script asks for it.";
export const AD_WATCH_NOTE = "A Windows agent with a winlog sensor watches this account on the domain controller; add it to that sensor on the Agents page.";
export const AD_NOT_WATCHED = "no agent watches this account yet";
export const AD_AGENTS_UNREAD = "The agents could not be read, so who watches this account is not known.";
export const AD_NOT_DEPLOYED =
  "An ad_account token is created in the directory by its script and watched by a winlog sensor: it is not deployed to a host.";

/** The two scripts of an ad_account token: the file index the API serves, its name and what it does. */
export const AD_SCRIPTS = [
  { idx: 0, filename: "create-account.ps1", label: "Download create script" },
  { idx: 1, filename: "remove-account.ps1", label: "Download remove script" },
] as const;

export interface AdForm {
  kind: AdAccountKind;
  sam: string;
  spn: string;
  dnsHostName: string;
  description: string;
}

export const EMPTY_AD_FORM: AdForm = { kind: "kerberoast", sam: "", spn: "", dnsHostName: "", description: "" };

/** The token's config: only the keys the kind uses (the API refuses another), empty ones left out. */
export function adAccountConfigOf(f: AdForm): Record<string, unknown> {
  const config: Record<string, unknown> = { sam_account_name: f.sam.trim(), kind: f.kind };
  if (f.kind === "kerberoast") config["spn"] = f.spn.trim();
  if (f.kind === "computer") config["dns_host_name"] = f.dnsHostName.trim();
  if (f.description.trim() !== "") config["description"] = f.description.trim();
  return config;
}

/** The form's issues under the shared schema, by form field; an empty object when it is valid. */
export function adFormIssues(f: AdForm): Partial<Record<"sam" | "spn" | "dnsHostName" | "description", string>> {
  const out: Partial<Record<"sam" | "spn" | "dnsHostName" | "description", string>> = {};
  const parsed = adAccountConfigSchema.safeParse(adAccountConfigOf(f));
  if (parsed.success) return out;
  const field = { sam_account_name: "sam", spn: "spn", dns_host_name: "dnsHostName", description: "description" } as const;
  for (const issue of parsed.error.issues) {
    const key = field[issue.path[0] as keyof typeof field];
    if (key !== undefined && out[key] === undefined) out[key] = f[key].trim() === "" ? EMPTY_FIELD[key] : issue.message;
  }
  return out;
}

/** What an empty field that the kind needs asks for. */
const EMPTY_FIELD = {
  sam: "enter a name",
  spn: "enter a service principal name",
  dnsHostName: "enter a DNS host name",
  description: "enter a description",
} as const;

/**
 * Why Create is not available, every field that blocks it in form order
 * (an empty required one included, which its field does not say until it
 * holds something); null when the form is valid.
 */
export function adBlockedReason(f: AdForm): string | null {
  const issues = adFormIssues(f);
  const names = {
    sam: f.kind === "computer" ? "computer name" : "account name",
    spn: "service principal name",
    dnsHostName: "DNS host name",
    description: "description",
  } as const;
  const parts = (["sam", "spn", "dnsHostName", "description"] as const).flatMap((k) =>
    issues[k] !== undefined ? [`${names[k]}: ${issues[k]}`] : [],
  );
  return parts.length === 0 ? null : `Create is not available yet: ${parts.join("; ")}.`;
}

export const AD_KINDS = adAccountKindSchema.options;

// ---- winlog sensor ----------------------------------------------------

export const WINLOG_WINDOWS_ONLY =
  "A winlog sensor reads the Windows Security log and runs on a Windows agent only. Save it disabled, or remove it.";
export const WINLOG_NO_TOKENS = "choose at least one account to watch";
export const WINLOG_ONE_PER_AGENT =
  "An agent runs one enabled winlog sensor: list every account in one, or disable the other.";
export const WINLOG_NO_ACCOUNTS = "There is no active ad_account token to watch yet: create one on the Tokens page.";

/** A list over the shared cap (the API refuses it). */
export function winlogTooMany(n: number): string {
  return `A winlog sensor watches at most ${WINLOG_MAX_ACCOUNTS} accounts: ${n} are chosen; take ${n - WINLOG_MAX_ACCOUNTS} off.`;
}

/** Whether a sensor of kind winlog can be enabled on an agent of this platform. */
export function winlogOffered(platform: string): boolean {
  return hostPlatformOf(platform) === "windows";
}

export const WINLOG_REFUSAL_CODES: ReadonlySet<string> = new Set([
  "winlog_windows_only",
  "winlog_token_invalid",
  "winlog_one_per_agent",
]);

// ---- incident words ---------------------------------------------------

const CLAMP = 200;
const clamp = (s: string) => (s.length > CLAMP ? `${s.slice(0, CLAMP)}…` : s);

type Detail = Record<string, unknown>;

/** A string or number of the detail as clamped text; undefined when it holds neither or is empty. */
function text(d: Detail, key: string): string | undefined {
  const v = d[key];
  if (typeof v === "string" && v !== "") return clamp(v);
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  return undefined;
}

function account(d: Detail): string {
  return text(d, "account") ?? text(d, "account_as_typed") ?? "an unnamed account";
}

/** The facts after the label, joined with " · ". */
function facts(d: Detail, extra: (string | undefined)[] = []): string {
  const typed = text(d, "account_as_typed");
  const name = text(d, "account");
  const source = text(d, "source_ip");
  const port = text(d, "source_port");
  const parts = [
    ...extra,
    typed !== undefined && name !== undefined && typed !== name ? `typed as ${typed}` : undefined,
    source !== undefined ? `from ${source}${port !== undefined && port !== "0" ? `:${port}` : ""}` : undefined,
    text(d, "workstation") !== undefined ? `workstation ${text(d, "workstation")}` : undefined,
    text(d, "computer") !== undefined ? `seen by ${text(d, "computer")}` : undefined,
    text(d, "event_id") !== undefined ? `event ${text(d, "event_id")}` : undefined,
  ];
  return parts.filter((p): p is string => p !== undefined).join(" · ");
}

const withFailure = (d: Detail) => {
  const code = text(d, "failure_code");
  const sub = text(d, "failure_sub_code");
  return code !== undefined ? `failure code ${code}${sub !== undefined ? `, sub status ${sub}` : ""}` : undefined;
};

const withLogon = (d: Detail) => (text(d, "logon_type") !== undefined ? `logon type ${text(d, "logon_type")}` : undefined);
const withEtype = (d: Detail) => (text(d, "etype") !== undefined ? `encryption type ${text(d, "etype")}` : undefined);

export interface DirectoryWords {
  label: string;
  detail: string;
}

/** One entry per name of the shared list: a name added there and not here fails the build. */
const EVENT_WORDS: Readonly<Record<WinlogEvent, (d: Detail) => DirectoryWords>> = {
  asrep_roast: (d) => ({
    label: `AS-REP roast: a ticket was requested for ${account(d)} without pre-authentication`,
    detail: facts(d, [withEtype(d)]),
  }),
  tgt_requested: (d) => ({ label: `Kerberos ticket-granting ticket requested for ${account(d)}`, detail: facts(d, [withEtype(d)]) }),
  tgt_request_failed: (d) => ({
    label: `Kerberos ticket-granting ticket request for ${account(d)} failed`,
    detail: facts(d, [withFailure(d)]),
  }),
  service_ticket_requested: (d) => {
    const requester = text(d, "requester");
    const weak = d["weak_etype"] === true;
    return {
      label:
        `Service ticket requested for ${account(d)}` +
        (requester !== undefined ? ` by ${requester}` : "") +
        (weak ? " (RC4 or DES: a sign of Kerberoasting)" : ""),
      detail: facts(d, [withEtype(d)]),
    };
  },
  preauth_failed: (d) => ({
    label: `Kerberos pre-authentication for ${account(d)} failed`,
    detail: facts(d, [withFailure(d), text(d, "pre_auth_type") !== undefined ? `pre-authentication type ${text(d, "pre_auth_type")}` : undefined]),
  }),
  logon_failed: (d) => ({ label: `Logon as ${account(d)} failed`, detail: facts(d, [withLogon(d), withFailure(d)]) }),
  logon_succeeded: (d) => ({ label: `Logon as ${account(d)} succeeded`, detail: facts(d, [withLogon(d)]) }),
  events_truncated: (d) => {
    const n = typeof d["count"] === "number" && Number.isFinite(d["count"]) ? (d["count"] as number) : undefined;
    const ids = Array.isArray(d["event_ids"]) ? d["event_ids"].filter((x): x is number => typeof x === "number") : [];
    // The decoy accounts that had events dropped (the agent sends up to five): names as reported, clamped.
    const names = Array.isArray(d["accounts"])
      ? d["accounts"].filter((x): x is string => typeof x === "string" && x !== "").slice(0, 5).map(clamp)
      : [];
    return {
      label:
        "The agent's rate limit was reached: " +
        (n === undefined
          ? "further events naming a watched account were not reported"
          : `${n} further event${n === 1 ? "" : "s"} naming a watched account ${n === 1 ? "was" : "were"} not reported`),
      detail: [
        names.length > 0 ? `accounts ${names.join(", ")}` : undefined,
        ids.length > 0 ? `event ids ${ids.slice(0, 20).join(", ")}` : undefined,
      ]
        .filter((p): p is string => p !== undefined)
        .join(" · "),
    };
  },
  events_skipped: (d) => {
    const n = typeof d["count"] === "number" && Number.isFinite(d["count"]) ? (d["count"] as number) : undefined;
    const why = "could not be read (too large or unreadable) and";
    return {
      label:
        n === undefined
          ? `Event log records ${why} were skipped: one of them may have named a watched account`
          : n === 1
            ? `1 event log record ${why} was skipped: it may have named a watched account`
            : `${n} event log records ${why} were skipped: one of them may have named a watched account`,
      detail: "",
    };
  },
  bookmark_lost: () => ({
    label: "The event log position was lost (the stored position could not be used, or the log was cleared): events may have been missed",
    detail: "",
  }),
  ntlm_validation_succeeded: (d) => ({
    label: `NTLM credentials for ${account(d)} validated${text(d, "workstation") !== undefined ? `, from workstation ${text(d, "workstation")}` : ""}`,
    detail: facts({ ...d, workstation: undefined }),
  }),
  ntlm_validation_failed: (d) => ({
    label: `NTLM credentials for ${account(d)} were refused${text(d, "workstation") !== undefined ? `, from workstation ${text(d, "workstation")}` : ""}`,
    detail: facts({ ...d, workstation: undefined }, [withFailure(d)]),
  }),
};

/** Words for a winlog sensor's event; null for a name this console does not know. */
export function winlogIncidentWords(d: Detail): DirectoryWords | null {
  const event = d["event"];
  if (typeof event !== "string" || !(WINLOG_EVENTS as readonly string[]).includes(event)) return null;
  return EVENT_WORDS[event as WinlogEvent](d);
}

export const WINLOG_EVENT_NAMES = Object.keys(EVENT_WORDS);

// ---- who watches an account -------------------------------------------

/** The agents whose enabled winlog sensor lists the token (a disabled one binds nothing). */
export function watchedBy<A extends { sensors: readonly { kind: string; enabled: boolean; config: Record<string, unknown> }[] }>(
  tokenId: string,
  agents: readonly A[],
): A[] {
  return agents.filter((a) =>
    a.sensors.some((s) => {
      const listed = s.config["tokens"];
      return s.kind === "winlog" && s.enabled && Array.isArray(listed) && listed.includes(tokenId);
    }),
  );
}

/**
 * A token action's failure in words: a cloud refusal (a delete refused while
 * a breadcrumb carries the token's key) in the console's words; a delete
 * refused while a winlog sensor lists the token (directory_token_watched) in
 * the API's own sentence, which names the agents and what to do; any other
 * as the API said it.
 */
export function tokenActionFailure(err: unknown): string {
  if (err instanceof ApiError && err.code === "cloud_token_planted") return cloudRefusalWords(err.code, err.detail);
  if (err instanceof ApiError && err.code === "directory_token_watched" && err.detail.trim() !== "") return err.detail;
  return err instanceof Error ? err.message : String(err);
}
