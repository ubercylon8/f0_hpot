// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * What the console says about cloud decoys (`aws_keys`, `azure_config`):
 * every console string of the plan's Wording table, by the shared code it
 * stands for, so a code added in packages/shared and not here fails the
 * build (the records are over the shared enums) or a test.
 *
 * The rules the words keep:
 * - Never a cause the product does not know: a value it cannot know reads
 *   "not stated", and `absent` / `not_checked` say what happened, not why.
 * - A probe's cloud fields are text whoever sent the request chose: they are
 *   said as claimed ("the request claims …"), never as established. Only a
 *   `key_used` (the token's ingest secret presented, through the gateway)
 *   reads its fields as the event's, and only on a cloud token: the
 *   provider's event, or a forgery by whoever holds that secret.
 * - `keyMatches: false` is a call made as the decoy's identity with another
 *   key id (for example a temporary one; on AWS, from sts:GetSessionToken),
 *   never "not our key".
 * - Nothing here holds or shows a secret: the arm form's secret fields are
 *   emptied as they are read (takeArmBody).
 */
import {
  BREADCRUMB_CLOUD_PROVIDER,
  CLOUD_BODY_LIMIT,
  CLOUD_TOKEN_PROVIDER,
  cloudEventDetailSchema,
  cloudOutcomeSchema,
  cloudRefusalSchema,
  cloudSecretVerdictSchema,
  type BreadcrumbTokenStatus,
  type CloudBodyState,
  type CloudBreadcrumbKind,
  type CloudDecoyState,
  type CloudDecoyStatus,
  type CloudProvider,
  type CloudRefusal,
  type CloudSecretVerdict,
  type Permission,
} from "@f0/deception-shared";
import { ApiError, ForbiddenError } from "../api.js";
import { localDateTime } from "./time.js";

export const PROVIDER_WORDS: Readonly<Record<CloudProvider, string>> = { aws: "AWS", azure: "Azure" };

/** The cloud provider of a token type, or null for a type that is no cloud decoy. */
export function cloudProviderOf(tokenType: string | null | undefined): CloudProvider | null {
  if (typeof tokenType !== "string" || !Object.hasOwn(CLOUD_TOKEN_PROVIDER, tokenType)) return null;
  return CLOUD_TOKEN_PROVIDER[tokenType as keyof typeof CLOUD_TOKEN_PROVIDER];
}

/** A cloud decoy's state, as the token page's state line says it (`{keyId}` and `{time}` filled in by cloudStateLine). */
export const CLOUD_STATE_WORDS: Readonly<Record<CloudDecoyState, string>> = {
  not_armed: "Not armed: apply the module and paste the key back. Until then nothing can use this decoy.",
  armed: "Armed with key {keyId} since {time}.",
};

/** The state line of a cloud decoy. */
export function cloudStateLine(status: CloudDecoyStatus, time: (iso: string) => string = localDateTime): string {
  if (status.state === "not_armed") return CLOUD_STATE_WORDS.not_armed;
  return CLOUD_STATE_WORDS.armed
    .replace("{keyId}", status.keyId ?? "not stated")
    .replace("{time}", status.armedAt !== null ? time(status.armedAt) : "a time not stated");
}

/** The words of each refusal the cloud routes, a deployment, a breadcrumb plant and a token's deletion answer. */
export const CLOUD_REFUSAL_WORDS: Readonly<Record<CloudRefusal, string>> = {
  not_cloud_token:
    "This token is not a cloud decoy: only an AWS key decoy (aws_keys) or an Azure service principal decoy (azure_config) has a module, a key and a credentials file.",
  invalid_key: "The pasted key does not have the shape expected, and nothing was stored.",
  key_in_use:
    "A breadcrumb carries this decoy's key, or carried it once its file was written, so the key cannot be replaced: to use another key, make a new cloud token and apply its module.",
  not_armed: "This cloud decoy is not armed yet: apply its module and paste the key back first. Nothing was downloaded.",
  cloud_token_not_deployable:
    "A cloud decoy is never deployed: a deployment would store its key in clear. Plant its key with an AWS or Azure profile breadcrumb, which keeps it sealed.",
  cloud_token_invalid:
    "This token cannot be planted here: choose an active cloud token of the breadcrumb's provider, an AWS key decoy for an AWS credentials file and an Azure one for an Azure file.",
  cloud_not_armed: "This cloud decoy is not armed: arm it on the Tokens page (apply its module and paste the key back), then plant it.",
  // Two causes (a breadcrumb carries the key, or a sensor's decoy file serves it): the API's sentence says which.
  cloud_token_in_use: "This cloud token's key is already in use elsewhere, and a key is planted in one place only.",
  cloud_token_planted:
    "A breadcrumb that is not retired, orphaned or abandoned carries this cloud token's key: retire it (or abandon its refused retirement) first, then delete the token. Nothing was deleted.",
  token_inactive: "This token is revoked: its cloud decoy can no longer be set up, armed or downloaded.",
  gateway_origin_not_token_domain:
    "The module and the key need a gateway origin on one of the token domains, the only names the gateway answers a cloud event on: set F0_GATEWAY_ORIGIN on the API to https:// and one of them.",
  gateway_origin_not_https:
    "The module needs the gateway's public https origin, which the cloud posts each event to: set F0_GATEWAY_ORIGIN on the API to https://<host> (no path, query or credentials).",
};

/**
 * The part of the API's sentence a refusal's words add, for the refusals
 * whose sentence says what the words cannot: which field and its shape
 * (never the value), why a token cannot be planted, which tokens a bulk
 * delete refused, and what the gateway origin is now (its scheme and host
 * only). Null: nothing to add.
 */
const API_PART: Readonly<Partial<Record<CloudRefusal, (sentence: string) => string | null>>> = {
  invalid_key: (s) => s,
  cloud_token_invalid: (s) => s,
  // Which holds the key: a breadcrumb, or a sensor's decoy file (named, on a sensor save).
  cloud_token_in_use: (s) => s,
  // The token domains, and the origin's host now.
  gateway_origin_not_token_domain: (s) => s,
  cloud_token_planted: (s) => {
    const ids = /\(([a-z0-9]+(?:, [a-z0-9]+)*)\)$/.exec(s)?.[1];
    return ids !== undefined ? `tokens ${ids}` : null;
  },
  gateway_origin_not_https: (s) => /(it is now .+)$/.exec(s)?.[1] ?? null,
};

/**
 * A cloud refusal in words, by its code. A code the shared list does not
 * hold (an API newer than this console) is named as it is, with the API's
 * sentence when there is one: never blank.
 */
export function cloudRefusalWords(code: string, apiSentence?: string): string {
  const known = cloudRefusalSchema.safeParse(code);
  const said = apiSentence !== undefined && apiSentence.trim() !== "" ? apiSentence.trim() : null;
  if (!known.success) {
    const name = code === "" ? "no code" : code;
    return said !== null ? `The API refused this (${name}): ${said}` : `The API refused this (${name}).`;
  }
  const words = CLOUD_REFUSAL_WORDS[known.data];
  const part = said !== null ? (API_PART[known.data]?.(said) ?? null) : null;
  return part !== null ? `${words.replace(/\.$/, "")} (${part}).` : words;
}

/** What the presented secret was (`detail.secret`). */
export const CLOUD_SECRET_WORDS: Readonly<Record<CloudSecretVerdict, string>> = {
  matched: "the token's own secret was presented",
  wrong: "a secret was presented and it is not this token's",
  absent: "no secret was presented",
  not_checked: "not checked: only the gateway's own events are checked",
};

/** What the gateway made of the body (`detail.cloud.body`). */
export const CLOUD_BODY_WORDS: Readonly<Record<CloudBodyState, string>> = {
  read: "the body was read",
  none: "the request had no body",
  too_large: `the body was over ${CLOUD_BODY_LIMIT / 1024} KiB and was not read`,
  not_json: "the body was not a JSON object and was not read",
  incomplete: "the body did not arrive whole in time, or was not read (the gateway was busy)",
};

/** Whether the key id the event stated is the armed key's (`detail.cloud.keyMatches`, a key_used only). */
export const CLOUD_KEY_MATCH_WORDS = {
  true: "made with the armed key id",
  // As the API's alert says it (alerts/render.ts).
  false: "made as the decoy's identity with another key id (for example a temporary one)",
  null: "the event did not state a key",
} as const;

/** CLOUD_KEY_MATCH_WORDS for `provider`: on AWS, the temporary key's example names sts:GetSessionToken. */
export function cloudKeyMatchWords(provider: CloudProvider, matches: boolean | null): string {
  if (matches === false && provider === "aws") {
    return "made as the decoy's identity with another key id (for example a temporary one from sts:GetSessionToken)";
  }
  return CLOUD_KEY_MATCH_WORDS[String(matches) as "true" | "false" | "null"];
}

/**
 * A cloud breadcrumb's cloud token, by its status now: what a use of the
 * key means while it is so.
 */
export const CLOUD_TOKEN_STATUS_WORDS: Readonly<Record<BreadcrumbTokenStatus, string>> = {
  active: "a use of the key is recorded",
  paused: "the cloud token is paused: a use of the key while it is paused is not recorded, then or later",
  revoked: "the cloud token is revoked: a use of the key is not recorded",
  missing: "the cloud token was deleted, and its stored key with it: a use of the key is not recorded",
};

/**
 * What of a key's use the cloud reports, by provider, as the token types
 * say it (packages/tokens-core/src/cloud-tokens.ts).
 */
export const CLOUD_USE_SEEN: Readonly<Record<CloudProvider, string>> = {
  aws: "A management call made with the key in the module's region (and IAM and global STS calls, which CloudTrail records in us-east-1) is sent by your account's CloudTrail and EventBridge, and names this breadcrumb; calls in other regions are not.",
  azure: "A sign-in with the decoy application's secret, as Entra ID logs it (Entra ID P1 or P2 needed), is sent by an Azure Monitor alert minutes later, and names this breadcrumb.",
};

/** The token page's line for a key a breadcrumb holds (the status's breadcrumbId). */
export function cloudHeldLine(breadcrumbId: string): string {
  return `Breadcrumb ${breadcrumbId} carries this key, or carried it once its file was written: the key cannot be replaced.`;
}

/** How to get the key the module made, by provider: the module's own outputs. */
export const CLOUD_MODULE_STEPS: Readonly<Record<CloudProvider, string>> = {
  aws:
    "Apply it with Terraform in your own AWS account (Terraform AWS provider ≥ 5.27; its readme says what it creates), then paste back what terraform output access_key_id and terraform output -raw secret_access_key print.",
  azure:
    "Apply it with Terraform in your own Azure tenant (azurerm ≥ 4.11 and azuread ≥ 3.0; its readme says what it creates), then paste back what terraform output tenant_id, terraform output client_id and terraform output -raw client_secret print.",
};

/** The fields of the arm form, by provider, in the order the API's body lists them. */
export const ARM_FIELDS: Readonly<Record<CloudProvider, readonly { name: string; label: string; secret: boolean }[]>> = {
  aws: [
    { name: "accessKeyId", label: "Access key id", secret: false },
    { name: "secretAccessKey", label: "Secret access key", secret: true },
  ],
  azure: [
    { name: "tenantId", label: "Tenant id", secret: false },
    { name: "clientId", label: "Client id", secret: false },
    { name: "clientSecret", label: "Client secret", secret: true },
  ],
};

/**
 * The arm body for `provider`, read from the form's fields (`field(name)`
 * gives the input, or null), each value trimmed. Every secret field is
 * emptied as it is read, before anything is sent: the secret is then only
 * in the body on its way to the API, never in the page or in a component's
 * state. A key id stays, so a refused shape can be corrected.
 */
export function takeArmBody(provider: CloudProvider, field: (name: string) => { value: string } | null): Record<string, string> {
  const body: Record<string, string> = {};
  for (const f of ARM_FIELDS[provider]) {
    const input = field(f.name);
    body[f.name] = (input?.value ?? "").trim();
    if (f.secret && input !== null) input.value = "";
  }
  return body;
}

/** What the token page offers on a cloud decoy, and the notes it says beside them. */
export interface CloudControls {
  /** Download Terraform module. */
  module: boolean;
  /** The arm form. */
  arm: boolean;
  /** Download credentials file. */
  credentials: boolean;
  notes: string[];
}

/** Why the downloads are not offered to an operator. */
export const CLOUD_DOWNLOADS_NEED_REVEAL =
  "Downloading the module or the credentials file also needs permission to reveal credentials (credentials:reveal): each carries a secret.";

/**
 * Who may do what with a cloud decoy, as the API decides it (the console
 * only follows): arming needs tokens:write; each download needs
 * tokens:write and credentials:reveal; the credentials file exists once
 * armed. A role without tokens:write sees the state only. A revoked token
 * offers nothing; a key a breadcrumb carries is never re-armed.
 */
export function cloudControls(can: (p: Permission) => boolean, tokenStatus: string, cloud: CloudDecoyStatus): CloudControls {
  const none: CloudControls = { module: false, arm: false, credentials: false, notes: [] };
  if (!can("tokens:write")) return none;
  if (tokenStatus === "revoked") return { ...none, notes: [CLOUD_REFUSAL_WORDS.token_inactive] };
  const reveal = can("credentials:reveal");
  const notes: string[] = [];
  if (!reveal) notes.push(CLOUD_DOWNLOADS_NEED_REVEAL);
  const planted = cloud.breadcrumbId !== null;
  if (planted) notes.push(CLOUD_REFUSAL_WORDS.key_in_use);
  return { module: reveal, arm: !planted, credentials: reveal && cloud.state === "armed", notes };
}

/** A token as the breadcrumb form reads it from GET /tokens. */
interface ListedToken {
  id: string;
  type: string;
  status: string;
  memo: string | null;
  cloud?: CloudDecoyStatus | null;
}

/** A cloud token the breadcrumb form offers for a cloud kind. */
export interface CloudTokenOption {
  id: string;
  memo: string | null;
  keyId: string | null;
}

/**
 * The cloud tokens a breadcrumb of `kind` can carry: of the kind's
 * provider, active, armed, and backing no breadcrumb (a key is planted in
 * one place only). The API checks each again.
 */
export function cloudTokenOptions(tokens: readonly ListedToken[], kind: CloudBreadcrumbKind): CloudTokenOption[] {
  const provider = BREADCRUMB_CLOUD_PROVIDER[kind];
  return tokens
    .filter(
      (t) =>
        cloudProviderOf(t.type) === provider &&
        t.status === "active" &&
        t.cloud != null &&
        t.cloud.state === "armed" &&
        t.cloud.breadcrumbId === null,
    )
    .map((t) => ({ id: t.id, memo: t.memo, keyId: t.cloud?.keyId ?? null }));
}

/** What a 403 means, by the permission the API named. */
const FORBIDDEN_WORDS: Readonly<Record<string, string>> = {
  "credentials:reveal": "This download carries a secret: it needs permission to reveal credentials (credentials:reveal).",
  "tokens:write": "This needs permission to manage tokens (tokens:write).",
};

/** A failed module download, arm or credentials download, in words. */
export function cloudFailureWords(err: unknown): string {
  if (err instanceof ForbiddenError) {
    return (err.permission !== null ? FORBIDDEN_WORDS[err.permission] : undefined) ?? "Your role does not allow this.";
  }
  if (err instanceof ApiError) {
    if (err.status === 429 && err.code === "rate_limited") {
      // The cloud routes' own limit. 30: REVEALS_PER_MINUTE of apps/api/src/vault.ts, which the shared package does not export.
      return "Too many downloads: at most 30 a minute, together with incident and breadcrumb reveals. Wait a minute and try again.";
    }
    // Any other 429 (the API's request limit): as the API says it.
    if (err.status === 429) return `Too many requests: ${err.detail !== "" ? err.detail : "wait a minute and try again"}`;
    if (err.code === "audit_unavailable") {
      return "Nothing was downloaded: the download could not be recorded in the audit log. Check the API's log and its database, then try again.";
    }
    if (err.code === "secret_unreadable") {
      return "The server cannot read this decoy's stored secret: check that the API runs with the master key (F0_MASTER_KEY) it was sealed with.";
    }
    if (err.status === 404) return "This token no longer exists.";
    if (err.code !== null) return cloudRefusalWords(err.code, err.detail);
    return err.message;
  }
  return err instanceof Error ? err.message : String(err);
}

/** An incident on a cloud token, in words: its one-line label, its facts, and its source. */
export interface CloudIncidentWords {
  label: string;
  facts: string[];
  sourceIp: string;
}

/**
 * A value a sender wrote, quoted as JSON: its separators (" · ", commas)
 * and quotes stay inside the quotes, so it cannot read as a fact beside it.
 */
const quoted = (v: string): string => JSON.stringify(v);

/** A source a key_used did not state (its stored event has no address). */
export const SOURCE_NOT_STATED = "source not stated";

/**
 * The words of a cloud decoy's event: a gateway's (or a console key's)
 * event on a cloud token, which the API judged `key_used` or `probe`. Null
 * for anything else, an agent's report on a cloud token included (its
 * detail is the agent's, and the API never makes it a key_used).
 *
 * "Key used" needs all three: the token is a cloud type, the outcome is
 * key_used, and the verdict is matched. Anything else on the path is a
 * probe, and the fields it carries are what the request claims.
 */
export function cloudIncidentWords(i: {
  tokenType?: string | undefined;
  sourceIp?: string | null | undefined;
  event: { kind: string; sourceIp?: string | undefined; detail?: Record<string, unknown> | undefined };
}): CloudIncidentWords | null {
  const provider = cloudProviderOf(i.tokenType);
  if (provider === null || i.event.kind === "agent") return null;
  const d = i.event.detail ?? {};
  const outcome = cloudOutcomeSchema.safeParse(d["event"]);
  if (!outcome.success) return null;
  const verdict = cloudSecretVerdictSchema.safeParse(d["secret"]);
  const keyUsed = outcome.data === "key_used" && verdict.success && verdict.data === "matched";
  const parsed = cloudEventDetailSchema.safeParse(d["cloud"]);
  const cloud = parsed.success && parsed.data.provider === provider ? parsed.data : null;
  const read = cloud !== null && cloud.body === "read";
  const aws = read && provider === "aws" ? cloud.aws : undefined;
  const azure = read && provider === "azure" ? cloud.azure : undefined;
  const P = PROVIDER_WORDS[provider];

  const facts: string[] = [];
  if (verdict.success) facts.push(CLOUD_SECRET_WORDS[verdict.data]);

  if (keyUsed) {
    let label: string;
    if (aws !== undefined) {
      label = `AWS key used: ${aws.eventName ?? "a call not stated"} on ${aws.eventSource ?? "a service not stated"} in ${aws.awsRegion ?? "a region not stated"}`;
    } else if (azure !== undefined) {
      label = `Azure sign-in by the decoy app to ${azure.resourceDisplayName ?? "a resource not stated"}`;
    } else {
      label = provider === "aws" ? "AWS key used" : "Azure sign-in by the decoy app";
    }
    if (cloud !== null && cloud.keyMatches !== undefined) facts.push(cloudKeyMatchWords(provider, cloud.keyMatches));
    if (aws?.errorCode !== undefined) facts.push(`error code ${aws.errorCode}`);
    if (azure?.resultType !== undefined) facts.push(`result code ${azure.resultType}`);
    // The user agent is the key holder's own text.
    if (aws?.userAgent !== undefined) facts.push(`user agent ${quoted(aws.userAgent)}`);
    if (cloud !== null && cloud.body !== "read") facts.push(CLOUD_BODY_WORDS[cloud.body]);
    if (cloud?.forwarder !== undefined) facts.push(`forwarded by ${cloud.forwarder}`);
    // The caller the event stated, or none: never a hint from elsewhere in the detail.
    const source = i.sourceIp ?? i.event.sourceIp;
    return { label, facts, sourceIp: source !== undefined && source !== null && source !== "" ? source : SOURCE_NOT_STATED };
  }

  if (cloud !== null && cloud.body !== "read") facts.push(CLOUD_BODY_WORDS[cloud.body]);
  if (aws !== undefined) {
    const call = aws.eventName !== undefined || aws.eventSource !== undefined || aws.awsRegion !== undefined
      ? [
          `${aws.eventName !== undefined ? quoted(aws.eventName) : "a call not stated"} on ${
            aws.eventSource !== undefined ? quoted(aws.eventSource) : "a service not stated"
          } in ${aws.awsRegion !== undefined ? quoted(aws.awsRegion) : "a region not stated"}`,
        ]
      : [];
    const parts = [
      ...call,
      aws.sourceIPAddress !== undefined ? `from ${quoted(aws.sourceIPAddress)}` : "",
      aws.accessKeyId !== undefined ? `key ${quoted(aws.accessKeyId)}` : "",
      aws.errorCode !== undefined ? `error code ${quoted(aws.errorCode)}` : "",
    ].filter(Boolean);
    if (parts.length > 0) facts.push(`the request claims: ${parts.join(", ")}`);
  }
  if (azure !== undefined) {
    const signIn = azure.appId !== undefined || azure.resourceDisplayName !== undefined
      ? [
          `a sign-in by app ${azure.appId !== undefined ? quoted(azure.appId) : "not stated"} to ${
            azure.resourceDisplayName !== undefined ? quoted(azure.resourceDisplayName) : "a resource not stated"
          }`,
        ]
      : [];
    const parts = [
      ...signIn,
      azure.ipAddress !== undefined ? `from ${quoted(azure.ipAddress)}` : "",
      azure.resultType !== undefined ? `result code ${quoted(azure.resultType)}` : "",
    ].filter(Boolean);
    if (parts.length > 0) facts.push(`the request claims: ${parts.join(", ")}`);
  }
  return { label: `Probe of the ${P} decoy URL`, facts, sourceIp: i.sourceIp ?? i.event.sourceIp ?? "unknown" };
}
