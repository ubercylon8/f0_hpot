/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { z } from "zod";
import type { TokenType } from "./token.js";

/*
 * Cloud decoys: an `aws_keys` or `azure_config` token that is a real,
 * powerless identity in the operator's own cloud account. The cloud's own
 * event pipeline posts each use of it to the gateway, which reads a capped
 * JSON body on the two cloud paths only and forwards a fixed list of fields
 * (`detail.cloud`) with the presented secret (`detail.cloud_secret`). The
 * API compares that secret with the token's, inside its cloud store, and
 * drops it before anything is stored.
 *
 * This module imports nothing else of the package at run time, so that every
 * other module (token, security, breadcrumb, incident) can import it without
 * an import cycle.
 */

/**
 * The longest source address an incident may carry. The longest IPv6 text
 * form is 45 characters; the rest leaves room for a zone (`%eth0`). Defined
 * here, not in incident.ts, so that this module stays free of imports.
 */
export const SOURCE_IP_MAX_LENGTH = 64;

export const cloudProviderSchema = z.enum(["aws", "azure"]);
export type CloudProvider = z.infer<typeof cloudProviderSchema>;

/** The token types that are cloud decoys, and the provider of each. */
export const CLOUD_TOKEN_PROVIDER = { aws_keys: "aws", azure_config: "azure" } as const satisfies Partial<
  Record<TokenType, CloudProvider>
>;
export type CloudTokenType = keyof typeof CLOUD_TOKEN_PROVIDER;

/**
 * The most bytes of a cloud event body the gateway reads (256 KiB); a
 * longer one is refused. It is EventBridge's own largest event, so no
 * genuine AWS event is over it: a thief cannot strip their event's facts
 * (caller, time, key id, eventID) by making their call's record larger.
 */
export const CLOUD_BODY_LIMIT = 256 * 1024;

/** AWS: the header the EventBridge connection sends the token's secret in (API key authorization). */
export const CLOUD_SECRET_HEADER = "x-api-key";

/** The longest presented secret the gateway takes, in characters. */
export const CLOUD_SECRET_MAX = 256;

/**
 * Caps on the fields the gateway extracts from a cloud body, in characters:
 * `short` for addresses, ids, times and codes, `name` for names, `text` for
 * longer identifiers, `userAgent` as for an HTTP header value.
 */
export const CLOUD_FIELD_CAPS = { short: 64, name: 128, text: 256, userAgent: 1024 } as const;

/**
 * What the gateway made of a cloud body (`detail.cloud.body`): `read` (JSON,
 * its fields taken), `none` (no body), `too_large` (over CLOUD_BODY_LIMIT),
 * `not_json` (not a JSON object), `incomplete` (it stopped or stalled before
 * its end). Every state but `read` carries no fields.
 */
export const cloudBodyStateSchema = z.enum(["read", "none", "too_large", "not_json", "incomplete"]);
export type CloudBodyState = z.infer<typeof cloudBodyStateSchema>;

/** What a cloud event is (`detail.event`): the decoy's key used, with the right secret, or anything else. */
export const cloudOutcomeSchema = z.enum(["key_used", "probe"]);
export type CloudOutcome = z.infer<typeof cloudOutcomeSchema>;

/**
 * What the presented secret was (`detail.secret`): `matched` the token's,
 * `wrong` (one was presented and it is not the token's), `absent` (none was
 * presented), `not_checked` (only the gateway's own events are checked).
 */
export const cloudSecretVerdictSchema = z.enum(["matched", "wrong", "absent", "not_checked"]);
export type CloudSecretVerdict = z.infer<typeof cloudSecretVerdictSchema>;

const short = z.string().max(CLOUD_FIELD_CAPS.short).optional();
const name = z.string().max(CLOUD_FIELD_CAPS.name).optional();
const text = z.string().max(CLOUD_FIELD_CAPS.text).optional();

/**
 * A CloudTrail record's `eventID` as the gateway forwards it: a UUID in AWS's
 * records, accepted as 1 to 64 letters, digits and hyphens (the documented
 * examples hold upper-case letters). The gateway leaves out an id of any
 * other shape rather than cut it: a cut id could name another event.
 */
export const CLOUD_EVENT_ID_PATTERN = /^[A-Za-z0-9-]{1,64}$/;

/** The fields taken from an AWS CloudTrail event (EventBridge's `detail`), each optional and capped. */
export const awsCloudFieldsSchema = z.strictObject({
  eventName: name,
  eventSource: name,
  sourceIPAddress: short,
  userAgent: z.string().max(CLOUD_FIELD_CAPS.userAgent).optional(),
  awsRegion: short,
  eventTime: short,
  errorCode: name,
  /** `userIdentity.accessKeyId`. */
  accessKeyId: short,
  /** `eventID`: names the call; the API records a verified event once by it. */
  eventId: z.string().max(CLOUD_FIELD_CAPS.short).regex(CLOUD_EVENT_ID_PATTERN).optional(),
});
export type AwsCloudFields = z.infer<typeof awsCloudFieldsSchema>;

/**
 * The fields taken from an Azure Monitor common alert schema notification
 * (Log Alerts V2), each optional and capped: the sign-in's, from the first
 * condition's dimensions (`AppId`, `IPAddress`, `ResultType`,
 * `ResourceDisplayName`, `CreatedDateTime`), and the alert's, from
 * `essentials`.
 */
export const azureCloudFieldsSchema = z.strictObject({
  appId: short,
  ipAddress: short,
  resultType: short,
  resourceDisplayName: name,
  createdDateTime: short,
  alertId: text,
  alertRule: text,
  severity: short,
  signalType: short,
  monitorCondition: short,
  firedDateTime: short,
});
export type AzureCloudFields = z.infer<typeof azureCloudFieldsSchema>;

/**
 * A cloud event's `detail.cloud`, as stored: never the presented secret, and
 * nothing of the body but the fields above (strict at every level).
 * `keyMatches` and `forwarder` are set by the API: whether the event's key id
 * is the armed key's (null: the event did not state one), and, on a
 * `key_used`, the gateway's own address (the event's source address is then
 * the cloud caller's).
 */
export const cloudEventDetailSchema = z.strictObject({
  provider: cloudProviderSchema,
  body: cloudBodyStateSchema,
  aws: awsCloudFieldsSchema.optional(),
  azure: azureCloudFieldsSchema.optional(),
  keyMatches: z.boolean().nullable().optional(),
  forwarder: z.string().max(SOURCE_IP_MAX_LENGTH).optional(),
});
export type CloudEventDetail = z.infer<typeof cloudEventDetailSchema>;

/** Detail keys ingest removes and stores nowhere, not even in the vault. */
export const DISCARDED_DETAIL_FIELDS = ["cloud_secret"] as const;

/** The key an operator pastes back after applying the AWS module (`aws iam create-access-key`'s answer). */
export const awsArmSchema = z.strictObject({
  accessKeyId: z.string().regex(/^AKIA[A-Z2-7]{16}$/),
  secretAccessKey: z.string().regex(/^[A-Za-z0-9/+]{40}$/),
});
export type AwsArm = z.infer<typeof awsArmSchema>;

/** The service principal an operator pastes back after applying the Azure module. */
export const azureArmSchema = z.strictObject({
  tenantId: z.uuid(),
  clientId: z.uuid(),
  clientSecret: z.string().regex(/^[A-Za-z0-9~._+/=-]{16,256}$/),
});
export type AzureArm = z.infer<typeof azureArmSchema>;

/** A cloud decoy is `not_armed` until its key is pasted back, then `armed`. */
export const cloudDecoyStateSchema = z.enum(["not_armed", "armed"]);
export type CloudDecoyState = z.infer<typeof cloudDecoyStateSchema>;

/**
 * A cloud token's decoy as the API answers it: never a secret. `keyId` is
 * the armed key's id (AWS access key id, Azure client id); `breadcrumbId`
 * the one breadcrumb that carries the key, if any.
 */
export const cloudDecoyStatusSchema = z.object({
  provider: cloudProviderSchema,
  state: cloudDecoyStateSchema,
  keyId: z.string().nullable(),
  armedAt: z.string().datetime().nullable(),
  breadcrumbId: z.string().nullable(),
});
export type CloudDecoyStatus = z.infer<typeof cloudDecoyStatusSchema>;

/**
 * The cloud routes' refusals. Arm and module (400, 409): `not_cloud_token`,
 * `invalid_key`, `key_in_use` (re-arming a key a breadcrumb carries),
 * `not_armed` (credentials asked for before arming). A deployment (409):
 * `cloud_token_not_deployable`. A breadcrumb plant: `cloud_token_invalid`,
 * `cloud_not_armed`, `cloud_token_in_use`. A token's deletion (409):
 * `cloud_token_planted` (a breadcrumb that is not final carries its key:
 * retire it first). Module, arm and credentials
 * (409): `token_inactive` (the token is revoked; the code decoy files use
 * for a token that is not active), `gateway_origin_not_https` (the module
 * needs the gateway's public https origin, F0_GATEWAY_ORIGIN). Module and
 * arm (409): `gateway_origin_not_token_domain` (that origin's host is not
 * one of the token domains, F0_TOKEN_DOMAINS, the only hosts the gateway
 * answers a cloud event on: an event posted to any other is lost).
 */
export const cloudRefusalSchema = z.enum([
  "not_cloud_token",
  "invalid_key",
  "key_in_use",
  "not_armed",
  "cloud_token_not_deployable",
  "cloud_token_invalid",
  "cloud_not_armed",
  "cloud_token_in_use",
  "cloud_token_planted",
  "token_inactive",
  "gateway_origin_not_https",
  "gateway_origin_not_token_domain",
]);
export type CloudRefusal = z.infer<typeof cloudRefusalSchema>;

/** The audit actions of the cloud routes: module download, arm, credentials download. */
export const CLOUD_AUDIT_ACTIONS = ["token.cloud_module", "token.cloud_arm", "token.cloud_credentials"] as const;
