import { z } from "zod";
import { cloudEventDetailSchema, type CloudProvider, type TriggerEvent } from "@f0/deception-shared";
import { eventMentionsToken, httpOf } from "./network-tokens.js";
import type { GenerateContext, MatchContext, MatchResult, TokenArtifactSpec, TokenTypeDefinition } from "./types.js";

/*
 * The two cloud decoys. Each is a real identity with no permission in the
 * operator's own cloud, made in two steps: the operator applies the
 * Terraform module the API renders for the token (cloud-modules.ts, with the
 * token's ingest secret and names, which tokens-core never holds), then
 * pastes the key it outputs back. generate() returns only what holds no
 * secret: the ingest address and a readme of the two steps. It draws no
 * random value, because the API runs it again on every read of the token.
 *
 * The cloud's own pipeline posts each use of the key to `/<id>/aws` or
 * `/<id>/azure` (after the gateway's rewrite, which takes the Azure secret
 * out of the path). Whether the secret it presented is the token's is the
 * API's verdict (`ctx.cloudSecret`): only `matched` makes the event a
 * `critical` `key_used`, with the facts the event states; anything else on
 * the path is a `low` `probe`.
 */

const NOTHING_STATED = { sourceIp: null, time: null, keyId: null } as const;

/** What a cloud event says of itself (`detail.cloud`, the gateway's fields), or nothing when the detail is not that. */
function statedBy(event: TriggerEvent, provider: CloudProvider): NonNullable<Extract<MatchResult, { matched: true }>["stated"]> {
  const detail: unknown = (event as { detail?: unknown }).detail;
  if (typeof detail !== "object" || detail === null || !Object.hasOwn(detail, "cloud")) return { ...NOTHING_STATED };
  const parsed = cloudEventDetailSchema.safeParse((detail as Record<string, unknown>)["cloud"]);
  if (!parsed.success || parsed.data.provider !== provider) return { ...NOTHING_STATED };
  if (provider === "aws") {
    const f = parsed.data.aws;
    return { sourceIp: f?.sourceIPAddress ?? null, time: f?.eventTime ?? null, keyId: f?.accessKeyId ?? null };
  }
  const f = parsed.data.azure;
  return { sourceIp: f?.ipAddress ?? null, time: f?.createdDateTime ?? null, keyId: f?.appId ?? null };
}

function matchCloud(provider: CloudProvider, event: TriggerEvent, tokenId: string, ctx: MatchContext | undefined): MatchResult {
  const http = httpOf(event);
  if (!http || !eventMentionsToken(event, tokenId)) return { matched: false };
  const path = http.path.split("?")[0]!;
  const base = `/${tokenId}/${provider}`;
  if (path !== base && !path.startsWith(`${base}/`)) return { matched: false };
  if (ctx?.cloudSecret !== "matched") return { matched: true, severity: "low", outcome: "probe" };
  return { matched: true, severity: "critical", outcome: "key_used", stated: statedBy(event, provider) };
}

function cloudArtifacts(ctx: GenerateContext, provider: CloudProvider, readme: string): TokenArtifactSpec[] {
  const filename = `${provider}_decoy_readme.txt`;
  return [
    { kind: "url", label: "Ingest endpoint", value: `${ctx.gatewayOrigin}/${ctx.tokenId}/${provider}` },
    {
      kind: "file_download",
      label: filename,
      value: `/api/v1/tokens/${ctx.tokenId}/files/0`,
      file: { filename, contentType: "text/plain", bodyBase64: Buffer.from(readme).toString("base64") },
    },
  ];
}

/**
 * AWS key decoy: an IAM user that may do nothing. Every management call the
 * user makes in the module's region, and its IAM and global-endpoint STS
 * calls (recorded in us-east-1), is recorded by the account's CloudTrail and
 * sent by an EventBridge rule to `/<id>/aws`, with the token's secret in
 * `x-api-key` (what is not reported: cloud-modules.ts).
 */
export const awsKeysToken: TokenTypeDefinition = {
  id: "aws_keys",
  label: "AWS Key Decoy",
  description:
    "A real IAM user with no permission, made by a Terraform module you apply in your own AWS account. Each management call made with its key, read-only or not, in the module's region (and IAM and global STS calls, which CloudTrail records in us-east-1) is sent by your account's CloudTrail and EventBridge to this platform. Calls in other regions, and data events your trail does not log, are not.",
  group: "cloud",
  configSchema: z.object({}),
  generate(ctx) {
    const ingestUrl = `${ctx.gatewayOrigin}/${ctx.tokenId}/aws`;
    const readme = `AWS key decoy: token ${ctx.tokenId}

This token becomes a real IAM user with no permission in your own AWS
account. Setting it up takes two steps.

1. Download this token's Terraform module from the console and apply it in
   the AWS account and region to watch:
     terraform init
     terraform apply
   It creates the user, a policy that denies every action, an access key,
   and EventBridge rules that send each call the user makes to
     ${ingestUrl}
   It needs a CloudTrail trail with logging on (a multi-Region trail that
   logs read and write management events and global service events), and
   the Terraform AWS provider 5.27 or later. It supports the aws partition
   only: GovCloud and China have no us-east-1.

   What is reported: every management call made with the key, read-only or
   not, in the module's region; IAM calls and calls to STS's global endpoint,
   which CloudTrail records in us-east-1 (the module adds a second rule there
   when its region is another); and calls made with temporary credentials
   the key gets from sts:GetSessionToken, which no policy can deny.
   What is not: calls in any other region, and data events (S3 object reads
   and writes, for example) of any type your trail does not log.

2. Paste the access key back into the console:
     terraform output access_key_id
     terraform output -raw secret_access_key
   Until then the decoy is not armed: the console has no key to plant or
   to download.

Once it is armed, download the credentials file, or plant it on an enrolled
host as an aws_profile breadcrumb. A call made with the key, reported by the
EventBridge rule, is recorded as a critical key_used incident. Any other
request to the address above is recorded as a low probe.

The Terraform state file holds the access key's secret and the secret the
EventBridge connection presents: keep it where you keep other secrets.

When you delete this token, run terraform destroy with the module too.
Deleting the token removes nothing from your account: the IAM user and its
access key (which has no end date) would outlive it, and EventBridge would
keep posting events that this platform answers as unknown.
`;
    return cloudArtifacts(ctx, "aws", readme);
  },
  matchTrigger(event, tokenId, ctx): MatchResult {
    return matchCloud("aws", event, tokenId, ctx);
  },
};

/**
 * Azure service principal decoy: an Entra ID application with no role and
 * no API permission. Each sign-in with its secret reaches a Log Analytics
 * workspace, and a scheduled query alert posts it to `/<id>/azure/<secret>`
 * (a webhook sets no header, so the secret is the last path segment).
 */
export const azureConfigToken: TokenTypeDefinition = {
  id: "azure_config",
  label: "Azure Service Principal Decoy",
  description:
    "A real Entra ID service principal with no role and no API permission, made by a Terraform module you apply in your own tenant (Entra ID P1 or P2 needed). Each sign-in with its secret is sent by an Azure Monitor alert to this platform, minutes after Entra ID logs it.",
  group: "cloud",
  configSchema: z.object({}),
  generate(ctx) {
    const ingestUrl = `${ctx.gatewayOrigin}/${ctx.tokenId}/azure`;
    const readme = `Azure service principal decoy: token ${ctx.tokenId}

This token becomes a real Entra ID application and service principal, with
no role and no API permission, in your own tenant. Setting it up takes two
steps.

1. Download this token's Terraform module from the console and apply it in
   the tenant and subscription to watch:
     terraform init
     terraform apply
   It creates the application, its service principal and a client secret,
   sends the tenant's service principal sign-in logs to a Log Analytics
   workspace, and adds an alert whose action group posts each sign-in with
   that secret to an address under
     ${ingestUrl}
   The module holds the full address: its last path segment is a secret.

   It needs a Microsoft Entra ID P1 or P2 licence, at least the Security
   Administrator role in Entra ID for the tenant's diagnostic setting, and
   Contributor on the subscription. The diagnostic setting sends every
   service principal sign-in of the tenant, not only this one's, to a
   workspace billed per GB; a workspace transformation can drop the others,
   and the module does not make one. Its first logs can take up to three
   days; after that a sign-in is reported minutes after Entra ID logs it,
   however late its record arrives. The alert normally posts each sign-in
   twice (its runs overlap so that a delayed run loses nothing); the
   console records one incident per sign-in.

   Anyone with Reader on the module's resource group, or on the
   subscription above it, can read the address with its secret and post
   events the console takes for uses of the key: apply it where only the
   people who may see this decoy hold Reader.

2. Paste the service principal back into the console:
     terraform output tenant_id
     terraform output client_id
     terraform output -raw client_secret
   Until then the decoy is not armed: the console has no secret to plant or
   to download.

Once it is armed, download the credentials file, or plant it on an enrolled
host as an azure_profile breadcrumb. A sign-in with the client secret,
reported by the alert, is recorded as a critical key_used incident. Any other
request to the address above is recorded as a low probe.

The Terraform state file holds the client secret and the webhook address:
keep it where you keep other secrets.

When you delete this token, run terraform destroy with the module too.
Deleting the token removes nothing from your tenant: the application and
its client secret (valid until 2099) would outlive it, and the alert would
keep posting events that this platform answers as unknown.
`;
    return cloudArtifacts(ctx, "azure", readme);
  },
  matchTrigger(event, tokenId, ctx): MatchResult {
    return matchCloud("azure", event, tokenId, ctx);
  },
};


/**
 * Honeypot placeholder token: the managed token a sensor references so
 * agent-side detections are linked to something revocable/alertable.
 * It never triggers from the gateway — only agent reports hit it.
 */
export const honeypotToken: TokenTypeDefinition = {
  id: "honeypot",
  label: "Honeypot Link",
  description:
    "Reference token for agent-side honeypot sensors. Create one per honeypot deployment and point the sensor's token_id at it.",
  group: "agent",
  configSchema: z.object({
    sensor: z.string().optional(),
    host: z.string().optional(),
  }),
  generate(ctx) {
    const sensor = ctx.config["sensor"] ? String(ctx.config["sensor"]) : "any";
    const host = ctx.config["host"] ? String(ctx.config["host"]) : "";
    return [
      {
        kind: "url",
        label: `Sensor reference (${sensor}${host ? ` on ${host}` : ""})`,
        value: `token_id=${ctx.tokenId}`,
      },
    ];
  },
  matchTrigger(_event, _tokenId): MatchResult {
    return { matched: false }; // gateway events never trigger honeypot links
  },
};
