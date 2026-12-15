/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { CLOUD_SECRET_MAX, CLOUD_TOKEN_PROVIDER, tokenIdSchema, type CloudTokenType } from "@f0/deception-shared";

/*
 * What an operator applies and what a host is given for a cloud decoy: the
 * Terraform module that makes the powerless identity and wires its use to
 * the gateway, and the credentials file of the key it outputs. Pure
 * functions of their inputs, with no randomness and no store: the API holds
 * the secrets and draws the names, and passes them in.
 *
 * Every value is placed so that it cannot change the text around it: in the
 * modules each one is an escaped HCL string (no live `${` or `%{`, no raw
 * line break, never in a comment); in the credentials files a value outside
 * a plain character set is refused, because INI and .env have no escapes.
 */

/** The names a cloud decoy is given in the cloud, drawn per token by the API. */
export interface CloudNames {
  /** The IAM user name, or the Entra ID application's display name. */
  identity: string;
  /** The profile (section) name of the credentials file. */
  profile: string;
  /** The AWS region or Azure location the module watches. */
  region: string;
}

export interface CloudModuleInput {
  tokenId: string;
  gatewayOrigin: string;
  /** The token's ingest secret: the provider presents it with each event. */
  ingestSecret: string;
  names: CloudNames;
}

/** Whether a token type is one of the two cloud decoys. */
export function isCloudTokenType(type: string): type is CloudTokenType {
  return Object.hasOwn(CLOUD_TOKEN_PROVIDER, type);
}

/**
 * An HCL quoted string holding `value` exactly: `\` and `"` escaped, every
 * control and line-separator character as an escape, and `${` / `%{` doubled
 * so that they are literal text, never an interpolation or a directive.
 * Every value a module places is checked first (checkModuleInput); this is
 * the second guard, exported for its test.
 */
export function hclString(value: string): string {
  let out = "";
  for (const ch of value) {
    const code = ch.codePointAt(0)!;
    if (ch === "\\") out += "\\\\";
    else if (ch === '"') out += '\\"';
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (code < 0x20 || code === 0x7f || code === 0x2028 || code === 0x2029 || (code >= 0xd800 && code <= 0xdfff)) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else out += ch;
  }
  // Function replacements: in a replacement string, `$$` would mean one `$`.
  return `"${out.replaceAll("${", () => "$${").replaceAll("%{", () => "%%{")}"`;
}
const hcl = hclString;

/** The ingest secret travels in a header (AWS) or a path segment (Azure): URL-safe characters only. */
const INGEST_SECRET = new RegExp(`^[A-Za-z0-9._~-]{16,${CLOUD_SECRET_MAX}}$`);

/**
 * An identity name every name derived from it accepts: the longest is the
 * IAM role `<identity>-events` (IAM: 64 characters), and the Log Analytics
 * workspace `<identity>-logs` must be 4 to 63 letters, digits and hyphens,
 * starting and ending with a letter or digit. EventBridge connection,
 * destination and rule names take 1 to 64 of `[.\-_A-Za-z0-9]`.
 */
export const CLOUD_IDENTITY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9-]{2,40}$/;

/** An AWS region (`eu-west-1`) or an Azure location (`westeurope`). */
export const CLOUD_REGION_PATTERN = /^[a-z][a-z0-9-]{1,31}$/;

/**
 * A host name or IPv4 address, lower-case as the URL parser writes it, with
 * an optional port. Narrower than what a URL host may hold (`$ { } "`): the
 * origin goes into an HCL string, and the quoting stays behind this check.
 */
const ORIGIN_HOST = /^[a-z0-9.-]+(?::[0-9]{1,5})?$/;

/** A bare `https:` origin: no path, query, fragment or credentials, written as the URL parser writes it. */
function isHttpsOrigin(origin: string): boolean {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  return (
    url.protocol === "https:" &&
    url.username === "" &&
    url.password === "" &&
    ORIGIN_HOST.test(url.host) &&
    url.origin === origin
  );
}

function checkModuleInput(i: CloudModuleInput): void {
  if (!tokenIdSchema.safeParse(i.tokenId).success) throw new Error("cloud module: not a valid token id");
  if (!INGEST_SECRET.test(i.ingestSecret)) {
    throw new Error(`cloud module: the ingest secret must be 16 to ${CLOUD_SECRET_MAX} URL-safe characters`);
  }
  if (!isHttpsOrigin(i.gatewayOrigin)) {
    throw new Error("cloud module: the gateway origin must be a bare https origin (no path, query or credentials)");
  }
  if (!CLOUD_IDENTITY_PATTERN.test(i.names.identity)) {
    throw new Error("cloud module: the identity name must be 3 to 41 letters, digits and hyphens, not starting with a hyphen");
  }
  if (!CLOUD_REGION_PATTERN.test(i.names.region)) throw new Error("cloud module: not a region name");
}

/** Attribute lines, their `=` aligned as `terraform fmt` aligns them. */
function attrs(indent: string, pairs: readonly (readonly [string, string])[]): string {
  const width = Math.max(...pairs.map(([k]) => k.length));
  return pairs.map(([k, v]) => `${indent}${k.padEnd(width)} = ${v}`).join("\n");
}

/** A list of references, one per line, at `indent` (the line holding its `[`). */
function refList(indent: string, refs: readonly string[]): string {
  return `[\n${refs.map((r) => `${indent}  ${r},`).join("\n")}\n${indent}]`;
}

/**
 * The most events a second an AWS module's API destination posts to the
 * gateway (its `invocation_rate_limit_per_second`; EventBridge's default is
 * 300). Above it EventBridge queues the events and retries them for up
 * to 24 hours (its default retry policy), then drops them: the module sets
 * no dead-letter queue. It bounds what one stolen key can make the gateway
 * and the API take in.
 */
export const AWS_INVOCATION_RATE_LIMIT = 5;

/** Where IAM calls, and STS calls to its global endpoint, are logged. */
const GLOBAL_EVENTS_REGION = "us-east-1";

/**
 * One delivery: the connection that presents the ingest secret, the API
 * destination, the rule that picks the user's calls out of CloudTrail's
 * events, and the target that joins them. `label` names the resources;
 * `provider` is set for the copy in us-east-1.
 */
function awsDelivery(label: string, provider: string | null, i: CloudModuleInput, comment: string): string {
  const p: (readonly [string, string])[] = provider === null ? [] : [["provider", provider]];
  return `${comment}
resource "aws_cloudwatch_event_connection" "${label}" {
${attrs("  ", [...p, ["name", hcl(i.names.identity)], ["authorization_type", '"API_KEY"']])}

  auth_parameters {
    api_key {
      key   = "x-api-key"
      value = ${hcl(i.ingestSecret)}
    }
  }
}

resource "aws_cloudwatch_event_api_destination" "${label}" {
${attrs("  ", [
  ...p,
  ["name", hcl(i.names.identity)],
  ["invocation_endpoint", hcl(`${i.gatewayOrigin}/${i.tokenId}/aws`)],
  ["http_method", '"POST"'],
  ["invocation_rate_limit_per_second", String(AWS_INVOCATION_RATE_LIMIT)],
  ["connection_arn", `aws_cloudwatch_event_connection.${label}.arn`],
])}
}

# Every API call the user makes, read-only or not, with its access key or
# with temporary credentials it got from sts:GetSessionToken (which have
# another key id, so the user's ARN is matched too).
resource "aws_cloudwatch_event_rule" "${label}" {
${attrs("  ", [...p, ["name", hcl(i.names.identity)], ["state", '"ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"']])}

  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      "$or" = [
        {
          userIdentity = {
            arn = [aws_iam_user.main.arn]
          }
        },
        {
          userIdentity = {
            accessKeyId = [aws_iam_access_key.main.id]
          }
        },
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "${label}" {
${attrs("  ", [
  ...p,
  ["rule", `aws_cloudwatch_event_rule.${label}.name`],
  ["arn", `aws_cloudwatch_event_api_destination.${label}.arn`],
  ["role_arn", "aws_iam_role.events.arn"],
])}
}
`;
}

/**
 * The AWS module: an IAM user whose one policy denies every action, its
 * access key, and EventBridge rules that send each CloudTrail record of the
 * user's calls to `<gatewayOrigin>/<tokenId>/aws` through an API destination
 * whose connection presents the ingest secret in `x-api-key`: one in the
 * module's region and, unless that is us-east-1, a second in us-east-1.
 *
 * What it can and cannot see is stated in the header it writes, from the
 * providers' documentation:
 * - EventBridge rule `state` ENABLED matches write management events only;
 *   ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS adds the read-only ones
 *   (EventBridge User Guide, "Receiving read-only management events from AWS
 *   services"; PutRule `State`). The Terraform argument `state` arrived in
 *   the AWS provider 5.27.0 (its CHANGELOG, #34510).
 * - CloudTrail records IAM calls, and STS calls to the global endpoint, in
 *   us-east-1; calls to a regional STS endpoint in that region (CloudTrail
 *   User Guide, "CloudTrail concepts", global service events; IAM User
 *   Guide, "Manage AWS STS in an AWS Region").
 * - sts:GetSessionToken needs no permission and cannot be denied by a policy
 *   (IAM User Guide, "Permissions for GetSessionToken"); a call made with its
 *   credentials states their key id, and CloudTrail may leave `accessKeyId`
 *   out or empty (CloudTrail userIdentity element), so the rules match the
 *   user's ARN as well as the key id (`$or`, EventBridge content filtering).
 * - Data events (S3 object access, for example) reach EventBridge only when
 *   the trail logs that data event type (EventBridge User Guide, "AWS service
 *   events delivered via AWS CloudTrail").
 * - Not settled by the documentation: whether the trail must itself log
 *   read events for EventBridge to receive them, and whether a call CloudTrail
 *   records as denied (`errorCode` AccessDenied) is delivered to EventBridge.
 * - The events role trusts the events service only for this account's rules
 *   (EventBridge User Guide, "Cross-service confused deputy prevention").
 */
export function renderAwsModule(i: CloudModuleInput): string {
  checkModuleInput(i);
  const n = i.names;
  const withGlobal = n.region !== GLOBAL_EVENTS_REGION;
  const labels = withGlobal ? ["main", "global"] : ["main"];
  const regions = withGlobal
    ? `# - The rule "main" watches the provider's region below, and the rule
#   "global" watches us-east-1, where CloudTrail records IAM calls and STS
#   calls made to its global endpoint (sts.amazonaws.com). A call made with
#   the key in any other region is not reported.`
    : `# - The rule watches us-east-1 (the provider's region below), where
#   CloudTrail also records IAM calls and STS calls made to its global
#   endpoint (sts.amazonaws.com). A call made with the key in any other
#   region is not reported.`;
  return `# An IAM user that may do nothing, and the wiring that reports each use of its key.
#
# Apply it in the AWS account to watch:
#   terraform init
#   terraform apply
# then paste the access key back into the console:
#   terraform output access_key_id
#   terraform output -raw secret_access_key
#
# What it needs:
# - The aws partition only: GovCloud (aws-us-gov) and China (aws-cn) have no
#   us-east-1, and this module does not support them.
# - A CloudTrail trail with logging on: EventBridge receives "AWS API Call via
#   CloudTrail" events only while a trail logs. Use a multi-Region trail that
#   logs read and write management events and includes global service
#   events; AWS's documentation does not say whether a trail that logs write
#   events only still lets EventBridge see read-only calls.
# - The AWS provider 5.27 or later, for the rule state
#   ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS. With the state ENABLED a
#   rule matches write calls only, and a stolen key's first calls are usually
#   reads (sts get-caller-identity, List*, Describe*).
#
# What it reports, and what it does not:
${regions}
# - Every management call the user makes there, read-only or not, with its
#   access key or with temporary credentials from sts:GetSessionToken (no
#   policy can deny that call; its credentials carry another key id, so the
#   rules also match the user's ARN).
# - Not data events (S3 object reads and writes, for example): a trail logs
#   none unless it is set to, and only the data event types it logs reach
#   EventBridge.
# - CloudTrail records a denied call with its errorCode; AWS's documentation
#   does not say whether such a record is delivered to EventBridge.
# - Read-only management events can be many. The rules see them all and
#   forward only this user's.
# - At most ${AWS_INVOCATION_RATE_LIMIT} events a second are posted to the address below (the
#   API destination's invocation_rate_limit_per_second), so a burst of calls
#   with the key cannot flood it. EventBridge queues the rest and retries
#   them for up to 24 hours, then drops them: there is no dead-letter queue.
#
# What it holds:
# - The Terraform state file holds both secrets: the access key's secret, and
#   the secret the EventBridge connection presents to the address below. Keep
#   the state where you keep other secrets.
# - EventBridge keeps the connection's API key (the ingest secret) in a
#   Secrets Manager secret in this account: anyone who can read that secret
#   can forge a key_used, as anyone who has the state can.
# - Deleting the token in the console removes nothing here: run
#   terraform destroy as well. Otherwise the user and its access key (which
#   has no end date) outlive the token, and EventBridge keeps posting events
#   the console answers as unknown.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.27"
    }
  }
}

provider "aws" {
  region = ${hcl(n.region)}
}
${
  withGlobal
    ? `
provider "aws" {
  alias  = "us_east_1"
  region = "us-east-1"
}
`
    : ""
}
data "aws_caller_identity" "current" {}

resource "aws_iam_user" "main" {
  name = ${hcl(n.identity)}
}

# Its only policy: every action, on every resource, denied.
resource "aws_iam_user_policy" "main" {
  name = ${hcl(n.identity)}
  user = aws_iam_user.main.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Deny"
        Action   = "*"
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_access_key" "main" {
  user = aws_iam_user.main.name
}

${awsDelivery("main", null, i, "# Where each record goes, and the secret presented with it.")}${
    withGlobal
      ? `
${awsDelivery(
  "global",
  "aws.us_east_1",
  i,
  "# The same in us-east-1, where IAM calls and calls to STS's global endpoint are recorded.",
)}`
      : ""
  }
# The role EventBridge takes to deliver: only for this account's rules, and it
# may invoke these destinations only.
resource "aws_iam_role" "events" {
  name = ${hcl(`${n.identity}-events`)}

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "events.amazonaws.com"
        }
        Action = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = data.aws_caller_identity.current.account_id
          }
          ArnLike = {
            "aws:SourceArn" = ${refList("            ", labels.map((l) => `aws_cloudwatch_event_rule.${l}.arn`))}
          }
        }
      },
    ]
  })
}

resource "aws_iam_role_policy" "events" {
  name = ${hcl(`${n.identity}-events`)}
  role = aws_iam_role.events.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = "events:InvokeApiDestination"
        Resource = ${refList("        ", labels.map((l) => `aws_cloudwatch_event_api_destination.${l}.arn`))}
      },
    ]
  })
}

output "access_key_id" {
  value = aws_iam_access_key.main.id
}

output "secret_access_key" {
  value     = aws_iam_access_key.main.secret
  sensitive = true
}
`;
}

/** An action group's short name: at most 12 letters, digits and hyphens, from the identity. */
function shortName(identity: string): string {
  const s = identity.replace(/[^A-Za-z0-9-]/g, "").slice(0, 12).replace(/-+$/, "");
  return s === "" ? "alerts" : s;
}

/** The client secret's end date: fixed, so the module is the same bytes on every render. */
const AZURE_SECRET_END = "2099-12-31T23:59:59Z";

/**
 * The Azure module: an Entra ID application and service principal with a
 * client secret and no role and no API permission, the tenant's service
 * principal sign-in logs sent to a Log Analytics workspace, and a scheduled
 * query alert whose action group posts each sign-in to
 * `<gatewayOrigin>/<tokenId>/azure/<ingestSecret>` (a webhook cannot set a
 * header, so the secret is the last path segment).
 *
 * What it needs and costs is stated in the header it writes, from Microsoft's
 * documentation:
 * - Licence: Microsoft Entra ID P1 or P2 to export sign-in logs (Entra,
 *   "Analyze activity logs with Log Analytics"; Sentinel's Entra connector).
 * - Role: at least Security Administrator for the tenant's diagnostic setting
 *   (Entra, "Configure diagnostic settings"; "Integrate activity logs with
 *   Azure Monitor logs").
 * - Cost: the ServicePrincipalSignInLogs category is the narrowest; a
 *   diagnostic setting cannot filter within a category, a workspace
 *   transformation can (Azure Monitor, "Diagnostic settings"; "Tables that
 *   support transformations": AADServicePrincipalSignInLogs). This module
 *   makes no transformation: the workspace's data collection rule and the
 *   workspace refer to each other, and none of it can be validated here.
 * - Limit: five diagnostic settings per resource (Azure Monitor, "Diagnostic
 *   settings"); Entra's pages state no limit for the tenant's own.
 * - Delay: Entra batches log events about every five minutes ("Log
 *   integration options"); a new setting can take up to three days to send
 *   logs ("Configure diagnostic settings"), Azure Monitor says 90 minutes.
 * - The alert: `query_time_range_override` takes at most P2D (azurerm
 *   documentation; "Create a log search alert rule": two days at most);
 *   `ingestion_time()` with a wider TimeGenerated filter is the documented way
 *   to select by arrival ("Log data ingestion time"); a TimeGenerated more
 *   than two days before receipt is replaced by the receipt time (same page),
 *   so every row is inside the two days. Dimensions: string or numeric
 *   columns only, at most six per rule, each combination its own alert
 *   ("Create a log search alert rule"). Counting violations needs a datetime
 *   column, so the query returns none and sets no failing periods. Not
 *   settled by the documentation: how `window_duration` bins rows when the
 *   query returns no datetime column.
 * - The client secret: Microsoft Graph's addPassword defaults to two years;
 *   a sign-in with an expired secret fails (AADSTS7000222), and no page says
 *   whether that failure is in the service principal sign-in log, so the
 *   secret is given a far end date.
 * - The webhook address is a plain property of the action group, readable
 *   with Reader; only a secure webhook (Entra ID authentication) avoids a
 *   secret in it, and it cannot authenticate to the gateway.
 */
export function renderAzureModule(i: CloudModuleInput): string {
  checkModuleInput(i);
  const n = i.names;
  return `# An Entra ID application and service principal with no role and no API
# permission, and the wiring that reports each sign-in with its secret.
#
# Apply it in the tenant and subscription to watch (ARM_SUBSCRIPTION_ID set):
#   terraform init
#   terraform apply
# then paste the service principal back into the console:
#   terraform output tenant_id
#   terraform output client_id
#   terraform output -raw client_secret
#
# What it needs:
# - Microsoft Entra ID P1 or P2: without it sign-in logs are not exported.
# - At least the Security Administrator role in Entra ID, for the tenant's
#   diagnostic setting; in the subscription, the right to create a resource
#   group, a Log Analytics workspace, an action group and an alert rule
#   (Contributor).
# - A free diagnostic setting: Azure Monitor allows five diagnostic settings
#   per resource, and Entra ID's documentation states no other limit for the
#   tenant's own.
#
# What it costs:
# - The diagnostic setting exports every service principal sign-in of the
#   tenant, not only this application's, into a workspace billed per GB
#   ingested (PerGB2018, kept 30 days). ServicePrincipalSignInLogs is the
#   narrowest category, and a diagnostic setting cannot filter inside one. A
#   workspace transformation on AADServicePrincipalSignInLogs can drop the
#   other rows as they arrive; this module does not make one.
# - Each sign-in is its own alert, billed as one.
#
# How fast it reports:
# - A new diagnostic setting can take up to three days to send its first
#   logs; after that Entra ID sends them in batches about every five minutes.
# - Every five minutes the alert reads the rows the workspace ingested in the
#   last ten minutes, of sign-ins up to two days old. Azure Monitor replaces
#   a time more than two days before receipt with the time of receipt, so a
#   sign-in is reported however late its record arrives.
# - A sign-in is normally posted twice: consecutive runs overlap by design,
#   so that a run delayed by up to five minutes loses nothing. The console
#   records one incident per sign-in. A run delayed by more than five
#   minutes can miss rows.
# - The alert is stateless (auto-mitigation is off: it does not resolve
#   itself), and a stateless rule fires at most 6,000 alerts per evaluation:
#   sign-ins beyond that in one run are not posted.
# - The client secret is valid until 2099: Microsoft Graph's default is two
#   years, and Microsoft's documentation does not say that a sign-in with an
#   expired secret reaches this log. If the tenant's app management policy
#   limits a secret's lifetime, apply fails: shorten end_date.
#
# Who can read what:
# - The webhook address of the action group ends with the ingest secret, and
#   Azure keeps it as a plain property: anyone with Reader on the resource
#   group this module makes, or on the subscription or management group
#   above it, can read it and post events the console takes for uses of the
#   key. Apply it where only the people who may see this decoy hold Reader.
# - The Terraform state file holds both secrets: the client secret, and the
#   webhook address. Keep the state where you keep other secrets.
# - Deleting the token in the console removes nothing here: run
#   terraform destroy as well. Otherwise the application and its client
#   secret (valid until 2099) outlive the token, and the alert keeps posting
#   events the console answers as unknown.

terraform {
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = ">= 3.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.11"
    }
  }
}

provider "azurerm" {
  features {}
}

data "azuread_client_config" "current" {}

# It asks for no API permission and is given no role: it may do nothing.
resource "azuread_application" "main" {
  display_name = ${hcl(n.identity)}
}

resource "azuread_service_principal" "main" {
  client_id = azuread_application.main.client_id
}

resource "azuread_application_password" "main" {
  application_id = azuread_application.main.id
  end_date       = ${hcl(AZURE_SECRET_END)}
}

resource "azurerm_resource_group" "main" {
  name     = ${hcl(`rg-${n.identity}`)}
  location = ${hcl(n.region)}
}

resource "azurerm_log_analytics_workspace" "main" {
  name                = ${hcl(`${n.identity}-logs`)}
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
}

# The tenant's service principal sign-ins, into the workspace.
resource "azurerm_monitor_aad_diagnostic_setting" "main" {
  name                       = ${hcl(`${n.identity}-signins`)}
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log {
    category = "ServicePrincipalSignInLogs"
  }
}

# Where each alert goes: the secret is the address's last path segment.
resource "azurerm_monitor_action_group" "main" {
  name                = ${hcl(`${n.identity}-alerts`)}
  resource_group_name = azurerm_resource_group.main.name
  short_name          = ${hcl(shortName(n.identity))}

  webhook_receiver {
    name                    = ${hcl(n.identity)}
    service_uri             = ${hcl(`${i.gatewayOrigin}/${i.tokenId}/azure/${i.ingestSecret}`)}
    use_common_alert_schema = true
  }
}

# Every sign-in with the application's credentials, by when it arrived, one
# alert per distinct caller, result, resource and time.
resource "azurerm_monitor_scheduled_query_rules_alert_v2" "main" {
  name                      = ${hcl(`${n.identity}-signin`)}
  resource_group_name       = azurerm_resource_group.main.name
  location                  = azurerm_resource_group.main.location
  scopes                    = [azurerm_log_analytics_workspace.main.id]
  severity                  = 1
  evaluation_frequency      = "PT5M"
  window_duration           = "PT5M"
  query_time_range_override = "P2D"
  auto_mitigation_enabled   = false

  criteria {
    query                   = "AADServicePrincipalSignInLogs | where TimeGenerated > ago(2d) | where ingestion_time() > ago(10m) | where AppId == \\"\${azuread_application.main.client_id}\\" | project AppId, IPAddress, ResultType, ResourceDisplayName, CreatedDateTime = tostring(CreatedDateTime)"
    time_aggregation_method = "Count"
    operator                = "GreaterThan"
    threshold               = 0

    dimension {
      name     = "AppId"
      operator = "Include"
      values   = ["*"]
    }

    dimension {
      name     = "IPAddress"
      operator = "Include"
      values   = ["*"]
    }

    dimension {
      name     = "ResultType"
      operator = "Include"
      values   = ["*"]
    }

    dimension {
      name     = "ResourceDisplayName"
      operator = "Include"
      values   = ["*"]
    }

    dimension {
      name     = "CreatedDateTime"
      operator = "Include"
      values   = ["*"]
    }
  }

  action {
    action_groups = [azurerm_monitor_action_group.main.id]
  }
}

output "tenant_id" {
  value = data.azuread_client_config.current.tenant_id
}

output "client_id" {
  value = azuread_application.main.client_id
}

output "client_secret" {
  value     = azuread_application_password.main.value
  sensitive = true
}
`;
}

/** A credentials-file profile name: a section header must hold no `]`, `=`, space or line break. */
const PROFILE = /^[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}$/;
/** An INI value: printable ASCII without space, so it can neither end its line nor be trimmed. */
const INI_VALUE = /^[\x21-\x7e]{1,256}$/;
const REGION = /^[a-z0-9-]{1,32}$/;

/**
 * An AWS shared credentials file (`~/.aws/credentials`): one `[profile]`
 * section with the access key id and secret, and `region` when given.
 */
export function renderAwsCredentials(i: {
  profile: string;
  accessKeyId: string;
  secretAccessKey: string;
  region: string | null;
  eol: "\n" | "\r\n";
}): string {
  if (!PROFILE.test(i.profile)) throw new Error("aws credentials: the profile name has characters a section cannot hold");
  if (!INI_VALUE.test(i.accessKeyId)) throw new Error("aws credentials: the access key id is not one plain line");
  if (!INI_VALUE.test(i.secretAccessKey)) throw new Error("aws credentials: the secret access key is not one plain line");
  if (i.region !== null && !REGION.test(i.region)) throw new Error("aws credentials: not a region name");
  const lines = [
    `[${i.profile}]`,
    `aws_access_key_id = ${i.accessKeyId}`,
    `aws_secret_access_key = ${i.secretAccessKey}`,
    ...(i.region === null ? [] : [`region = ${i.region}`]),
  ];
  return lines.map((l) => l + i.eol).join("");
}

/** A .env value: the characters of a GUID or an Entra ID client secret, nothing a shell or dotenv reads specially. */
const ENV_VALUE = /^[A-Za-z0-9~._+/=-]{1,256}$/;

/**
 * An Azure service principal's credentials: `env`, the three variables the
 * Azure SDKs' environment credential reads; `json`, the object
 * `az ad sp create-for-rbac` prints (`appId`, `displayName`, `password`,
 * `tenant`).
 */
export function renderAzureCredentials(i: {
  form: "env" | "json";
  displayName: string;
  tenantId: string;
  clientId: string;
  clientSecret: string;
  eol: "\n" | "\r\n";
}): string {
  if (i.form === "json") {
    const json = JSON.stringify(
      { appId: i.clientId, displayName: i.displayName, password: i.clientSecret, tenant: i.tenantId },
      null,
      2,
    );
    // JSON.stringify escapes every line break inside a string, so these are its own.
    return json.split("\n").join(i.eol) + i.eol;
  }
  for (const [field, value] of [
    ["tenant id", i.tenantId],
    ["client id", i.clientId],
    ["client secret", i.clientSecret],
  ] as const) {
    if (!ENV_VALUE.test(value)) throw new Error(`azure credentials: the ${field} is not one plain value`);
  }
  return [
    `AZURE_TENANT_ID=${i.tenantId}`,
    `AZURE_CLIENT_ID=${i.clientId}`,
    `AZURE_CLIENT_SECRET=${i.clientSecret}`,
  ]
    .map((l) => l + i.eol)
    .join("");
}
