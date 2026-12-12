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
 */
function hcl(value: string): string {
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

/** The ingest secret travels in a header (AWS) or a path segment (Azure): URL-safe characters only. */
const INGEST_SECRET = new RegExp(`^[A-Za-z0-9._~-]{16,${CLOUD_SECRET_MAX}}$`);

function checkModuleInput(i: CloudModuleInput): void {
  if (!tokenIdSchema.safeParse(i.tokenId).success) throw new Error("cloud module: not a valid token id");
  if (!INGEST_SECRET.test(i.ingestSecret)) {
    throw new Error(`cloud module: the ingest secret must be 16 to ${CLOUD_SECRET_MAX} URL-safe characters`);
  }
}

/**
 * The AWS module: an IAM user whose one policy denies every action, its
 * access key, and an EventBridge rule that sends each CloudTrail record of
 * that key to `<gatewayOrigin>/<tokenId>/aws` through an API destination
 * whose connection presents the ingest secret in `x-api-key`.
 */
export function renderAwsModule(i: CloudModuleInput): string {
  checkModuleInput(i);
  const n = i.names;
  return `# An IAM user that may do nothing, and the wiring that reports each use of its key.
#
# Apply it in the AWS account and region to watch:
#   terraform init
#   terraform apply
# then paste the access key back into the console:
#   terraform output access_key_id
#   terraform output -raw secret_access_key
#
# - A CloudTrail trail that logs management events in this region is assumed:
#   EventBridge receives "AWS API Call via CloudTrail" events only from a trail.
# - The rule sees calls made in its own region only (the provider's region
#   below). A call made with the key in another region is not reported.
# - The Terraform state file holds both secrets: the access key's secret, and
#   the secret the EventBridge connection presents to the address below. Keep
#   the state where you keep other secrets.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

provider "aws" {
  region = ${hcl(n.region)}
}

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

# Where each record goes, and the secret presented with it.
resource "aws_cloudwatch_event_connection" "main" {
  name               = ${hcl(n.identity)}
  authorization_type = "API_KEY"

  auth_parameters {
    api_key {
      key   = "x-api-key"
      value = ${hcl(i.ingestSecret)}
    }
  }
}

resource "aws_cloudwatch_event_api_destination" "main" {
  name                = ${hcl(n.identity)}
  invocation_endpoint = ${hcl(`${i.gatewayOrigin}/${i.tokenId}/aws`)}
  http_method         = "POST"
  connection_arn      = aws_cloudwatch_event_connection.main.arn
}

# Every API call made with the access key, as CloudTrail records it.
resource "aws_cloudwatch_event_rule" "main" {
  name = ${hcl(n.identity)}

  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      userIdentity = {
        accessKeyId = [aws_iam_access_key.main.id]
      }
    }
  })
}

# The role EventBridge takes to deliver: it may invoke this one destination.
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
        Effect   = "Allow"
        Action   = "events:InvokeApiDestination"
        Resource = aws_cloudwatch_event_api_destination.main.arn
      },
    ]
  })
}

resource "aws_cloudwatch_event_target" "main" {
  rule     = aws_cloudwatch_event_rule.main.name
  arn      = aws_cloudwatch_event_api_destination.main.arn
  role_arn = aws_iam_role.events.arn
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

/**
 * The Azure module: an Entra ID application and service principal with a
 * client secret and no role and no API permission, its sign-in logs sent to
 * a Log Analytics workspace, and a scheduled query alert whose action group
 * posts each sign-in to `<gatewayOrigin>/<tokenId>/azure/<ingestSecret>` (a
 * webhook cannot set a header, so the secret is the last path segment).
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
# - Service principal sign-in logs need a Microsoft Entra ID P1 or P2 licence.
# - A sign-in reaches the alert once the workspace has ingested it, which takes
#   minutes; the alert does not resolve itself (auto-mitigation is off).
# - The Terraform state file holds both secrets: the client secret, and the
#   webhook address, whose last path segment is a secret. Keep the state where
#   you keep other secrets.

terraform {
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = ">= 3.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.0"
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

# Every sign-in with the application's credentials, one alert per distinct
# caller, result, resource and time.
resource "azurerm_monitor_scheduled_query_rules_alert_v2" "main" {
  name                    = ${hcl(`${n.identity}-signin`)}
  resource_group_name     = azurerm_resource_group.main.name
  location                = azurerm_resource_group.main.location
  scopes                  = [azurerm_log_analytics_workspace.main.id]
  severity                = 1
  evaluation_frequency    = "PT5M"
  window_duration         = "PT5M"
  auto_mitigation_enabled = false

  criteria {
    query                   = "AADServicePrincipalSignInLogs | where AppId == \\"\${azuread_application.main.client_id}\\" | project TimeGenerated, AppId, IPAddress, ResultType, ResourceDisplayName, CreatedDateTime = tostring(CreatedDateTime)"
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

    failing_periods {
      minimum_failing_periods_to_trigger_alert = 1
      number_of_evaluation_periods             = 1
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
