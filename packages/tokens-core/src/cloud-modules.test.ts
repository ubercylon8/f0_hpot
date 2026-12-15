/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  CLOUD_IDENTITY_PATTERN,
  CLOUD_REGION_PATTERN,
  hclString,
  isCloudTokenType,
  renderAwsCredentials,
  renderAwsModule,
  renderAzureCredentials,
  renderAzureModule,
  type CloudNames,
} from "./cloud-modules.js";

/** The words no value an attacker can read may hold (as in the API's breadcrumb wording). */
const FORBIDDEN_WORDS = /f0|hpot|deception|canary|honeypot|decoy|breadcrumb/i;

const cloudId = "abcdefghjkmn";
const gatewayOrigin = "https://tokens.example.com";
// Built at run time: a fixed, obviously fake value the provider would present.
const ingestProof = Buffer.from("not a real value: test only").toString("base64url");
const awsNames: CloudNames = { identity: "svc-reports-sync", profile: "reports", region: "eu-west-1" };
const azureNames: CloudNames = { identity: "app-billing-export", profile: "billing", region: "westeurope" };

const aws = () => renderAwsModule({ tokenId: cloudId, gatewayOrigin, ingestSecret: ingestProof, names: awsNames });
const azure = () => renderAzureModule({ tokenId: cloudId, gatewayOrigin, ingestSecret: ingestProof, names: azureNames });

// AWS's documented example key (the "…EXAMPLE" values), joined at run time.
const pastedId = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
const pastedProof = ["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY"].join("/");
const zeroGuid = "00000000-0000-0000-0000-000000000000";
const appGuid = "11111111-2222-3333-4444-555555555555";
const azureProof = ["Xy7Q", "~not.real", "_test-only"].join("");

/* ---------------------------------------------------------------------------
 * A small reader of the HCL the renderers write: enough to tell what is
 * inside a string literal and what is not, which is what a hostile value
 * must never change. It knows quoted templates (escapes, `$${`, `%%{`,
 * `${…}` interpolations, `%{…}` directives), `#` and `//` comments, and
 * refuses anything else that could hide text (heredocs, block comments,
 * a raw newline in a string).
 * ------------------------------------------------------------------------- */

interface Lexed {
  /** The source with every comment removed and every string literal replaced by `""`. */
  skeleton: string;
  /** Each string literal, decoded; an interpolation reads as `${<expression>}`. */
  strings: string[];
  /** The text of every interpolation and directive, in order. */
  interpolations: string[];
}

function lexHcl(src: string): Lexed {
  let i = 0;
  let skeleton = "";
  const strings: string[] = [];
  const interpolations: string[] = [];

  // Reads an interpolation's expression from just after `${` or `%{` to its `}`.
  const readExpression = (): string => {
    let depth = 0;
    let out = "";
    for (;;) {
      const c = src[i];
      if (c === undefined) throw new Error("unterminated interpolation");
      if (c === "\n") throw new Error("newline inside an interpolation");
      if (c === '"') {
        i++;
        out += JSON.stringify(readQuoted());
        continue;
      }
      if (c === "{") depth++;
      if (c === "}") {
        if (depth === 0) {
          i++;
          return out;
        }
        depth--;
      }
      out += c;
      i++;
    }
  };

  // Reads a quoted template from just after its opening quote to just after its closing one.
  const readQuoted = (): string => {
    let out = "";
    for (;;) {
      const c = src[i];
      if (c === undefined) throw new Error("unterminated string");
      if (c === "\n" || c === "\r") throw new Error("raw line break inside a string");
      if (c === '"') {
        i++;
        return out;
      }
      if (c === "\\") {
        const e = src[i + 1];
        const simple: Record<string, string> = { n: "\n", r: "\r", t: "\t", '"': '"', "\\": "\\" };
        if (e !== undefined && e in simple) {
          out += simple[e];
          i += 2;
          continue;
        }
        if (e === "u" && /^[0-9A-Fa-f]{4}$/.test(src.slice(i + 2, i + 6))) {
          out += String.fromCharCode(parseInt(src.slice(i + 2, i + 6), 16));
          i += 6;
          continue;
        }
        throw new Error(`bad escape \\${e ?? ""}`);
      }
      if (src.startsWith("$${", i) || src.startsWith("%%{", i)) {
        out += src[i] + "{";
        i += 3;
        continue;
      }
      if (src.startsWith("${", i) || src.startsWith("%{", i)) {
        const kind = src[i];
        i += 2;
        const expr = readExpression();
        interpolations.push(`${kind}{${expr}}`);
        out += `${kind}{${expr}}`;
        continue;
      }
      out += c;
      i++;
    }
  };

  while (i < src.length) {
    const c = src[i]!;
    if (c === "#" || src.startsWith("//", i)) {
      while (i < src.length && src[i] !== "\n") i++;
      continue;
    }
    if (src.startsWith("/*", i)) throw new Error("block comment");
    if (src.startsWith("<<", i)) throw new Error("heredoc");
    if (c === '"') {
      i++;
      strings.push(readQuoted());
      skeleton += '""';
      continue;
    }
    if (c === "$" || c === "%") {
      // Outside a string these start nothing in HCL; seeing one means a value escaped its string.
      throw new Error(`stray ${c} outside a string`);
    }
    skeleton += c;
    i++;
  }
  return { skeleton, strings, interpolations };
}

/** The top-level blocks of a module, by header (`resource "type" "name"`), each with its text. */
function blocks(src: string): Map<string, string> {
  const out = new Map<string, string>();
  const lines = src.split("\n");
  for (let n = 0; n < lines.length; n++) {
    const head = /^(resource|data|output|provider|terraform)\b(.*)\{$/.exec(lines[n]!);
    if (!head) continue;
    const start = n;
    while (n < lines.length && lines[n] !== "}") n++;
    out.set(`${head[1]}${head[2]!.trimEnd()}`.replace(/\s+/g, " "), lines.slice(start, n + 1).join("\n"));
  }
  return out;
}

function block(src: string, header: string): string {
  const b = blocks(src).get(header);
  if (b === undefined) throw new Error(`no block ${header}`);
  return b;
}

const count = (text: string, needle: string) => text.split(needle).length - 1;

/* ---------------------------------------------------------------------------
 * The value of a `jsonencode(...)` argument, read as data: objects, lists,
 * quoted strings, and references looked up in `refs` (an unknown reference
 * is an error). Enough for the event patterns and policies the modules write.
 * ------------------------------------------------------------------------- */
function hclValue(src: string, refs: Record<string, string>): unknown {
  let i = 0;
  const skip = () => {
    while (i < src.length && /[\s,]/.test(src[i]!)) i++;
  };
  const value = (): unknown => {
    skip();
    const c = src[i];
    if (c === "{") {
      i++;
      const out: Record<string, unknown> = {};
      for (;;) {
        skip();
        if (src[i] === "}") {
          i++;
          return out;
        }
        const key = value();
        if (typeof key !== "string") throw new Error(`bad key at ${i}`);
        skip();
        if (src[i] !== "=") throw new Error(`expected = at ${i}`);
        i++;
        out[key] = value();
      }
    }
    if (c === "[") {
      i++;
      const out: unknown[] = [];
      for (;;) {
        skip();
        if (src[i] === "]") {
          i++;
          return out;
        }
        out.push(value());
      }
    }
    if (c === '"') {
      const end = src.indexOf('"', i + 1);
      const s = src.slice(i + 1, end);
      if (s.includes("\\") || s.includes("${")) throw new Error("escape or interpolation in a pattern string");
      i = end + 1;
      return s;
    }
    const word = /^[A-Za-z_][A-Za-z0-9_.-]*/.exec(src.slice(i))?.[0];
    if (word === undefined) throw new Error(`unexpected ${c} at ${i}`);
    i += word.length;
    // A bare word is an object key unless it is a reference.
    if (word.includes(".")) {
      const r = refs[word];
      if (r === undefined) throw new Error(`unknown reference ${word}`);
      return r;
    }
    return word;
  };
  return value();
}

/** The argument of `<attribute> = jsonencode(` in a block, as data. */
function jsonencoded(blockText: string, attribute: string, refs: Record<string, string>): unknown {
  const at = blockText.indexOf(`${attribute} = jsonencode(`);
  if (at < 0) throw new Error(`no ${attribute}`);
  return hclValue(blockText.slice(at + `${attribute} = jsonencode(`.length), refs);
}

/** EventBridge's matching, for the operators the module uses: exact values in arrays, nested objects, `$or`. */
function patternMatches(pattern: unknown, event: unknown): boolean {
  if (Array.isArray(pattern)) {
    const values = Array.isArray(event) ? event : [event];
    return values.some((v) => pattern.includes(v));
  }
  if (typeof pattern !== "object" || pattern === null) throw new Error("bad pattern");
  return Object.entries(pattern).every(([k, p]) => {
    if (k === "$or") return (p as unknown[]).some((sub) => patternMatches(sub, event));
    const e = typeof event === "object" && event !== null ? (event as Record<string, unknown>)[k] : undefined;
    return e !== undefined && patternMatches(p, e);
  });
}

// AWS's documented example of an "AWS API Call via CloudTrail" event (sts:GetCallerIdentity, read-only).
const cloudTrailEvent = JSON.parse(
  readFileSync(new URL("../../shared/test-vectors/cloud-events/aws-cloudtrail-api-call.json", import.meta.url), "utf8"),
) as { detail: { userIdentity: { arn: string; accessKeyId: string; userName: string } } };

function onPath(cmd: string): boolean {
  return (process.env["PATH"] ?? "").split(delimiter).some((d) => d !== "" && existsSync(join(d, cmd)));
}

describe("the AWS module", () => {
  it("the AWS module denies everything and allows nothing", () => {
    const m = aws();
    const policy = block(m, 'resource "aws_iam_user_policy" "main"');
    expect(count(policy, "Effect")).toBe(1);
    expect(policy).toMatch(/^\s+Effect\s+= "Deny"$/m);
    expect(policy).toMatch(/^\s+Action\s+= "\*"$/m);
    expect(policy).toMatch(/^\s+Resource\s+= "\*"$/m);
    expect(policy).toMatch(/^\s+user\s+= aws_iam_user\.main\.name$/m);

    // Every Allow is the EventBridge role's: its trust in the events service,
    // and its single permission to invoke this one destination.
    const trust = block(m, 'resource "aws_iam_role" "events"');
    const invoke = block(m, 'resource "aws_iam_role_policy" "events"');
    expect(count(m, '"Allow"')).toBe(2);
    expect(count(trust, '"Allow"')).toBe(1);
    expect(count(invoke, '"Allow"')).toBe(1);
    expect(count(m, "Effect")).toBe(3);
    const refs = {
      "data.aws_caller_identity.current.account_id": "ACCOUNT",
      "aws_cloudwatch_event_rule.main.arn": "RULE-MAIN",
      "aws_cloudwatch_event_rule.global.arn": "RULE-GLOBAL",
      "aws_cloudwatch_event_api_destination.main.arn": "DEST-MAIN",
      "aws_cloudwatch_event_api_destination.global.arn": "DEST-GLOBAL",
    };
    // The events service may take the role only for this account's two rules (confused deputy).
    expect(jsonencoded(trust, "assume_role_policy", refs)).toEqual({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { Service: "events.amazonaws.com" },
          Action: "sts:AssumeRole",
          Condition: {
            StringEquals: { "aws:SourceAccount": "ACCOUNT" },
            ArnLike: { "aws:SourceArn": ["RULE-MAIN", "RULE-GLOBAL"] },
          },
        },
      ],
    });
    expect(jsonencoded(invoke, "policy", refs)).toEqual({
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: "events:InvokeApiDestination", Resource: ["DEST-MAIN", "DEST-GLOBAL"] }],
    });
    expect(count(m, 'data "aws_caller_identity" "current" {}')).toBe(1);

    // Nothing else can give the user or the role a permission.
    for (const grant of [
      "aws_iam_policy",
      "aws_iam_user_policy_attachment",
      "aws_iam_role_policy_attachment",
      "aws_iam_group",
      "managed_policy_arns",
      "inline_policy",
    ]) {
      expect(m, grant).not.toMatch(new RegExp(`\\b${grant}\\b`));
    }

    // The resources the brief names, once each.
    for (const header of [
      'resource "aws_iam_user" "main"',
      'resource "aws_iam_access_key" "main"',
      'resource "aws_cloudwatch_event_connection" "main"',
      'resource "aws_cloudwatch_event_api_destination" "main"',
      'resource "aws_cloudwatch_event_rule" "main"',
      'resource "aws_cloudwatch_event_target" "main"',
      'output "access_key_id"',
      'output "secret_access_key"',
    ]) {
      expect(count(m, `${header} {`), header).toBe(1);
    }
    expect(block(m, 'resource "aws_iam_user" "main"')).toContain('name = "svc-reports-sync"');
    expect(m).toContain('provider "aws" {\n  region = "eu-west-1"\n}');
    expect(m).toContain('provider "aws" {\n  alias  = "us_east_1"\n  region = "us-east-1"\n}');
    // The `state` argument of aws_cloudwatch_event_rule arrived in the AWS provider 5.27.0.
    expect(block(m, "terraform")).toMatch(/version = ">= 5\.27"/);

    // The same delivery in the module's region ("main") and in us-east-1 ("global").
    for (const label of ["main", "global"]) {
      const viaUsEast1 = label === "global";
      const rule = block(m, `resource "aws_cloudwatch_event_rule" "${label}"`);
      // Read-only management events reach a rule only in this state.
      expect(rule, label).toMatch(/^ {2}state\s+= "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"$/m);
      expect(rule, label).not.toMatch(/is_enabled/);

      const connection = block(m, `resource "aws_cloudwatch_event_connection" "${label}"`);
      expect(connection, label).toMatch(/authorization_type = "API_KEY"/);
      expect(connection, label).toMatch(/key\s+= "x-api-key"/);

      const destination = block(m, `resource "aws_cloudwatch_event_api_destination" "${label}"`);
      expect(destination, label).toMatch(/http_method\s+= "POST"/);
      // At most 5 events a second reach the gateway; EventBridge retries the rest for up to 24 hours, then drops
      // them: the target has no dead-letter queue.
      expect(destination, label).toMatch(/^ {2}invocation_rate_limit_per_second\s+= 5$/m);
      expect(m).toContain("# - At most 5 events a second are posted to the address below");
      expect(m).toContain(
        "#   with the key cannot flood it. EventBridge queues the rest and retries\n" +
          "#   them for up to 24 hours, then drops them: there is no dead-letter queue.",
      );
      expect(m).not.toMatch(/late, not never|does not drop/);
      // Where the ingest secret is held besides the state.
      expect(m).toContain(
        "# - EventBridge keeps the connection's API key (the ingest secret) in a\n" +
          "#   Secrets Manager secret in this account: anyone who can read that secret\n" +
          "#   can forge a key_used, as anyone who has the state can.",
      );
      expect(destination, label).toMatch(new RegExp(`connection_arn\\s+= aws_cloudwatch_event_connection\\.${label}\\.arn`));

      const target = block(m, `resource "aws_cloudwatch_event_target" "${label}"`);
      expect(target, label).not.toMatch(/dead_letter_config/);
      expect(target, label).toMatch(new RegExp(`rule\\s+= aws_cloudwatch_event_rule\\.${label}\\.name`));
      expect(target, label).toMatch(new RegExp(`arn\\s+= aws_cloudwatch_event_api_destination\\.${label}\\.arn`));
      expect(target, label).toMatch(/role_arn = aws_iam_role\.events\.arn/);

      for (const b of [rule, connection, destination, target]) {
        if (viaUsEast1) expect(b, label).toMatch(/^ {2}provider\s+= aws\.us_east_1$/m);
        else expect(b, label).not.toContain("provider");
      }
    }

    expect(block(m, 'output "access_key_id"')).not.toContain("sensitive");
    expect(block(m, 'output "secret_access_key"')).toMatch(/sensitive = true/);
    expect(block(m, 'output "secret_access_key"')).toMatch(/value\s+= aws_iam_access_key\.main\.secret/);

    // The header comment states what the module needs, reports and misses, and what its state holds.
    const header = m.split("\n").filter((l) => l.startsWith("#")).join("\n");
    for (const claim of [
      /CloudTrail trail/,
      /ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS/,
      /AWS provider 5\.27/,
      /us-east-1/,
      /global endpoint/,
      /GetSessionToken/,
      /data events/,
      /any other region is not reported/,
      /aws partition only/,
      /state file holds both secrets/,
      /terraform destroy/,
      /answers as unknown/,
    ]) {
      expect(header).toMatch(claim);
    }
  });

  it("in us-east-1 the AWS module needs no second delivery", () => {
    const m = renderAwsModule({
      tokenId: cloudId,
      gatewayOrigin,
      ingestSecret: ingestProof,
      names: { ...awsNames, region: "us-east-1" },
    });
    expect(m).not.toContain('"global"');
    expect(m).not.toContain("alias");
    expect(m).not.toContain("aws.us_east_1");
    expect(count(m, ingestProof)).toBe(1);
    const refs = {
      "data.aws_caller_identity.current.account_id": "ACCOUNT",
      "aws_cloudwatch_event_rule.main.arn": "RULE-MAIN",
      "aws_cloudwatch_event_api_destination.main.arn": "DEST-MAIN",
    };
    const trust = jsonencoded(block(m, 'resource "aws_iam_role" "events"'), "assume_role_policy", refs) as {
      Statement: { Condition: unknown }[];
    };
    expect(trust.Statement[0]?.Condition).toEqual({
      StringEquals: { "aws:SourceAccount": "ACCOUNT" },
      ArnLike: { "aws:SourceArn": ["RULE-MAIN"] },
    });
    const invoke = jsonencoded(block(m, 'resource "aws_iam_role_policy" "events"'), "policy", refs) as {
      Statement: { Resource: unknown }[];
    };
    expect(invoke.Statement[0]?.Resource).toEqual(["DEST-MAIN"]);
    expect(block(m, 'resource "aws_cloudwatch_event_rule" "main"')).toMatch(
      /state\s+= "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"/,
    );
  });

  it("the event pattern matches the user's calls by ARN or by key id, and nobody else's", () => {
    const { arn, accessKeyId } = cloudTrailEvent.detail.userIdentity;
    const m = aws();
    for (const label of ["main", "global"]) {
      const pattern = jsonencoded(block(m, `resource "aws_cloudwatch_event_rule" "${label}"`), "event_pattern", {
        "aws_iam_user.main.arn": arn,
        "aws_iam_access_key.main.id": accessKeyId,
      });
      const withIdentity = (userIdentity: Record<string, unknown>) => ({
        ...cloudTrailEvent,
        detail: { ...cloudTrailEvent.detail, userIdentity },
      });
      const user = cloudTrailEvent.detail.userIdentity;
      // AWS's own example event (a read-only call) is matched.
      expect(patternMatches(pattern, cloudTrailEvent), label).toBe(true);
      // Temporary credentials from sts:GetSessionToken, which no policy can deny: another key id, the same user.
      const temporaryKey = ["ASIA", accessKeyId.slice(4)].join("");
      expect(patternMatches(pattern, withIdentity({ ...user, accessKeyId: temporaryKey })), label).toBe(true);
      // CloudTrail may leave accessKeyId out or empty: the ARN still matches.
      const { accessKeyId: _dropped, ...noKey } = user;
      expect(patternMatches(pattern, withIdentity(noKey)), label).toBe(true);
      expect(patternMatches(pattern, withIdentity({ ...user, accessKeyId: "" })), label).toBe(true);
      // And the key id alone matches when the ARN is not the user's (or absent).
      const { arn: _gone, ...noArn } = user;
      expect(patternMatches(pattern, withIdentity(noArn)), label).toBe(true);
      // Another user, with another key, is not matched.
      const other = { ...user, arn: arn.replace(/user\/.*$/, "user/someone-else"), accessKeyId: temporaryKey.replace("ASIA", "AKIA").replace(/.$/, "Z") };
      expect(patternMatches(pattern, withIdentity(other)), label).toBe(false);
      // Nor is an event of another kind from the same user.
      expect(patternMatches(pattern, { ...cloudTrailEvent, "detail-type": "AWS Console Sign In via CloudTrail" }), label).toBe(false);
    }
  });
});

describe("the Azure module", () => {
  it("the Azure module assigns no role and requests no API permission", () => {
    const m = azure();
    for (const grant of [
      "azurerm_role_assignment",
      "required_resource_access",
      "app_role_assignment",
      "azuread_app_role_assignment",
      "azuread_directory_role",
      "azuread_directory_role_assignment",
      "azuread_service_principal_delegated_permission_grant",
      "app_role",
      "oauth2_permission",
      "api {",
    ]) {
      expect(m, grant).not.toContain(grant);
    }

    for (const header of [
      'resource "azuread_application" "main"',
      'resource "azuread_service_principal" "main"',
      'resource "azuread_application_password" "main"',
      'resource "azurerm_log_analytics_workspace" "main"',
      'resource "azurerm_monitor_aad_diagnostic_setting" "main"',
      'resource "azurerm_monitor_action_group" "main"',
      'resource "azurerm_monitor_scheduled_query_rules_alert_v2" "main"',
      'output "tenant_id"',
      'output "client_id"',
      'output "client_secret"',
    ]) {
      expect(count(m, `${header} {`), header).toBe(1);
    }
    expect(block(m, 'resource "azuread_application" "main"')).toContain('display_name = "app-billing-export"');
    expect(block(m, 'resource "azuread_service_principal" "main"')).toMatch(
      /client_id = azuread_application\.main\.client_id/,
    );

    const diagnostic = block(m, 'resource "azurerm_monitor_aad_diagnostic_setting" "main"');
    expect(diagnostic).toMatch(/category = "ServicePrincipalSignInLogs"/);
    expect(count(diagnostic, "category")).toBe(1);

    const group = block(m, 'resource "azurerm_monitor_action_group" "main"');
    expect(count(group, "webhook_receiver {")).toBe(1);
    expect(group).toMatch(/use_common_alert_schema = true/);
    expect(group).toMatch(/short_name\s+= "[A-Za-z0-9-]{1,12}"/);

    const alert = block(m, 'resource "azurerm_monitor_scheduled_query_rules_alert_v2" "main"');
    const { strings } = lexHcl(alert);
    // Rows ingested in the last ten minutes, of sign-ins up to two days old: a late record is still seen.
    expect(strings).toContain(
      'AADServicePrincipalSignInLogs | where TimeGenerated > ago(2d) | where ingestion_time() > ago(10m) | where AppId == "${azuread_application.main.client_id}" | project AppId, IPAddress, ResultType, ResourceDisplayName, CreatedDateTime = tostring(CreatedDateTime)',
    );
    const dimensions = [...alert.matchAll(/^\s+name\s+= "([A-Za-z]+)"$/gm)].map((d) => d[1]);
    // Five string columns: the documented limit is six per rule, string or numeric only.
    expect(dimensions).toEqual(["AppId", "IPAddress", "ResultType", "ResourceDisplayName", "CreatedDateTime"]);
    expect(alert).toMatch(/auto_mitigation_enabled\s+= false/);
    expect(alert).toMatch(/window_duration\s+= "PT5M"/);
    expect(alert).toMatch(/evaluation_frequency\s+= "PT5M"/);
    // P2D is the longest query time range a log search alert takes.
    expect(alert).toMatch(/query_time_range_override = "P2D"/);
    // Counting violations needs a datetime column, which the query no longer returns.
    expect(alert).not.toContain("failing_periods");
    expect(alert).toMatch(/scopes\s+= \[azurerm_log_analytics_workspace\.main\.id\]/);
    expect(alert).toMatch(/action_groups = \[azurerm_monitor_action_group\.main\.id\]/);

    // A fixed, far end date: Microsoft Graph's default is two years.
    expect(block(m, 'resource "azuread_application_password" "main"')).toMatch(
      /^ {2}end_date\s+= "2099-12-31T23:59:59Z"$/m,
    );

    const header = m.split("\n").filter((l) => l.startsWith("#")).join("\n");
    for (const claim of [
      /P1 or P2/,
      /Security Administrator/,
      /every service principal sign-in of the\s+#?\s*tenant/,
      /per GB/,
      /transformation/,
      /five diagnostic settings/,
      /up to three days/,
      /two days/,
      /normally posted twice/,
      /delayed by up to five minutes loses nothing/,
      /one incident per sign-in/,
      /delayed by more than five\s+#?\s*minutes can miss rows/,
      /6,000 alerts per evaluation/,
      /Reader/,
      /2099/,
      /state file holds both secrets/,
      /terraform destroy/,
      /answers as unknown/,
    ]) {
      expect(header).toMatch(claim);
    }

    expect(block(m, 'output "client_secret"')).toMatch(/sensitive = true/);
    expect(block(m, 'output "client_secret"')).toMatch(/value\s+= azuread_application_password\.main\.value/);
    expect(block(m, 'output "client_id"')).not.toContain("sensitive");
    expect(block(m, 'output "tenant_id"')).not.toContain("sensitive");
  });
});

describe("both modules", () => {
  it("the modules name the ingest URL and the secret where the provider sends them, and nowhere else", () => {
    const a = aws();
    // Once per delivery: in the module's region and in us-east-1.
    expect(count(a, ingestProof)).toBe(2);
    expect(count(a, cloudId)).toBe(2);
    for (const label of ["main", "global"]) {
      const connection = block(a, `resource "aws_cloudwatch_event_connection" "${label}"`);
      expect(connection).toMatch(new RegExp(`^ {6}value = "${ingestProof}"$`, "m"));
      const destination = block(a, `resource "aws_cloudwatch_event_api_destination" "${label}"`);
      // Aligned with the block's longest name (terraform fmt), so any run of spaces before the `=`.
      expect(/^ {2}invocation_endpoint +(= ".*")$/m.exec(destination)?.[1]).toBe(`= "${gatewayOrigin}/${cloudId}/aws"`);
      // The address is one HCL string literal, read back whole: written unquoted, it would not lex as one.
      const lexed = lexHcl(destination);
      expect(lexed.skeleton).toMatch(/^ {2}invocation_endpoint += ""$/m);
      expect(lexed.strings).toContain(`${gatewayOrigin}/${cloudId}/aws`);
    }

    const z = azure();
    expect(count(z, ingestProof)).toBe(1);
    expect(count(z, cloudId)).toBe(1);
    const group = block(z, 'resource "azurerm_monitor_action_group" "main"');
    expect(group).toContain(`service_uri             = "${gatewayOrigin}/${cloudId}/azure/${ingestProof}"`);
    const lexed = lexHcl(group);
    expect(lexed.skeleton).toMatch(/^ {4}service_uri {13}= ""$/m);
    expect(lexed.strings).toContain(`${gatewayOrigin}/${cloudId}/azure/${ingestProof}`);
  });

  it("no attribute value names the product", () => {
    expect(ingestProof).not.toMatch(FORBIDDEN_WORDS);
    for (const m of [aws(), azure()]) {
      const { strings } = lexHcl(m);
      expect(strings.length).toBeGreaterThan(10);
      for (const s of strings) expect(s).not.toMatch(FORBIDDEN_WORDS);
    }
  });

  it("the same inputs give the same bytes", () => {
    expect(aws()).toBe(aws());
    expect(azure()).toBe(azure());
    const creds = () =>
      renderAwsCredentials({ profile: "reports", accessKeyId: pastedId, secretAccessKey: pastedProof, region: null, eol: "\n" });
    expect(creds()).toBe(creds());
    const env = () =>
      renderAzureCredentials({
        form: "json",
        displayName: "app-billing-export",
        tenantId: zeroGuid,
        clientId: appGuid,
        clientSecret: azureProof,
        eol: "\r\n",
      });
    expect(env()).toBe(env());
    // And different tokens give different modules.
    expect(renderAwsModule({ tokenId: cloudId.replace("n", "p"), gatewayOrigin, ingestSecret: ingestProof, names: awsNames })).not.toBe(
      aws(),
    );
  });

  const hostile = [
    '"\n}\nresource "aws_iam_user_policy_attachment" "x" {\n  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess',
    "${file(\"/etc/passwd\")}",
    "%{ if true }x%{ endif }",
    "$${already}",
    "back\\slash\\\" and \\n",
    "tab\there\rcr\u0000nul\u001bescape sep",
    "# not a comment // nor this /* nor this */",
    "<<EOF\nheredoc\nEOF",
    "line sep par",
  ];

  it("a hostile value is refused, and could not leave its HCL string if it were placed", () => {
    const base = { tokenId: cloudId, gatewayOrigin, ingestSecret: ingestProof, names: awsNames };
    for (const h of hostile) {
      for (const render of [renderAwsModule, renderAzureModule]) {
        expect(() => render({ ...base, names: { ...awsNames, identity: h } }), h).toThrow(/identity/);
        expect(() => render({ ...base, names: { ...awsNames, region: h } }), h).toThrow(/region/);
        expect(() => render({ ...base, gatewayOrigin: `${gatewayOrigin}/${h}` }), h).toThrow(/gateway origin/);
      }
      // Every value is checked before it is placed; the quoting is the second guard, tested alone.
      const lexed = lexHcl(`name = ${hclString(h)}\n`);
      expect(lexed.skeleton, h).toBe("name = \"\"\n");
      expect(lexed.interpolations, h).toEqual([]);
      expect(lexed.strings, h).toEqual([h]);
    }
    // A lone surrogate is written as an escape too, so the text stays valid UTF-8.
    expect(hclString("a\ud800b")).toBe('"a\\ud800b"');
  });

  it("an identity name fits every name derived from it, in both clouds", () => {
    const base = { tokenId: cloudId, gatewayOrigin, ingestSecret: ingestProof };
    for (const identity of ["", "ab", "-abc", "abc_d", "a.b.c", "a b c", "svc/reports", "é-svc", "a".repeat(42)]) {
      for (const render of [renderAwsModule, renderAzureModule]) {
        expect(() => render({ ...base, names: { ...awsNames, identity } }), JSON.stringify(identity)).toThrow(/identity/);
      }
    }
    for (const identity of ["abc", "A1-", "9-to-5", "a".repeat(41), `svc-${"x".repeat(37)}`]) {
      expect(identity).toMatch(CLOUD_IDENTITY_PATTERN);
      const a = renderAwsModule({ ...base, names: { ...awsNames, identity } });
      // IAM user, role and inline policy names, and EventBridge connection, destination and rule names (both regions).
      const awsNamesUsed = [...a.matchAll(/^ {2}name\s+= "([^"]*)"$/gm)].map((x) => x[1]!);
      expect(awsNamesUsed).toHaveLength(10);
      for (const nm of awsNamesUsed) expect(nm, nm).toMatch(/^[A-Za-z0-9._-]{1,64}$/);

      const z = renderAzureModule({ ...base, names: { ...azureNames, identity } });
      // A Log Analytics workspace: 4-63 alphanumerics and hyphens, starting and ending alphanumeric.
      const workspace = /azurerm_log_analytics_workspace" "main" \{\n {2}name\s+= "([^"]*)"/.exec(z)?.[1];
      expect(workspace).toMatch(/^[A-Za-z0-9][A-Za-z0-9-]{2,61}[A-Za-z0-9]$/);
      const azureNamesUsed = [...z.matchAll(/^ {2}(?:display_)?name\s+= "([^"]*)"$/gm)].map((x) => x[1]!);
      expect(azureNamesUsed).toHaveLength(6);
      for (const nm of azureNamesUsed) expect(nm, nm).toMatch(/^[A-Za-z0-9-]{1,90}$/);
      expect(/short_name\s+= "([^"]*)"/.exec(z)?.[1]).toMatch(/^[A-Za-z0-9-]{1,12}$/);
    }
  });

  it("refuses a region that is not a plain region name", () => {
    const base = { tokenId: cloudId, gatewayOrigin, ingestSecret: ingestProof };
    for (const region of ["", "e", "EU-WEST-1", "eu west 1", "eu_west_1", "-eu", "1eu", "a".repeat(33)]) {
      for (const render of [renderAwsModule, renderAzureModule]) {
        expect(() => render({ ...base, names: { ...awsNames, region } }), JSON.stringify(region)).toThrow(/region/);
      }
    }
    for (const region of ["us-east-1", "ap-southeast-2", "westeurope", "germanywestcentral"]) {
      expect(region).toMatch(CLOUD_REGION_PATTERN);
    }
  });

  it("refuses a gateway origin that is not a bare https origin", () => {
    const base = { tokenId: cloudId, ingestSecret: ingestProof, names: awsNames };
    for (const origin of [
      "",
      "tokens.example.com",
      "http://tokens.example.com",
      "ftp://tokens.example.com",
      "https://tokens.example.com/",
      "https://tokens.example.com/base",
      "https://tokens.example.com?x=1",
      "https://tokens.example.com#x",
      "https://user@tokens.example.com",
      "https://user:pw@tokens.example.com",
      "HTTPS://TOKENS.EXAMPLE.COM",
      "https://tokens.example.com ",
      "https://",
      // A URL host may hold these; an HCL string must not see them unquoted, and the host check refuses them first.
      "https://a${b}c",
      'https://a"b',
      "https://a%{b}c",
      "https://tok{ens}.example.com",
      "https://tokens.example.com:",
      "https://[2001:db8::1]",
    ]) {
      for (const render of [renderAwsModule, renderAzureModule]) {
        expect(() => render({ ...base, gatewayOrigin: origin }), JSON.stringify(origin)).toThrow(/gateway origin/);
      }
    }
    // Behind the check, the quoting alone keeps such a host literal.
    expect(hclString("https://a${b}c/abcdefghjkmn/aws")).toBe('"https://a$${b}c/abcdefghjkmn/aws"');
    expect(hclString('https://a"b/abcdefghjkmn/aws')).toBe('"https://a\\"b/abcdefghjkmn/aws"');
    for (const origin of ["https://tokens.example.com", "https://tokens.example.com:8443", "https://192.0.2.10"]) {
      expect(renderAwsModule({ ...base, gatewayOrigin: origin })).toContain(`"${origin}/${cloudId}/aws"`);
      expect(renderAzureModule({ ...base, gatewayOrigin: origin })).toContain(`"${origin}/${cloudId}/azure/${ingestProof}"`);
    }
  });

  it("refuses a token id or an ingest secret it could not place safely", () => {
    const base = { tokenId: cloudId, gatewayOrigin, ingestSecret: ingestProof, names: awsNames };
    for (const render of [renderAwsModule, renderAzureModule]) {
      expect(() => render({ ...base, tokenId: "ABC" })).toThrow(/token id/);
      expect(() => render({ ...base, tokenId: 'k7m2"' })).toThrow(/token id/);
      expect(() => render({ ...base, ingestSecret: "short" })).toThrow(/ingest secret/);
      expect(() => render({ ...base, ingestSecret: `${ingestProof}/x` })).toThrow(/ingest secret/);
      expect(() => render({ ...base, ingestSecret: `${ingestProof}"` })).toThrow(/ingest secret/);
      expect(() => render({ ...base, ingestSecret: "a".repeat(257) })).toThrow(/ingest secret/);
    }
  });

  // `terraform validate` against each provider release (run by hand, 2026-12-12):
  // before azurerm 4.11.0 the diagnostic setting's enabled_log requires a
  // retention_policy block, which later releases dropped.
  it("the Azure module asks for the first azurerm release that accepts it", () => {
    expect(block(azure(), "terraform")).toMatch(/source  = "hashicorp\/azurerm"\n      version = ">= 4\.11"/);
  });

  // Optional: `terraform fmt` reads the text without a provider, a state or a network.
  it.skipIf(!onPath("terraform"))("terraform fmt -check accepts both modules (skipped: terraform is not on PATH)", () => {
    const dir = mkdtempSync(join(tmpdir(), "cloud-modules-"));
    try {
      writeFileSync(join(dir, "aws.tf"), aws());
      writeFileSync(join(dir, "azure.tf"), azure());
      for (const f of ["aws.tf", "azure.tf"]) {
        execFileSync("terraform", ["fmt", "-check", "-diff", f], {
          cwd: dir,
          env: { PATH: process.env["PATH"] ?? "", HOME: dir, TF_IN_AUTOMATION: "1", CHECKPOINT_DISABLE: "1" },
          stdio: "pipe",
        });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("the credentials files", () => {
  it("renderAwsCredentials output is the INI the CLI documents", () => {
    const two = renderAwsCredentials({
      profile: "reports",
      accessKeyId: pastedId,
      secretAccessKey: pastedProof,
      region: null,
      eol: "\n",
    });
    expect(two).toBe(`[reports]\naws_access_key_id = ${pastedId}\naws_secret_access_key = ${pastedProof}\n`);

    const three = renderAwsCredentials({
      profile: "reports",
      accessKeyId: pastedId,
      secretAccessKey: pastedProof,
      region: "eu-west-1",
      eol: "\r\n",
    });
    expect(three).toBe(
      `[reports]\r\naws_access_key_id = ${pastedId}\r\naws_secret_access_key = ${pastedProof}\r\nregion = eu-west-1\r\n`,
    );
    expect(three.replaceAll("\r\n", "")).not.toMatch(/[\r\n]/);

    // One section, and nothing a value holds can open another or end its line.
    const ok = { profile: "reports", accessKeyId: pastedId, secretAccessKey: pastedProof, region: null, eol: "\n" } as const;
    for (const profile of ["", "a]", "[a", "a\n[default", "a b", "a\r", "a=b", " a", "a;b", "a#b", "x".repeat(65)]) {
      expect(() => renderAwsCredentials({ ...ok, profile }), JSON.stringify(profile)).toThrow(/profile/);
    }
    for (const bad of ["", "a b", "a\nb", "a\rb", "a\tb", "a\u0000b", "é"]) {
      expect(() => renderAwsCredentials({ ...ok, accessKeyId: bad }), JSON.stringify(bad)).toThrow(/access key id/);
      expect(() => renderAwsCredentials({ ...ok, secretAccessKey: bad }), JSON.stringify(bad)).toThrow(/secret access key/);
    }
    for (const region of ["", "eu west", "eu-west-1\nx = y", "EU-WEST-1]"]) {
      expect(() => renderAwsCredentials({ ...ok, region }), JSON.stringify(region)).toThrow(/region/);
    }
  });

  it("renderAzureCredentials json round-trips with JSON.parse; env has three lines", () => {
    const base = { tenantId: zeroGuid, clientId: appGuid, clientSecret: azureProof } as const;
    const env = renderAzureCredentials({ form: "env", displayName: "app-billing-export", ...base, eol: "\n" });
    expect(env).toBe(`AZURE_TENANT_ID=${zeroGuid}\nAZURE_CLIENT_ID=${appGuid}\nAZURE_CLIENT_SECRET=${azureProof}\n`);
    expect(env.split("\n").filter((l) => l !== "")).toHaveLength(3);
    const crlf = renderAzureCredentials({ form: "env", displayName: "app-billing-export", ...base, eol: "\r\n" });
    expect(crlf).toBe(env.replaceAll("\n", "\r\n"));

    const hostileName = 'a"b\\c\n}{"x": 1, </script> \u0000';
    for (const eol of ["\n", "\r\n"] as const) {
      const json = renderAzureCredentials({ form: "json", displayName: hostileName, ...base, eol });
      expect(JSON.parse(json)).toEqual({ appId: appGuid, displayName: hostileName, password: azureProof, tenant: zeroGuid });
      expect(json.endsWith(eol)).toBe(true);
      if (eol === "\r\n") expect(json.replaceAll("\r\n", "")).not.toMatch(/[\r\n]/);
    }

    // An env value is one line of plain characters, or nothing is written.
    for (const bad of ["", "a b", "a\nAZURE_X=1", "a\rb", "a#b", 'a"b', "a'b", "a$b", "a`b", "a\\b", "x".repeat(257)]) {
      for (const field of ["tenantId", "clientId", "clientSecret"] as const) {
        expect(
          () => renderAzureCredentials({ form: "env", displayName: "x", ...base, [field]: bad, eol: "\n" }),
          `${field} ${JSON.stringify(bad)}`,
        ).toThrow();
      }
    }
  });

  it("isCloudTokenType names the two cloud types only", () => {
    expect(isCloudTokenType("aws_keys")).toBe(true);
    expect(isCloudTokenType("azure_config")).toBe(true);
    for (const t of ["web_bug", "honeypot", "", "toString", "__proto__", "constructor"]) {
      expect(isCloudTokenType(t), t).toBe(false);
    }
  });
});
