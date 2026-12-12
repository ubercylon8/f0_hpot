/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { describe, expect, it } from "vitest";
import {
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
    expect(trust).toMatch(/Action\s+= "sts:AssumeRole"/);
    expect(trust).toMatch(/Service = "events\.amazonaws\.com"/);
    expect(count(invoke, "Action")).toBe(1);
    expect(invoke).toMatch(/Action\s+= "events:InvokeApiDestination"$/m);
    expect(invoke).toMatch(/Resource = aws_cloudwatch_event_api_destination\.main\.arn$/m);
    expect(count(m, "Effect")).toBe(3);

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

    const rule = block(m, 'resource "aws_cloudwatch_event_rule" "main"');
    expect(rule).toContain('"detail-type" = ["AWS API Call via CloudTrail"]');
    expect(rule).toMatch(/accessKeyId = \[aws_iam_access_key\.main\.id\]/);

    const connection = block(m, 'resource "aws_cloudwatch_event_connection" "main"');
    expect(connection).toMatch(/authorization_type = "API_KEY"/);
    expect(connection).toMatch(/key\s+= "x-api-key"/);

    const destination = block(m, 'resource "aws_cloudwatch_event_api_destination" "main"');
    expect(destination).toMatch(/http_method\s+= "POST"/);
    expect(destination).toMatch(/connection_arn\s+= aws_cloudwatch_event_connection\.main\.arn/);

    const target = block(m, 'resource "aws_cloudwatch_event_target" "main"');
    expect(target).toMatch(/rule\s+= aws_cloudwatch_event_rule\.main\.name/);
    expect(target).toMatch(/arn\s+= aws_cloudwatch_event_api_destination\.main\.arn/);
    expect(target).toMatch(/role_arn = aws_iam_role\.events\.arn/);

    expect(block(m, 'output "access_key_id"')).not.toContain("sensitive");
    expect(block(m, 'output "secret_access_key"')).toMatch(/sensitive = true/);
    expect(block(m, 'output "secret_access_key"')).toMatch(/value\s+= aws_iam_access_key\.main\.secret/);

    // The header comment states what the module assumes and what its state holds.
    const header = m.split("\n").filter((l) => l.startsWith("#")).join("\n");
    expect(header).toMatch(/CloudTrail trail/);
    expect(header).toMatch(/its own region only/);
    expect(header).toMatch(/state file holds both secrets/);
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
    expect(strings).toContain(
      'AADServicePrincipalSignInLogs | where AppId == "${azuread_application.main.client_id}" | project TimeGenerated, AppId, IPAddress, ResultType, ResourceDisplayName, CreatedDateTime = tostring(CreatedDateTime)',
    );
    const dimensions = [...alert.matchAll(/^\s+name\s+= "([A-Za-z]+)"$/gm)].map((d) => d[1]);
    expect(dimensions).toEqual(["AppId", "IPAddress", "ResultType", "ResourceDisplayName", "CreatedDateTime"]);
    expect(alert).toMatch(/auto_mitigation_enabled = false/);
    expect(alert).toMatch(/window_duration\s+= "PT5M"/);
    expect(alert).toMatch(/evaluation_frequency\s+= "PT5M"/);
    expect(alert).toMatch(/scopes\s+= \[azurerm_log_analytics_workspace\.main\.id\]/);
    expect(alert).toMatch(/action_groups = \[azurerm_monitor_action_group\.main\.id\]/);

    expect(block(m, 'output "client_secret"')).toMatch(/sensitive = true/);
    expect(block(m, 'output "client_secret"')).toMatch(/value\s+= azuread_application_password\.main\.value/);
    expect(block(m, 'output "client_id"')).not.toContain("sensitive");
    expect(block(m, 'output "tenant_id"')).not.toContain("sensitive");
  });
});

describe("both modules", () => {
  it("the modules name the ingest URL and the secret where the provider sends them, and nowhere else", () => {
    const a = aws();
    expect(count(a, ingestProof)).toBe(1);
    expect(count(a, cloudId)).toBe(1);
    const connection = block(a, 'resource "aws_cloudwatch_event_connection" "main"');
    expect(connection).toMatch(new RegExp(`^ {6}value = "${ingestProof}"$`, "m"));
    const destination = block(a, 'resource "aws_cloudwatch_event_api_destination" "main"');
    expect(destination).toContain(`invocation_endpoint = "${gatewayOrigin}/${cloudId}/aws"`);

    const z = azure();
    expect(count(z, ingestProof)).toBe(1);
    expect(count(z, cloudId)).toBe(1);
    const group = block(z, 'resource "azurerm_monitor_action_group" "main"');
    expect(group).toContain(`service_uri             = "${gatewayOrigin}/${cloudId}/azure/${ingestProof}"`);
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

  it("a hostile value cannot leave its HCL string", () => {
    const hostile = [
      '"\n}\nresource "aws_iam_user_policy_attachment" "x" {\n  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess',
      "${file(\"/etc/passwd\")}",
      "%{ if true }x%{ endif }",
      "$${already}",
      "back\\slash\\\" and \\n",
      "tab\there\rcr\u0000nul\u001bescape sep",
      "# not a comment // nor this /* nor this */",
      "<<EOF\nheredoc\nEOF",
    ];
    const benignAws = lexHcl(aws());
    const benignAzure = lexHcl(azure());
    for (const h of hostile) {
      const names: CloudNames = { identity: h, profile: h, region: h };
      const inputs = { tokenId: cloudId, gatewayOrigin: `${gatewayOrigin}/${h}`, ingestSecret: ingestProof, names };
      const a = lexHcl(renderAwsModule(inputs));
      const z = lexHcl(renderAzureModule(inputs));
      // The structure outside strings, and every interpolation, are those of the benign module.
      expect(a.skeleton, h).toBe(benignAws.skeleton);
      expect(a.interpolations, h).toEqual(benignAws.interpolations);
      expect(z.skeleton, h).toBe(benignAzure.skeleton);
      expect(z.interpolations, h).toEqual(benignAzure.interpolations);
      // And the value reads back whole where it was put.
      expect(a.strings, h).toContain(h);
      expect(a.strings, h).toContain(`${gatewayOrigin}/${h}/${cloudId}/aws`);
      expect(z.strings, h).toContain(h);
      expect(z.strings, h).toContain(`${gatewayOrigin}/${h}/${cloudId}/azure/${ingestProof}`);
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
