/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { adAccountConfigSchema, type AdAccountConfig } from "@f0/deception-shared";
import type { GenerateContext, MatchResult, TokenArtifactSpec, TokenTypeDefinition } from "./types.js";

/*
 * The Active Directory decoy: an account the operator creates by running
 * the first script the token returns, removed by the second. The product
 * never talks to the domain and never holds a credential for it: the create
 * script draws the account's password on the operator's machine and hands it
 * to the directory without printing, storing or returning it. The events
 * that name the account are read from a domain controller's Security log by
 * the agent's `winlog` sensor, so the gateway never sees the token and
 * `matchTrigger` never matches.
 *
 * generate() runs again on every read of the token, so it draws nothing and
 * reads no clock. Every value of the config reaches a script as a
 * single-quoted literal (psLiteral), after the config schema refused every
 * character that is not needed. Nothing in a script names this product or
 * holds the token id: what a defender sees in the directory is an ordinary
 * account.
 */

/**
 * A PowerShell single-quoted literal. PowerShell ends such a string at any of
 * five quote characters (U+0027 and the typographic U+2018 to U+201B), and a
 * doubled one is a literal one, so each of the five is doubled with itself. A
 * control character (a line break, NUL, U+2028, U+2029, DEL) has no place in a
 * one-line literal: it throws.
 */
export function psLiteral(s: string): string {
  if (/[\u0000-\u001f\u007f\u2028\u2029]/.test(s)) throw new Error("a control character cannot be written into a script");
  return `'${s.replace(/['\u2018-\u201b]/g, (q) => q + q)}'`;
}

const CRLF = "\r\n";

/** The name the directory knows the object by: a computer's carries the `$`. */
function samOf(c: AdAccountConfig): string {
  return c.kind === "computer" ? `${c.sam_account_name}$` : c.sam_account_name;
}

function createScript(c: AdAccountConfig): string {
  const sam = psLiteral(c.sam_account_name);
  const samAccount = psLiteral(samOf(c));
  const lines: string[] = [
    "#Requires -Modules ActiveDirectory",
    "[CmdletBinding(SupportsShouldProcess)]",
    "param(",
    "    [string]$Path",
    ")",
    "Set-StrictMode -Version Latest",
    "$ErrorActionPreference = 'Stop'",
    "Import-Module ActiveDirectory",
    "",
    "$optional = @{}",
    "if ($PSBoundParameters.ContainsKey('Path')) { $optional['Path'] = $Path }",
  ];
  if (c.description !== undefined && c.description.trim() !== "") lines.push(`$optional['Description'] = ${psLiteral(c.description)}`);
  lines.push(
    "",
    `if ($PSCmdlet.ShouldProcess(${sam}, 'Create account')) {`,
    // The password exists only as characters in $chars: it is never joined
    // into a string, and no cmdlet receives it, because module logging
    // (event 4103) records the value of every parameter a cmdlet is called
    // with. Operators, method calls and the foreach statement are not logged.
    `    $name = ${sam}`,
    "    $upper = $name.ToUpperInvariant()",
    "    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%*+-=?@^_'",
    "    $limit = 256 - (256 % $alphabet.Length)",
    "    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()",
    "    $buffer = New-Object byte[] 1",
    "    $chars = New-Object char[] 40",
    "    try {",
    "        do {",
    "            $n = 0",
    "            while ($n -lt $chars.Length) {",
    "                $rng.GetBytes($buffer)",
    "                if ($buffer[0] -lt $limit) { $chars[$n] = $alphabet[$buffer[0] % $alphabet.Length]; $n++ }",
    "            }",
    "            $hasUpper = $false; $hasLower = $false; $hasDigit = $false",
    "            foreach ($ch in $chars) { if ([char]::IsUpper($ch)) { $hasUpper = $true } elseif ([char]::IsLower($ch)) { $hasLower = $true } elseif ([char]::IsDigit($ch)) { $hasDigit = $true } }",
    "            $clash = $false",
    "            for ($i = 0; $i -le $upper.Length - 3 -and -not $clash; $i++) {",
    "                for ($j = 0; $j -le $chars.Length - 3; $j++) {",
    "                    if ([char]::ToUpperInvariant($chars[$j]) -ceq $upper[$i] -and [char]::ToUpperInvariant($chars[$j + 1]) -ceq $upper[$i + 1] -and [char]::ToUpperInvariant($chars[$j + 2]) -ceq $upper[$i + 2]) { $clash = $true; break }",
    "                }",
    "            }",
    "        } until (-not $clash -and $hasUpper -and $hasLower -and $hasDigit)",
    "        $secure = New-Object System.Security.SecureString",
    "        foreach ($ch in $chars) { $secure.AppendChar($ch) }",
    "        $secure.MakeReadOnly()",
    "    } finally {",
    "        $ch = $null",
    "        [Array]::Clear($chars, 0, $chars.Length)",
    "        [Array]::Clear($buffer, 0, $buffer.Length)",
    "        $rng.Dispose()",
    "    }",
    "",
  );
  const body: string[] = [];
  switch (c.kind) {
    case "kerberoast":
      body.push(
        `    $account = New-ADUser @optional -Name ${sam} -SamAccountName ${sam} -AccountPassword $secure -Enabled $true -ServicePrincipalNames ${psLiteral(c.spn ?? "")} -PassThru`,
      );
      break;
    case "asrep":
      body.push(
        `    $account = New-ADUser @optional -Name ${sam} -SamAccountName ${sam} -AccountPassword $secure -Enabled $true -PassThru`,
        "    Set-ADAccountControl -Identity $account -DoesNotRequirePreAuth $true",
      );
      break;
    case "admin_lookalike":
      body.push(
        `    $account = New-ADUser @optional -Name ${sam} -SamAccountName ${sam} -AccountPassword $secure -Enabled $false -PassThru`,
      );
      break;
    case "computer":
      body.push(
        `    $account = New-ADComputer @optional -Name ${sam} -SAMAccountName ${samAccount} -DNSHostName ${psLiteral(c.dns_host_name ?? "")} -AccountPassword $secure -Enabled $true -PassThru`,
      );
      break;
  }
  lines.push(
    "    try {",
    ...body.map((l) => "    " + l),
    "    } catch {",
    "        $secure.Dispose()",
    "        throw",
    "    }",
    "    $secure.Dispose()",
    "    $account.ObjectGUID.ToString()",
    "}",
  );
  return lines.join(CRLF) + CRLF;
}

function removeScript(c: AdAccountConfig): string {
  const expected = psLiteral(samOf(c));
  return (
    [
      "#Requires -Modules ActiveDirectory",
      "[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]",
      "param(",
      "    [Parameter(Mandatory = $true)]",
      "    [guid]$ObjectGuid",
      ")",
      "Set-StrictMode -Version Latest",
      "$ErrorActionPreference = 'Stop'",
      "Import-Module ActiveDirectory",
      "",
      "$object = Get-ADObject -Identity $ObjectGuid -Properties sAMAccountName",
      `if ($object.sAMAccountName -ne ${expected}) {`,
      "    throw 'The object with this GUID does not have the expected account name; nothing was removed.'",
      "}",
      "Remove-ADObject -Identity $ObjectGuid -Confirm",
    ].join(CRLF) + CRLF
  );
}

function fileArtifact(tokenId: string, index: number, filename: string, body: string): TokenArtifactSpec {
  return {
    kind: "file_download",
    label: filename,
    value: `/api/v1/tokens/${tokenId}/files/${index}`,
    file: { filename, contentType: "text/plain", bodyBase64: Buffer.from(body, "utf8").toString("base64") },
  };
}

export const adAccountToken: TokenTypeDefinition = {
  id: "ad_account",
  label: "AD Account",
  description:
    "A decoy account in your Active Directory, made by a PowerShell script you run with rights to create accounts. A winlog sensor on a domain controller reports the ticket requests and logons that name it. The product never connects to the domain.",
  group: "agent",
  configSchema: adAccountConfigSchema,
  generate(ctx: GenerateContext) {
    // The API validated the config when the token was made; a config that no
    // longer passes yields no script rather than a script built from it.
    const parsed = adAccountConfigSchema.safeParse(ctx.config);
    if (!parsed.success) return [];
    const config = parsed.data;
    return [
      fileArtifact(ctx.tokenId, 0, "create-account.ps1", createScript(config)),
      fileArtifact(ctx.tokenId, 1, "remove-account.ps1", removeScript(config)),
    ];
  },
  matchTrigger(_event, _tokenId): MatchResult {
    return { matched: false }; // only the winlog sensor reports an AD decoy
  },
};
