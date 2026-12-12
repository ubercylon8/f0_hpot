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

/** A PowerShell single-quoted literal: `'` is the only character that means anything inside, and it is doubled. */
export function psLiteral(s: string): string {
  return `'${s.replaceAll("'", "''")}'`;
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
  if (c.description !== undefined) lines.push(`$optional['Description'] = ${psLiteral(c.description)}`);
  lines.push(
    "",
    `if ($PSCmdlet.ShouldProcess(${sam}, 'Create account')) {`,
    "    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%*+-=?@^_'",
    "    $limit = 256 - (256 % $alphabet.Length)",
    "    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()",
    "    $buffer = New-Object byte[] 1",
    "    $plain = ''",
    "    try {",
    "        do {",
    "            $chars = New-Object System.Collections.Generic.List[char]",
    "            while ($chars.Count -lt 40) {",
    "                $rng.GetBytes($buffer)",
    "                if ($buffer[0] -lt $limit) { $chars.Add($alphabet[$buffer[0] % $alphabet.Length]) }",
    "            }",
    "            $plain = -join $chars",
    "        } until ($plain -cmatch '[A-Z]' -and $plain -cmatch '[a-z]' -and $plain -match '[0-9]')",
    "    } finally {",
    "        $rng.Dispose()",
    "    }",
    "    $secure = ConvertTo-SecureString -String $plain -AsPlainText -Force",
    "    $plain = $null",
    "    $chars.Clear()",
    "",
  );
  switch (c.kind) {
    case "kerberoast":
      lines.push(
        `    $account = New-ADUser @optional -Name ${sam} -SamAccountName ${sam} -AccountPassword $secure -Enabled $true -ServicePrincipalNames @{Add=${psLiteral(c.spn ?? "")}} -PassThru`,
      );
      break;
    case "asrep":
      lines.push(
        `    $account = New-ADUser @optional -Name ${sam} -SamAccountName ${sam} -AccountPassword $secure -Enabled $true -PassThru`,
        "    Set-ADAccountControl -Identity $account -DoesNotRequirePreAuth $true",
      );
      break;
    case "admin_lookalike":
      lines.push(
        `    $account = New-ADUser @optional -Name ${sam} -SamAccountName ${sam} -AccountPassword $secure -Enabled $false -PassThru`,
      );
      break;
    case "computer":
      lines.push(
        `    $account = New-ADComputer @optional -Name ${sam} -SAMAccountName ${samAccount} -DNSHostName ${psLiteral(c.dns_host_name ?? "")} -AccountPassword $secure -Enabled $true -PassThru`,
      );
      break;
  }
  lines.push("    $secure.Dispose()", "    $account.ObjectGUID.ToString()", "}");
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
