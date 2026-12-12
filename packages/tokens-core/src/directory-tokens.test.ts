/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it } from "vitest";
import type { AdAccountConfig } from "@f0/deception-shared";
import { adAccountToken, psLiteral } from "./directory-tokens.js";
import { getTokenType } from "./registry.js";

const TOKEN_ID = "k7m3q9x2a4";
const SPN = "MSSQLSvc/db01.example.test:1433";

const CONFIGS: Record<string, AdAccountConfig> = {
  kerberoast: { sam_account_name: "svc-sql01", kind: "kerberoast", spn: SPN, description: "SQL service (legacy)" },
  asrep: { sam_account_name: "svc-old", kind: "asrep" },
  admin_lookalike: { sam_account_name: "adm-backup", kind: "admin_lookalike", description: "Backup operator" },
  computer: { sam_account_name: "FS-OLD01", kind: "computer", dns_host_name: "fs-old01.example.test" },
};

function scripts(config: AdAccountConfig, tokenId = TOKEN_ID) {
  const out = adAccountToken.generate({ tokenId, baseDomain: "tokens.example.test", gatewayOrigin: "https://tokens.example.test", config: config as unknown as Record<string, unknown> });
  const text = (i: number) => Buffer.from(out[i]!.file!.bodyBase64, "base64").toString("utf8");
  return { out, create: text(0), remove: text(1) };
}

/** The script with every single-quoted literal blanked, so what is left is code. */
function withoutLiterals(s: string): string {
  return s.replace(/'(?:[^']|'')*'/g, "''");
}

describe("psLiteral", () => {
  it("quotes and doubles a quote", () => {
    expect(psLiteral("a'b")).toBe("'a''b'");
    expect(psLiteral("plain")).toBe("'plain'");
    expect(psLiteral("$(x)`n")).toBe("'$(x)`n'");
  });
  it("doubles each of the five quote characters PowerShell accepts", () => {
    for (const q of ["'", "\u2018", "\u2019", "\u201a", "\u201b"]) expect(psLiteral(`a${q}b`), q).toBe(`'a${q}${q}b'`);
    expect(psLiteral("a\u2019; x; \u2019")).toBe("'a\u2019\u2019; x; \u2019\u2019'");
  });
  it("throws on a control character", () => {
    for (const c of ["\n", "\r", "\0", "\t", "\u007f", "\u2028", "\u2029"]) expect(() => psLiteral(`a${c}b`), JSON.stringify(c)).toThrow();
  });
});

describe("ad_account", () => {
  it("is an agent-group token that never matches a gateway event", () => {
    expect(getTokenType("ad_account")).toBe(adAccountToken);
    expect(adAccountToken.group).toBe("agent");
    expect(adAccountToken.matchTrigger({ source: "http" } as never, TOKEN_ID)).toEqual({ matched: false });
  });

  it("returns exactly two file artifacts with their paths", () => {
    const { out } = scripts(CONFIGS["asrep"]!);
    expect(out.map((a) => [a.kind, a.value, a.file?.filename, a.file?.contentType])).toEqual([
      ["file_download", `/api/v1/tokens/${TOKEN_ID}/files/0`, "create-account.ps1", "text/plain"],
      ["file_download", `/api/v1/tokens/${TOKEN_ID}/files/1`, "remove-account.ps1", "text/plain"],
    ]);
  });

  it("is deterministic", () => {
    for (const c of Object.values(CONFIGS)) expect(scripts(c).out).toEqual(scripts(c).out);
  });

  for (const [kind, config] of Object.entries(CONFIGS)) {
    describe(kind, () => {
      const { create, remove } = scripts(config);
      const sam = config.kind === "computer" ? `${config.sam_account_name}$` : config.sam_account_name;

      it("is plain CRLF text without a byte order mark", () => {
        for (const s of [create, remove]) {
          expect(s.charCodeAt(0)).not.toBe(0xfeff);
          expect(s.replace(/\r\n/g, "")).not.toMatch(/[\r\n]/);
          expect(s.endsWith("\r\n")).toBe(true);
          expect(/^[\x20-\x7e\r\n]*$/.test(s)).toBe(true);
        }
      });

      it("holds the account name only inside single-quoted literals", () => {
        expect(create).toContain(psLiteral(config.sam_account_name));
        expect(withoutLiterals(create)).not.toContain(config.sam_account_name);
        expect(withoutLiterals(remove)).not.toContain(config.sam_account_name);
        expect(remove).toContain(psLiteral(sam));
      });

      it("draws a long password from the system generator and never shows it", () => {
        expect(create).toContain("[System.Security.Cryptography.RandomNumberGenerator]");
        expect(create).toContain("ConvertTo-SecureString -String $plain -AsPlainText -Force");
        expect(create).toContain("$plain = $null");
        expect(create).toMatch(/\$chars\.Count -lt (\d+)/);
        expect(Number(/\$chars\.Count -lt (\d+)/.exec(create)![1])).toBeGreaterThanOrEqual(32);
        expect(create).not.toMatch(/Write-(Host|Output|Verbose|Debug|Warning|Information)/);
        expect(create).not.toMatch(/(Out-File|Set-Content|Add-Content|Export-|>>?\s)/);
        // the only places the variables appear
        const uses = create.split("\r\n").filter((l) => /\$plain\b/.test(l));
        for (const l of uses) expect(l).toMatch(/\$plain = |ConvertTo-SecureString|\$plain\.IndexOf|-cmatch|-match|\$plain = \$null/);
      });

      it("has the cmdlet binding, an optional Path parameter and the module import", () => {
        expect(create).toContain("#Requires -Modules ActiveDirectory");
        expect(create).toContain("[CmdletBinding(SupportsShouldProcess)]");
        expect(create).toContain("[string]$Path");
        expect(create).toContain("Import-Module ActiveDirectory");
        expect(create).toContain("Set-StrictMode -Version Latest");
        expect(create).toContain("$ErrorActionPreference = 'Stop'");
        expect(create).toContain("$PSBoundParameters.ContainsKey('Path')");
        expect(create).not.toMatch(/\[Parameter\(Mandatory/);
      });

      it("prints the object GUID and nothing else", () => {
        expect(create).toContain("$account.ObjectGUID.ToString()");
        for (const l of create.split("\r\n").filter((l) => /\$secure\b/.test(l))) {
          expect(l).toMatch(/^\s+\$secure = ConvertTo-SecureString|-AccountPassword \$secure -Enabled|^\s+\$secure\.Dispose\(\)$/);
        }
      });

      it("names neither the product nor the token", () => {
        for (const s of [create, remove]) {
          expect(s).not.toMatch(/f0|hpot|deception|honeypot|decoy|canary/i);
          expect(s).not.toContain(TOKEN_ID);
        }
      });

      it("has a remove script that checks the name before it removes", () => {
        expect(remove).toContain("#Requires -Modules ActiveDirectory");
        expect(remove).toMatch(/\[Parameter\(Mandatory = \$true\)\]\r\n\s+\[guid\]\$ObjectGuid/);
        expect(remove).toContain("Get-ADObject -Identity $ObjectGuid -Properties sAMAccountName");
        expect(remove).toContain(`if ($object.sAMAccountName -ne ${psLiteral(sam)}) {`);
        expect(remove).toContain("throw ");
        expect(remove.indexOf("throw ")).toBeLessThan(remove.indexOf("Remove-ADObject"));
        expect(remove).toContain("Remove-ADObject -Identity $ObjectGuid -Confirm");
      });
    });
  }

  it("kerberoast sets the SPN, as a literal", () => {
    const { create } = scripts(CONFIGS["kerberoast"]!);
    expect(create).toContain("New-ADUser");
    expect(create).toContain(`-ServicePrincipalNames ${psLiteral(SPN)} -PassThru`);
    expect(create).not.toContain("@{Add");
    expect(create).toContain("-AccountPassword $secure -Enabled $true -ServicePrincipalNames");
  });

  it("asrep turns pre-authentication off", () => {
    const { create } = scripts(CONFIGS["asrep"]!);
    expect(create).toContain("Set-ADAccountControl -Identity $account -DoesNotRequirePreAuth $true");
    expect(create).not.toContain("ServicePrincipalNames");
    expect(create).toContain("-AccountPassword $secure -Enabled $true -PassThru");
    expect(create).not.toContain("-Enabled $false");
  });

  it("admin_lookalike is disabled and joins no group", () => {
    const { create } = scripts(CONFIGS["admin_lookalike"]!);
    expect(create).toContain("-Enabled $false");
    expect(create).not.toMatch(/Group|Add-AD|MemberOf|Members/i);
  });

  it("computer carries the dollar sign only on the SAM name", () => {
    const { create, remove } = scripts(CONFIGS["computer"]!);
    expect(create).toContain("New-ADComputer");
    expect(create).toContain("-Name 'FS-OLD01' -SAMAccountName 'FS-OLD01$'");
    expect(create).toContain("-DNSHostName 'fs-old01.example.test'");
    expect(create).toContain("-Enabled $true -PassThru");
    expect(create).not.toContain("-Enabled $false");
    expect(remove).toContain("-ne 'FS-OLD01$')");
  });

  it("treats an empty or blank description as none", () => {
    for (const d of ["", "   "]) expect(scripts({ sam_account_name: "svc", kind: "asrep", description: d }).create).not.toContain("Description");
  });

  it("redraws a password that holds three characters of the account name, and fails without printing anything secret", () => {
    const { create } = scripts(CONFIGS["kerberoast"]!);
    expect(create).toContain("$name = 'svc-sql01'");
    expect(create).toContain("$plain.IndexOf($name.Substring($i, 3), [System.StringComparison]::OrdinalIgnoreCase)");
    expect(create).toContain("} until (-not $clash -and");
    expect(create).toMatch(/    \} catch \{\r\n        \$secure\.Dispose\(\)\r\n        throw\r\n    \}/);
  });

  it("leaves the description out when there is none", () => {
    expect(scripts(CONFIGS["asrep"]!).create).not.toContain("Description");
    expect(scripts(CONFIGS["kerberoast"]!).create).toContain("$optional['Description'] = 'SQL service (legacy)'");
  });

  it("keeps hostile config out of code: the schema refuses it, and a quote would be doubled", () => {
    expect(adAccountToken.generate({ tokenId: TOKEN_ID, baseDomain: "x", gatewayOrigin: "y", config: { sam_account_name: "a'b", kind: "asrep" } })).toEqual([]);
    expect(adAccountToken.configSchema.safeParse({ sam_account_name: "a$(x)", kind: "asrep" }).success).toBe(false);
  });
});
