# Token Types

f0_hpot ships 21 token types. A matching trigger records an incident.
[Alerting](ALERTING.md) explains when a channel receives a notification
and how throttling and suppressions affect delivery.
This page is the reference for what each type actually plants, what trips
it, how severe that trip is scored, and where it's worth deploying.

Every type is defined in `packages/tokens-core/src/` as a single
`TokenTypeDefinition` implementing `generate()` (produces the artifact) and
`matchTrigger()` (decides whether an incoming gateway event is a real hit,
and at what severity). Related types are grouped a few to a file —
`network-tokens.ts`, `document-tokens.ts`, `pdf-clone-tokens.ts`,
`cloud-tokens.ts`, `directory-tokens.ts` — and all of them are listed in
`registry.ts`.

The gateway
(`apps/gateway`) only recognizes the token id in
attacker-controlled input and forwards a candidate event; the API
(`apps/api`) is what actually runs `matchTrigger` and creates the incident.
For an agent report, the API checks the token binding and uses the
agent's severity up to `high`. Only the API can raise it to `critical`.

## Summary

| Type | Artifact you plant | What trips it | Severity | Group | ATT&CK techniques |
|---|---|---|---|---|---|
| `web_bug` | 1×1 pixel URL | any HTTP fetch of the pixel | medium | Network | T1005 |
| `kubeconfig` | HTTPS client configuration | probe or synthetic marker use | low or high | Network | T1552.001 |
| `audit_watch` | Scoped export filter | matching imported activity | high | Audit feed | T1530, T1213, T1078.004 or T1021.002 by source |
| `mcp_config` | Remote MCP JSON | probe, initialization or discovery, simulated tool request | low, medium, high respectively | Network | T1005 |
| `api_bearer` | JSON with a synthetic API marker | request to the decoy endpoint | high on marker match, otherwise low | Network | T1552.001 |
| `custom_image` | operator-uploaded image URL | any HTTP fetch of the image | medium | Network | T1005 |
| `dns` | unique hostname | any DNS resolution of the name | high | Network | T1018 |
| `email` | unique trigger address | inbound mail to the address (needs MX + inbound :25) | high | Network | T1589.002 |
| `windows_folder` | folder containing `desktop.ini` | Explorer resolving the icon's UNC path → DNS | high | Network | T1039, T1083 |
| `sensitive_cmd` | Decoy Command Output page | HTTP fetch of the decoy page | high | Network | T1016, T1033 |
| `fast_redirect` | link that 302s onward | the click — captured, then redirected | medium | Network | T1005 |
| `sql_injection` | decoy endpoint rules | a request matching the injection decoy | high | Network | T1190 |
| `qr_code` | printable QR PNG | scanning it (fetches the encoded URL) | high | Documents | T1005 |
| `word_doc` | `.docx` with a remote image | opening it in Word | high | Documents | T1005, T1039 |
| `excel_doc` | Excel Workbook Link (`.xlsx`) | HTTP request for the workbook link | high | Documents | T1005, T1039 |
| `pdf_doc` | PDF with an open-action | opening it in a reader that honours the action | high | Documents | T1005, T1039 |
| `cloned_website` | Decoy Website with a tracking pixel | HTTP request for the hosted copy or its tracking pixel | high | Documents | T1566.002, T1583.001 |
| `aws_keys` | a real IAM user's access key, which may do nothing, made by a Terraform module you apply | a call made with the key, reported by your account's CloudTrail and EventBridge | critical (`key_used`); any other request to its address low (`probe`) | Cloud decoys | T1078.004, T1552.001 |
| `azure_config` | a real service principal's client secret, which may do nothing, made by a Terraform module you apply | a sign-in with the secret, reported by an Azure Monitor alert | critical (`key_used`); any other request to its address low (`probe`) | Cloud decoys | T1078.004, T1552.001 |
| `ad_account` | an account in your Active Directory, made by a PowerShell script you run | a domain controller's Security log event naming it, reported by a `winlog` sensor | high (a ticket issued, a logon or an NTLM validation that succeeded); medium (one that failed); never critical | Agent | T1087.002, plus its `kind`'s (below) |
| `honeypot` | *nothing* — a reference token | an agent sensor reporting against it | n/a — never matches | Agent | none of its own: its sensor's (below) |

All 21 rows come straight from `tokenTypeSchema` in
`packages/shared/src/token.ts` — that enum is the authoritative list. If a
type isn't in this table, it isn't a real token type.

### ATT&CK techniques

The last column is what a hit on the type points to in MITRE ATT&CK
(Enterprise, v20.1), from `TOKEN_TYPE_TECHNIQUES` in
`packages/shared/src/attack.ts`, where each mapping has its reason
beside it. An incident, an incident group and an alert list the union of
their token type's techniques, an `ad_account` token's kind's and, for an
agent's report, the reporting sensor's
([`docs/USER-GUIDE.md`](techniques.md)).

Techniques are
a label only: they never set or change a severity. For `aws_keys` and
`azure_config` the type lists T1078.004 on a `probe` too; the severity
(`critical` for `key_used`, `low` for a probe) says whether the key was
used.

| `ad_account` kind | Adds |
|---|---|
| `kerberoast` | T1558.003 |
| `asrep` | T1558.004 |
| `admin_lookalike` | T1078.002, T1110 |
| `computer` | T1018 |

| Sensor kind | Techniques |
|---|---|
| `ssh` | T1021.004, T1110 |
| `http_login` | T1110 |
| `smb` | T1021.002, T1039 |
| `rdp` | T1021.001, T1110 |
| `planted_credential` | T1552.001 (the read of the file; the credential's use is an incident on its target honeypot) |
| `file_watch` | T1005, T1083 |
| `winlog` | T1110, T1558 |

| Id | MITRE name | Tactics |
|---|---|---|
| T1005 | Data from Local System | Collection |
| T1016 | System Network Configuration Discovery | Discovery |
| T1018 | Remote System Discovery | Discovery |
| T1021.001 | Remote Services: Remote Desktop Protocol | Lateral Movement |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | Lateral Movement |
| T1021.004 | Remote Services: SSH | Lateral Movement |
| T1033 | System Owner/User Discovery | Discovery |
| T1039 | Data from Network Shared Drive | Collection |
| T1078.002 | Valid Accounts: Domain Accounts | Initial Access, Persistence, Privilege Escalation, Stealth |
| T1078.004 | Valid Accounts: Cloud Accounts | Initial Access, Persistence, Privilege Escalation, Stealth |
| T1083 | File and Directory Discovery | Discovery |
| T1087.002 | Account Discovery: Domain Account | Discovery |
| T1110 | Brute Force | Credential Access |
| T1190 | Exploit Public-Facing Application | Initial Access |
| T1213 | Data from Information Repositories | Collection |
| T1530 | Data from Cloud Storage | Collection |
| T1552.001 | Unsecured Credentials: Credentials In Files | Credential Access |
| T1558 | Steal or Forge Kerberos Tickets | Credential Access |
| T1558.003 | Steal or Forge Kerberos Tickets: Kerberoasting | Credential Access |
| T1558.004 | Steal or Forge Kerberos Tickets: AS-REP Roasting | Credential Access |
| T1566.002 | Phishing: Spearphishing Link | Initial Access |
| T1583.001 | Acquire Infrastructure: Domains | Resource Development |
| T1589.002 | Gather Victim Identity Information: Email Addresses | Reconnaissance |

Each id and name above was checked by hand against its page on
attack.mitre.org; the tactics are MITRE's (in v20.1, TA0005 is Stealth
and Defense Impairment, TA0112, is new). The table holds only techniques
that a type, kind or sensor maps to, which `attack.test.ts` keeps so, and
the Coverage page lists every one of them, covered or not.

## In this guide

- [Network tokens](network-tokens.md)
- [Documents and files](documents.md)
- [Cloud decoys](cloud.md)
- [Agent and directory tokens](agent-tokens.md)
- [Honeypot and trigger rules](trigger-rules.md)
