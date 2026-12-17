# Token playbook

## Web bug (URL pixel)
Create `web_bug` → copy the pixel URL into emails, wikis, bookmark pages,
HTML documents. Fires when anything fetches it.

### Retrieval test document

Choose **Download AI retrieval test document** under Web Bug. Index the
Markdown file in an isolated test collection. Record any background
requests before querying, then retrieve the document without following its
link. Finally request the reference URL to verify delivery. An incident
establishes only that something fetched the URL. Indexing, retrieval and
model use can all happen silently. Remove the document and its indexed copy.

## MCP Configuration

Create one token per test workspace. Download `inventory.mcp.json` and
inspect the gateway URL before importing it into a compatible remote HTTP
client. Clients with a different settings format can use the URL alone.
Keep this separate from the management MCP server. Use an authenticated
gateway with `F0_INTERNAL_SECRET` configured on both the API and gateway.
Set `F0_GATEWAY_ORIGIN` to a bare origin whose host appears in
`F0_TOKEN_DOMAINS`. Open mode without a gateway secret cannot create
these decoys. Keep production credentials and prompts out of the test workspace.

| Stage | What to check |
|---|---|
| `probe` | A generic request reached the endpoint. Consider automated scanners. |
| `initialize` or `tools_list` | The client may connect and discover tools on startup. Check expected clients. |
| `tool_call` | A request named the simulated `inventory_status` tool. Correlate the placement and time with workspace activity. |

The gateway simulates one stateless JSON tool with a fixed reply. It runs
no commands. It refuses optional SSE streams without alerting. A call
does not establish who requested it. The incident includes normal network
metadata and the stage. Client headers, request IDs, prompts and arguments
are excluded from the event. Check reverse proxy logging separately.

## API Bearer

Download `inventory-api.json`. In an isolated client, set **both** the API
base URL and key from the file. A request such as a model listing should
return HTTP 401. A matching synthetic marker gives a high-severity
`marker_matched` event. Other requests are low-severity probes.
The marker grants no access and is readable by anyone with the file.
It works only at the supplied gateway URL. Requests sent to another
provider are invisible. Do not use actual API credentials.
The same gateway authentication requirement applies here.

For either developer token, remove the client configuration and revoke
the token when finished. Pausing or revoking stops recording. The gateway
continues to give generic protocol responses so it need not look up a token
before answering. Verify the incident list, since alert throttling can
combine repeated events.

## Network share

Under **Agents**, edit sensors and choose **+ network share**. Review the
proposed `Inventory` share and port 445 on a dedicated test host with a
free port. Add a harmless test file, save and wait for the next heartbeat.
Use a test account and a client in the isolated lab. Compare a successful
share connection (`tree_connect` with `granted`), directory listing
(`share_listed`) and file read (`file_read`). These events describe the
agent's read-only SMB service. They cannot tell whether a client assigned
a drive letter or accessed an unrelated production share. Remove the
test connection, disable the sensor and verify the agent applied the change.

## Validate a deployment

Use a separate token per placement. Keep MCP discovery at low severity where automatic startup is routine. Compare initialization, listing and simulated calls by source in the token view. Shared IP addresses can represent multiple clients. Test indexing, retrieval and link fetching separately. Only a network request to the embedded link is visible.

Use the generated [Kubernetes configuration](https://kubernetes.io/docs/reference/config-api/kubeconfig.v1/) in an isolated client with a trusted HTTPS gateway. Keep it separate from real cluster settings. A matching synthetic marker raises a high incident and the endpoint refuses access. Remove the file and pause the token when finished.

For cloud decoys, record an owner, verify provisioning and arming, then confirm a key-used incident before marking the deployment observed. Retire the provider resources separately when removing the token.

## Import audit activity

Choose Audit watch, a source, an exact scope and a resource. Use dedicated decoys and exclude secrets and signed URLs. Preview one JSON record in the browser or use the command below after running `pnpm build`. Supply the HTTPS console origin in `F0_API_BASE_URL` and a console key via `F0_API_TOKEN`. Use read permission for preview and tokens:write for submission.

```sh
node scripts/audit-feed.mjs "$TOKEN_ID" --preview < records.ndjson
node scripts/audit-feed.mjs "$TOKEN_ID" --submit < records.ndjson
```

Send one record per line up to 256 KiB. Use timestamps with a timezone. Inspect ignored and invalid counts. Submission can alert and earlier records may commit before an error. Matches with the same token, timestamp and IP can coalesce. Only the configured identifiers, time and optional IP travel with the match. The operator owns export, polling, checkpoints and source authenticity. A console writer can report a match directly. Test delivery before claiming coverage and stop the feed when retiring a watch.

- For [S3](https://docs.aws.amazon.com/us_en/AmazonS3/latest/userguide/s3-express-log-files.html), enable object data events and feed individual successful GetObject records for the account and bucket.
- Wrap each [Graph sign-in](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0) in an object with directoryId and signIn. Match successful user IDs or app IDs. SAML requires [the beta protocol field](https://learn.microsoft.com/en-us/graph/api/resources/signIn?view=graph-rest-beta) set to saml20.
- Match [Microsoft 365](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema) SharePoint or OneDrive access and download by organization and object URL, [Drive](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/drive) view and download by customer and document ID, or [Slack](https://docs.slack.dev/admins/audit-logs-api/) file_downloaded by location and file ID.
- Normalize successful [5140 events](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5140) with numeric EventID, boolean Success, Computer, ShareName, TimeCreated and optional IpAddress. Match the server and final share name. For [drive snapshots](https://learn.microsoft.com/en-us/powershell/module/smbshare/get-smbmapping), add Computer and TimeCreated to Status (OK), LocalPath (drive letter and colon) and RemotePath (UNC path). A snapshot proves presence only. Repeated snapshots with new timestamps can alert again.

## Custom image
Create `custom_image`, then upload your own image (logo, document
screenshot, bait picture) — max 4 MiB, common raster formats (no svg):

```sh
curl -X POST $CONSOLE/api/v1/tokens/<id>/image \
  -H "authorization: Bearer $F0_KEY" \
  -H 'content-type: application/json' \
  -d "{\"data\":\"$(base64 -w0 bait.png)\",\"contentType\":\"image/png\",\"filename\":\"bait.png\"}"
```

Plant the `/<id>/image` URL like a web bug; the gateway serves your image
and any fetch fires a medium alert. Re-upload replaces the image.

## DNS token
Create `dns` → you get `<id>.tokens.example.com`. Any lookup of it or its
subdomains alerts. Plant in: `hosts` files, documentation, tool configs.

> Requires your token domain delegated to (or served by) the gateway's
> authoritative DNS — see [DNS delegation](networking.md).

## Unique email address
Create `email` → `<id>@tokens.example.com`. Plant in breach-filler accounts,
old resumes, config comments. Requires MX records.

## QR code
Create `qr_code` → download the PNG. Print/stick anywhere physical or digital;
scanning fires a high-severity hit.

## Word/Excel/PDF documents
Download the generated file and plant it in shared folders, intranets, or as
bait attachments. Word can request its linked image on open if policy allows.
**Excel Workbook Link** records a request for the link. Opening the workbook
alone is insufficient. Automated link previews can also trigger an alert.
PDF behavior depends on whether the viewer follows the open action or a link.
Set a custom bait filename at creation — default names like
`quarterly_report.docx` are fine, but something that blends into *your*
share drive is better.

## Cloned website
**Decoy Website** fetches the target page at creation and hosts a copy.
Requests for the hosted copy or its tracking pixel generate high-severity
events. A scanner can trigger either request. The token cannot tell you
whether someone copied your site to another domain. The token's detail drawer
shows the clone status — if the fetch failed or the target page changed,
fix the target and hit **re-clone now** there.

The API refuses to clone a
page on a loopback, private, link-local or similar internal address
("clone refused"), unless it runs with `F0_CLONE_ALLOW_PRIVATE=1`; it
follows at most 5 redirects and never from `https:` to `http:`.

## Windows folder
Create `windows_folder` → download the generated `desktop.ini` (plus a
readme). Drop `desktop.ini` into a folder an intruder would browse (e.g.
`Finance\Payroll Exports`), then mark the folder and file `system`/`hidden`
(`attrib +s`/`attrib +h`) so Explorer actually reads it. Its `IconResource`
points at a UNC path on the token's hostname; browsing the folder makes
Explorer resolve that hostname to fetch the icon, which is what fires the
alert — nothing needs to be opened.

Explorer caches folder icons, so test
from a machine that hasn't browsed the folder before. See
`docs/TOKEN-TYPES.md` for the full mechanism.

## SQL injection canary
Generates an nginx/Apache snippet redirecting a decoy path (default
`/search.php`) to our tracker. Deploy the rule on your real web server;
scanners probing for injection get flagged.

## Sensitive command
**Decoy Command Output** serves a page showing simulated output for a
command such as `whoami`. A request for that page triggers an alert.
The token cannot tell you whether a command ran on a host.

## AWS key decoy / Azure service principal decoy
A real key in your own AWS account or Entra ID tenant that may do nothing,
and whose use your cloud reports. On the token's page, **Download
Terraform module**, apply it with your own credentials, then paste the key
it output and **Arm**; **Download credentials file** then gives the
armed key's file.

Until it is armed the token has no key and reports
nothing. A use of the key is a **critical** incident; any other request to
the token's address is a **low** probe. Plant the key as an AWS or Azure
breadcrumb ([Breadcrumbs](breadcrumbs.md)) or serve it as a decoy file on a
honeypot, never both.

The platform creates nothing in your cloud: run
`terraform destroy` with the module when you delete the token. What each
module makes, needs, reports and costs is in
[`docs/TOKEN-TYPES.md`](cloud.md).

## Active Directory decoy account
An account in your own Active Directory that nobody should use, watched on
your domain controllers. Create `ad_account` with an account name and a
kind: `kerberoast` (a service account with the SPN you give; the SPN must
not name a real host or alias in your domain, which could break Kerberos
for that service), `asrep` (an
account without Kerberos pre-authentication), `admin_lookalike` (a
disabled account named like an administrator's) or `computer` (a computer
account with the DNS name you give).

The token's files are two PowerShell
scripts: read `create-account.ps1`, then run it with the `ActiveDirectory`
module as an account allowed to create accounts, with `-Path` naming the
organizational unit (otherwise the directory's default container). It
sets a random password that is never shown (and never passed to a cmdlet,
so PowerShell module logging does not record it) and prints the new
object's GUID: keep it, `remove-account.ps1 -ObjectGuid <GUID>` needs it,
and deletes only that object, only when its name is the decoy's, and not
when it has children.

The object has the same plain shape in every
deployment (no display or first name, no UPN, never logged on), which a
careful attacker can recognise: you may fill those in by hand afterwards,
and the sensor still matches its name. Then list
the token in the `winlog` sensor of an agent on every domain controller
(section 4).

A ticket-granting ticket issued for it, a service ticket
requested for it, and a logon or NTLM validation as it that succeeds are
**high** incidents; a failed ticket-granting ticket request,
pre-authentication, logon or NTLM validation is **medium**; never
critical. The platform creates nothing in your directory: run the
remove script when you delete the token, and take the token off the
`winlog` sensor first (a listed token cannot be deleted).

A Windows agent
re-enrolled on another system has its `winlog` sensor disabled. What each kind makes, the events
and the audit policy the controllers need are in
[`docs/TOKEN-TYPES.md`](agent-tokens.md#ad_account) and
[`docs/AGENT-GUIDE.md`](winlog.md).

## Honeypot link
Reference token for agent-side sensors — it plants nothing and can never be
tripped from the public internet; it exists so a sensor's detections have a
revocable entity to hang off.

**You normally never create one by hand.** Add a sensor in the Agents tab and
save: the console provisions a honeypot token for it named `<host> · <kind>`
(e.g. `dmz-01 · ssh`). Create one here only when you want several sensors to
report against a *shared* token — then paste its id into the `token:` field
behind each sensor row's disclosure.

> One SSH session produces TWO incidents by design: a **credential attempt**
> (password captured) and a **command execution** (what they ran). They are
> separate evidence, labeled by their `event` field.

## Fast redirect
302s visitors to any target while capturing them. Use for link-tracking in
documents or shortened URLs.
