# Token playbook

## Web bug (URL pixel)
Create `web_bug` → copy the pixel URL into emails, wikis, bookmark pages,
HTML documents. Fires when anything fetches it.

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
bait attachments. Word fetches its embedded remote image on open; Excel fires
when the hyperlink is clicked. PDF uses open-action/link (viewer dependent).
Set a custom bait filename at creation — default names like
`quarterly_report.docx` are fine, but something that blends into *your*
share drive is better.

## Cloned website
Give it a URL to clone (e.g. your VPN portal). You get a lookalike page on
your infrastructure with an invisible beacon. Phish-test your users or watch
for link-scrapers. Any visit = high severity. The token's detail drawer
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
Serves a realistic fake output page (`ifconfig`, `whoami`, …). Wrap it behind
an alias/bookmark/tool shortcut — if someone runs "the wrong" command from a
planted doc, you'll know.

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
