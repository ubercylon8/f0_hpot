# Network tokens

These are served directly by the gateway. The token id is embedded in a
hostname label or the first URL path segment; the gateway lowercases and
extracts it before ever asking the API whether it's real.

## `web_bug`

**Artifact:** a URL — `<gateway>/<tokenId>/pixel.gif` — serving a static 1×1
transparent GIF. No config.

**Trigger:** any HTTP GET of that path. Severity: **medium**.

**Plant it:** emails, wikis, internal bookmark pages, anywhere an HTML
`<img>` tag or link preview will fetch it automatically.

## `custom_image`

**Artifact:** a URL — `<gateway>/<tokenId>/image` — serving an image you
upload after creation (`POST /api/v1/tokens/:id/image`; ≤4 MiB, common
raster formats). Until you upload one, the URL has nothing behind it.

**Trigger:** any HTTP GET of that path. Severity: **medium**.

**Plant it:** anywhere a web bug would go, when you want the bait to look
like your own logo, screenshot, or document thumbnail instead of a blank
pixel.

## `dns`

**Artifact:** a unique hostname, `<tokenId>.<baseDomain>`. No config.

**Trigger:** any DNS query naming that hostname (as the query name or one of
its labels). Severity: **high** — a DNS lookup for a name that exists only
in one config file or one attacker's notes is rarely accidental.

**Plant it:** `/etc/hosts` entries, tool configs, internal documentation,
anywhere that gets read rather than executed. Requires your zone delegated
to (or served by) the gateway's authoritative DNS.

## `email`

**Artifact:** a unique address, `<tokenId>@<mailDomain>` (defaults to the
base domain; `mail_domain` config overrides it per-token).

**Trigger:** inbound SMTP `RCPT TO`/delivery naming that address. Severity:
**high**. Requires MX records pointing at the gateway and inbound `:25`
actually reaching it — without that wiring the address is a dead end that
looks planted but never fires.

**Plant it:** breach-filler credential dumps, retired resumes, "contact"
fields in decoy config files.

## `windows_folder`

**Artifact:** a `desktop.ini` file (plus a readme) whose `IconResource`
points at a UNC path on the token's hostname — `\\<tokenId>.<baseDomain>\share\folder.ico`.
No config.

**Trigger:** Windows Explorer resolving that UNC path to render the folder
icon sends a DNS query for the hostname; that query is what actually fires
the alert (a `dns`-shaped match, severity **high**). Browsing the folder is
enough — nothing needs to be opened.

**Plant it:** drop `desktop.ini` into a folder an intruder would browse
(e.g. `Finance\Payroll Exports`), then mark the folder and file `system`/
`hidden` so Explorer reads it (`attrib +s`/`attrib +h`). Explorer caches
folder icons, so test from a machine that hasn't opened the folder before.

## `sensitive_cmd`

**Artifact:** a URL — `<gateway>/<tokenId>/cmd/<cmd_name>` — serving a
realistic fake output page. `cmd_name` config picks the flavor: `ifconfig`
(default), `ipconfig`, `whoami`, or `cat_etc_shadow`.

**Trigger:** any HTTP fetch of `/<tokenId>/cmd` or `/<tokenId>/cmd/...`.
Severity: **high**.

**Plant it:** behind a bookmarklet, shell alias, or "helpful" documentation
link — something that looks like it *runs* a command but actually just
fetches a page. Someone triggering "the wrong" planted command from a bait
doc is exactly the signal this is for.

## `fast_redirect`

**Artifact:** a URL — `<gateway>/<tokenId>/r` — that 302-redirects to a
`target_url` you configure (required).

**Trigger:** any HTTP fetch of that path — the visitor is captured (source
IP, UA, etc.) *before* the redirect fires. Severity: **medium**.

**Plant it:** link-tracking inside documents, shortened URLs, anywhere you
want a working link that also tells you who clicked it.

## `sql_injection`

**Artifact:** a config snippet (nginx `location` block or Apache
`Redirect`) that 302s a decoy path (`path`, default `/search.php`) on
**your own** web server to `<gateway>/<tokenId>/sqli`. `server_kind` picks
nginx or apache.

**Trigger:** any HTTP fetch of `/<tokenId>/sqli` — i.e., a scanner or
attacker hitting your decoy "vulnerable" endpoint and getting redirected
into the tracker. Severity: **high**.

**Plant it:** deploy the generated rule on a real, internet-facing web
server. This is the one network type whose artifact lives outside f0_hpot
entirely — the gateway only ever sees the resulting redirect.

---
