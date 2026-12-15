# Known limits

These are not protected, by design or for now. Each is stated so that
nobody assumes it is.


## Deployment and identity

- **Single tenant.** One deployment serves one organisation. There is no
  separation between users' data.
- **Identity and revocation.** [Single sign-on](SSO.md) uses one OIDC
  provider. Enforce multi-factor authentication there. Provider removal
  alone can leave a session active for up to 12 hours. For immediate
  removal, disable the person under **Settings → People** and revoke
  their separate access keys.
  The admin token is shared by whoever holds it, and the audit log records
  it only as "admin token".
- **The audit log is not hash-chained or forwarded.** Anyone with write
  access to the database can change it.
- **Alert channels may send to private addresses.** Internal SIEMs are the
  usual receiver, so a user with `channels:write` can point a channel at
  any address the API host reaches.
- **Email, syslog and `http://` channels are not encrypted**
  ([Outbound requests](outbound.md)).

## Honeypot behavior

- **An SMB share admits anyone who completes NTLM, as a guest.** It serves
  exactly the files the operator configured, read-only, to whoever
  connects; the password is not checked.
- **The SMB sensor can be told from a Windows server.** It speaks SMB
  2.0.2 and 2.1 only, without required signing or encryption, which no
  supported Windows server release does, so a careful intruder can tell.
  Its file system attributes and volume labels were not compared with a
  Windows server.
- **Current Windows clients do not reach the share.** A Windows client
  that refuses guest logons (the default in current releases), or that
  requires signing (Windows 11 24H2), hands over its NTLM response, which
  is captured, and then refuses the share itself.
- **SMB1-only clients are captured and refused.** There is no share over
  SMB1; a client that offers SMB2 as well is answered in SMB2.
- **A token's file on a share or in the shell reports its own opening only
  from a machine that can reach the gateway.** A cloud token's file
  reports nothing when it is opened: only its key's use, as its cloud
  reports it. The read itself is reported by the sensor either way.
- **The SSH shell is recognisable to someone who tries more than the
  common commands.** It answers bash's builtins and a set of common tools
  ([`docs/AGENT-GUIDE.md`](ssh.md)); `lscpu`, `top`,
  `find`, `systemctl`, `stat` and the editors answer `command not found`.
  `ls /usr/bin` and `ls /etc` are bare listings.

  `SSH_CONNECTION` shows
  the port the sensor listens on. Command substitution works one level
  deep, here-document bodies are not expanded, and arithmetic has no octal,
  hexadecimal, comparison, bitwise or assignment operators. Every write
  answers `Read-only file system`, even on `/dev/shm`, which `mount` shows
  writable, and interpreters run nothing.

  A command with its
  here-document body, or a piped script line assembled from several
  writes, is reported to its first 512 bytes; the commands a cut one runs
  are reported on their own (`via`), but the rest of its text (arguments,
  a here-document body no shell runs) is not.

  A session is dropped after
  64 reports, which an intruder notices, and a command acts on at most 8
  network targets. Line editing has no kill ring, no
  Alt-word moves, no reverse search and no common-prefix completion. The
  persona is Ubuntu 24.04 only, and every honeypot shows the same kernel
  (6.8.0-45) and the same OpenSSH package revision (`9.6p1-3ubuntu13.5`,
  in the default banner and in `ssh -V`); neither the kernel's build
  string nor that package revision was checked against a primary source.
- **The SSH sensor can be told from a stock OpenSSH 9.6 server** by the
  algorithms the SSH library does not implement: no post-quantum key
  exchange (`sntrup761x25519-sha512@openssh.com`), no
  `diffie-hellman-group18-sha512`, no `ext-info-s`, no umac MACs or
  `hmac-sha1-etm`, no `zlib@openssh.com` compression, no
  `publickey-hostbound@openssh.com`, and no `ssh-dss` or webauthn type in
  `server-sig-algs`; it offers authentication methods as
  `password,publickey`.

  A banner that names another OpenSSH version still
  gets 9.6's lists.
  How the server picks `diffie-hellman-group-exchange-sha256` moduli was
  not compared: the library uses fixed groups, where `sshd` draws from
  `/etc/ssh/moduli`.
- **The RDP sensor was exercised end to end with FreeRDP (`xfreerdp3`)
  only.** `mstsc`, whose CredSSP starts in SPNEGO, is covered by unit
  tests only. It refuses TLS 1.0 and 1.1 and accepts TLS 1.3 whichever
  Windows version the persona claims.
- **The RDP certificate was compared with one Windows host's own.** Its
  shape, its 183-day validity and, for a persona with no domain, its
  upper-case NetBIOS computer name as CN match that host's. A
  domain-joined host's certificate was not compared: for a persona with a
  domain the CN is the host's DNS name, which is unverified.
- **The honeypots' keys are files readable by the agent's account, not
  encrypted.** The SSH host keys, the RDP private key and the seeds the
  honeypots derive what they show from are in `<state dir>/keys/`, `0600`
  ([`docs/AGENT-GUIDE.md`](keystore.md)).
  The key store was not exercised on Windows.
- **Under attack the agent can use half the host's processors.** It runs
  its Go code on at most half of them, and on at least two unless the Go
  runtime's own default is lower (a one-processor host, a container's
  processor limit), so both of a two-processor host; the honeypots'
  sessions and the garbage collection they cause can take that much.

  Its memory is not bounded by this. Set
  `GOMAXPROCS` lower in the agent's environment to give it less.

## Console access

- **A last admin key that expires locks key management** until
  `F0_ADMIN_TOKEN` is set: only revoking it is refused.
- **The console's content security policy allows inline styles**
  (`style-src 'self' 'unsafe-inline'`). The console's toast and dialog
  components insert `<style>` elements at run time, and a static file
  server cannot issue nonces. Scripts stay limited to the console's own
  origin.
- **Sign-in and sign-out.** Sign-out is not protected against a page on
  the same site (a nuisance: it ends a session, it cannot take one over),
  and key sign-in is open to login CSRF in the usual sense. When a sibling
  subdomain plants a second `f0_session` cookie, the first one the browser
  sends wins.
- **Failed sign-ins are bounded per address only.** Their audit rows come
  from the per-address limits above. In open mode the
  key-creation route has no limit of its own beyond the general one.
- **Incident searches.** The API omits query strings, including incident
  search text in `?q=`, from request logs. Check your proxy's logging
  settings separately.

## Local storage and credentials

- **A honeypot host's disk can hold credentials an earlier release
  captured.** An agent of this release never writes a captured password
  (`password`) or NTLM response line (`hashcat`) to its spool: the file
  says only the name and length, and the value is held in memory
  (`agent/internal/spool/held.go`).

  An agent of an earlier release, until
  it is upgraded, writes the whole report to its spool
  (`<state dir>/spool/`), values included. At its first start, this release
  rewrites each such file in place: a new file without the values is
  written to a temporary file, synced and renamed over the old one.

  A
  rename, like the deletion of a file once sent, does not overwrite the
  old file's blocks, and they can stay in the file system's free blocks
  until they are reused. Someone with root on a host that ran an earlier
  release can therefore recover the credentials captured there, a
  breadcrumb's password that was used against it included.

  The spool of
  every release holds usernames and the commands typed in clear, and a
  password typed as a command's argument, or one the shell could not
  carry in the event's `password` field, is part of its command. Treat a
  honeypot host's disk as holding what its honeypots saw, and use
  full-disk encryption on it.

  The API creates no account with a
  breadcrumb's password, and retiring the breadcrumb does not remove a
  use already written to a honeypot host's disk.
- **A captured value lost at an agent restart cannot prove a
  breadcrumb.** The values are held in memory, so an event still unsent
  when the agent restarts, or captured while the held values are full
  (10 000 events or 4 MiB), arrives with that entry marked `lost` and no
  value: the console shows "not received (the agent restarted or could
  not hold it)", there is nothing to reveal, and a breadcrumb's password
  used in it is not recognised.

  The incident keeps the sensor's
  severity, never `critical`, and a breadcrumb's user name links it as
  `likely` at most. An intruder who can restart the agent, or fill its
  held values, between a capture and its sending turns a proof into a
  user-name link.

  A `lost` entry is accepted from an agent key only; it
  is the agent's word and proves nothing either way.
- **Uninstalling an agent leaves its state directory.** `--uninstall`
  removes the systemd unit, the launchd agent or the Windows service, and
  no code of the agent removes the state directory
  (`/root/.f0-deception/` for the shipped systemd unit, `~/.f0-deception/`
  of the agent's account on Linux and macOS,
  `%PROGRAMDATA%\f0-deception\` on Windows).

  The agent's key, the
  manifest `host-writes.json`, the honeypots' host keys and every spool
  file not yet sent (usernames and commands typed, and from an earlier
  release captured passwords, in clear) stay on the host until
  someone deletes the directory: delete it by hand after uninstalling.

  Uninstalling removes no planted or deployed file either: retire the
  agent's breadcrumbs and wait until they show `retired` first.
- **A planted file saved before the upgrade still runs on an agent of an
  earlier release** as that release runs it, making its directories
  anywhere and writing through a link at its path, until the agent is
  upgraded. The API refuses only new, changed or enabled planted files
  and new deployments for such an agent ([What the console can make an
  agent write](writes.md)); upgrade order
  and its effects are in the CHANGELOG's upgrade note 40.
- **A breadcrumb can point at a real account.** The API creates no
  account, and a generated password of at least 64 bits will not match a
  real one by chance; but the operator chooses the user name, which can
  be a real account's, and the target host, which the API accepts as any
  host name.

  A file that names a real host and account sends whoever
  uses it there: the attempts reach the real account (and can lock it
  out) and make no incident. Choose a user name that is no real account
  and a target host that is the honeypot.
- **The SSH library's own goroutines are outside the sensor's panic
  guard.** A panic there would stop the agent.

## Packages and updates

- **Agent packages.** The MSI is not Authenticode-signed (the console's
  code signing signs `.exe` files only) and not reproducible; its SHA-256
  is in the signed manifest and `SHA256SUMS`. On Windows the agent does
  not check the enrol file's access list, and the MSI never deletes the
  file: the operator's tooling keeps it private and deletes it.

    `SERVER` and `ENROLL_TOKEN_FILE` are not secure MSI properties, so they
  take effect only for an install an administrator or SYSTEM runs. The
  MSI cannot see an agent's state file before it installs (wixl has no
  file search): it knows an enrolled host by the registry value
  `HKLM\Software\f0_hpot\agent\Enrolled`, any value of which it takes
  for enrolled, so a value left without the state makes it skip the
  enrollment until it is uninstalled.

  A successful enrollment is not
  rolled back when a later step of the MSI fails: the state and the
  console's record stay ([Windows: the MSI](packages.md)). The
  one-line installer's `--install`
  on a host the MSI installed replaces the MSI's service unchecked, and on
  Linux one run by hand on a host the deb or rpm installed writes the
  one-liner's unit over the packaged one, after which the package stands
  aside ([Moving from a package to the one-liner](packages.md)).

  The MSI a release publishes is inspected, not installed, before it is
  published: CI installs a build of the same source, versioned `0.0.x`.
  The MSI's service refuses a state directory another account owns, so a
  host moved to it from the one-liner whose directory an administrator's
  own account owns needs `icacls /setowner` first (CHANGELOG, upgrade
  note 60).

  A deb
  purge deletes the agent's state, and with it the record of the files
  it wrote, which stay on the host (it warns and counts them first).
- **The one-line installer's enrolled Windows agent only warns about its
  state directory's owner.** When the owner of `%PROGRAMDATA%\f0-deception`
  or its `keys` directory is not SYSTEM, Administrators or the agent's own
  account, or cannot be read, the one-liner's agent, enrolled already and
  not package-managed, logs a warning at each start (`warning: foreign
  owner: ...` or `warning: owner could not be read: ...`, with the fix)
  and keeps running; an enrollment and the packaged agent refuse.

  So a
  self-update never stops a fleet whose directories an earlier release
  left owned by the administrator who enrolled them; but a standard user
  who owns such a directory keeps an owner's rights over it, the agent key
  included, until an administrator acts on the warning, and a Windows
  service's warnings go to no log an operator reads.

  Refusing this agent
  too unless the owner is SYSTEM, its own account or a member of
  `BUILTIN\Administrators` (which needs a group-membership lookup, and a
  domain controller for a domain account) is a planned follow-up.
- **Self-update compares with the running version only.** An agent
  applies any validly signed release whose version is higher than the one
  it runs, not only the latest, and it keeps no record of the highest
  version it has installed. Whoever can serve the manifest URL can offer
  an older signed release, as long as it is newer than the running one;
  after an operator installs an older release by hand, the agent accepts
  again every signed release above it.

## Gateway and agent configuration

- **The gateway's Semgrep rules are a syntactic guard, not a sandbox**
  ([Edge rules](edge.md)).
- **Website clone, even with private addresses blocked:** a NAT64 prefix
  the network operator chose cannot be recognised, and Teredo addresses
  are not blocked. A user with `tokens:write` can tell an internal name
  that does not resolve from one that resolves to a private address,
  probe ports of public hosts through the error text, and read any public
  URL as the server sees it.
- **Look-alike hostnames.** Agent hostnames that use letters from another
  script that look like Latin ones (confusables such as Cyrillic `а`), or
  that differ only in Unicode normalisation or a variation selector, are
  distinct hosts and can look the same. Alerts show invisible and
  line-breaking characters as visible `\u{XXXX}` escapes, not look-alikes.

  The silence and sensor alerts name the host only; the agent's id, on the
  Agents page and in incident alerts, tells hosts apart.
- **Refusal-audit bounds are in memory.** More than a few thousand
  distinct source addresses in one minute can reset one address's ceiling,
  and a restart may write one more row per agent or address.
- **Identity is configured per sensor.** With the defaults one host shows
  Ubuntu 24.04 on SSH and Windows Server on SMB and RDP, and the Samba
  persona is Ubuntu 22.04's.
- **The same token file has different default dates on an SMB share and
  in the SSH shell**, each derived from its own sensor's token, unless its
  `modified` is set.
- **A change restarts the sensors it changes**, which drops the sessions
  they hold: on an agent of this release, a changed, added, disabled or
  removed sensor (a breadcrumb planted or retired is one); every sensor at
  once on an agent of an earlier release, and on any agent when its
  host's name changes.

  A group save restarts the changed sensor on every
  member at its next heartbeat. A sensor that crashed is started again
  after a back-off of up to 5 minutes, so one whose port another program
  held may take that long to listen once the port is free; it is
  started again only at a heartbeat the console answers, so during a
  console outage a crashed sensor stays down until the console is back
  (`agent_silent` reports the outage); a sensor that
  shows failed while it runs is not restarted by a heartbeat.
- **An agent waiting for approval detects nothing.** A host re-enrolled
  with a token that holds its agents stops every sensor, and its planted
  files and breadcrumbs are not watched, until someone approves it; its
  reports already spooled wait on the host, 7 days at most.

  Approve or
  reject such a host promptly. `agent_pending_approval` is raised at most
  10 times an hour across all hosts: past that, a waiting host is seen on
  the Agents page only, until the hour has passed.

## Host files

- **The deny lists are a floor.** They cover system directories and the
  start-up files of shells, desktop sessions, cron, systemd, launchd, SSH
  and Windows logon, and cannot cover every program that reads a file it
  finds (a web server's root, a plugin directory, a language's start-up
  path): text the console writes can still be acted on by software
  already on the host.

  The agent's `PATH` is its own environment's, not
  every user's or service's: a directory on another account's `PATH` is
  not refused unless a list holds it, and a directory on the agent's
  `PATH` refuses only a file placed directly in it. Only the fold table is applied, so a
  compatibility spelling (full-width letters) is another name to the
  rule.
- **The console can learn whether a file exists on a host** at a path the
  rule allows: a removal answers `missing` or `not_ours`, and a write over
  a file with exactly the bytes asked for answers `already_present`,
  which confirms its content; up to 64 removals a heartbeat.

  This is
  accepted: the console already chooses where an agent writes and which
  files it watches.
- **Across an agent restart, a planted file is not watched.** One deleted
  while the agent was stopped is planted again at its start, with a log
  line and no incident; one changed while it was stopped makes its sensor
  fail with the writer's refusal, and no incident.
- **An entry set aside keeps its slot.** A recorded file whose place is
  now denied stays in the manifest, counted toward the 256, until the
  file and its entry are dealt with by hand on the host.
- **The writer's checks race a local user in two places.** On Linux and
  macOS the create is exclusive and relative to a directory handle checked
  after resolving links; a rename of that verified directory by its owner
  afterwards is not prevented, and the file then lands where the directory
  now is.

  A replace or a removal checks the file and then renames or
  deletes it: in between, a writer of that directory can swap the name.
- **On Windows a file's owner is the agent's account**, with the folder's
  inherited permissions. The writer's Go tests have run on Windows as a
  test binary (no enrolled agent); an agent writing through it there has
  not.
- **The agent knows its files by path and content.** A file holding the
  recorded bytes at a recorded path is taken as the agent's own, whoever
  put it there. The manifest is a file readable by the agent's account,
  neither signed nor encrypted.
- **A file found with exactly the requested bytes is `present`**: the
  agent uses it and never overwrites or removes it. To change or remove
  it, delete it on the host once; the agent then creates and records its
  own.
- **A crash in the middle of a write can leave a part-written
  `<path>.<8 hex>.tmp`** beside the file, which is not removed (the next
  start removes one only when it holds exactly what was recorded). A
  removal is refused while the manifest cannot be saved (a full disk),
  since the removal is recorded first.

## Breadcrumbs and state

- **A breadcrumb's password is in clear on its host and in heartbeat
  answers**, by design: the file is meant to be found. Whoever holds the
  planting agent's key receives it ([Breadcrumbs](breadcrumb-trust.md)).
- **An `.rdp` breadcrumb carries no password**, so its link is only
  `likely`, by user name, and an intruder can avoid using that name. The
  `http_login` honeypot reports the password's length only, so its links
  are by user name too.
- **Attribution of an NTLM capture depends on the planted password, a user
  name the client sent and at most 16 candidates.** A breadcrumb's
  password sent over SMB or RDP with another user name proves nothing;
  over SSH the password alone is proof.
- **A breadcrumb can be recognised.** The source is public: its layouts,
  word lists, options and password styles can be matched as a set, a
  password is always generator-shaped, and an `.rdp` file is ASCII where
  `mstsc` saves UTF-16. Attribution does not depend on the disguise: an
  intruder who uses the credential is attributed whether or not they
  recognised it.
- **Reads of a breadcrumb's file are not recorded while its reference
  token is paused or revoked** (the agent's report answers `404`), and
  raise `agent_report_refused` once the token is deleted for good; the
  console shows the token's status beside the breadcrumb. Its credential
  still attributes.
- **An orphaned breadcrumb's file stays on its host**: no agent is left to
  remove it. The console's Breadcrumbs page lists these, and abandoned
  ones, as files left on hosts, and the confirmation to retire an agent
  counts the breadcrumbs it would leave.
- **Run one API process per database.** A second process with another
  master key keys the breadcrumbs' HMACs to itself at its start, and the
  first then attributes none of them (it logs a warning).
- **Inline decoy text and decoy token ids are readable by every role that
  can list agents.**
- **The honeypots' key store** does not sync its directory after a
  rename, is not safe for two agents sharing one state directory, and a
  key made again after the store could not be used changes what clients
  see with only a log line.

## Cloud providers

- **A cloud decoy sees only what its cloud reports.** The AWS module
  reports management calls CloudTrail records in the module's region, and
  IAM and global STS calls, which it records in `us-east-1`; not calls in
  any other region, not data events of a type the trail does not log (S3
  object reads and writes, for example, unless it logs them), and nothing
  of a key that is only tested offline (a scanner
  that checks its shape).

  Whether CloudTrail's record of a call AWS denied
  reaches EventBridge, AWS's documentation does not say. The Azure module
  reports sign-ins of the decoy application only, minutes after Entra ID
  logs them, and a new diagnostic setting can take up to three days to
  send its first logs.
- **A cloud report can arrive late, or not at all.** The AWS module posts
  at most 5 events a second; EventBridge queues the rest and retries them
  for up to 24 hours, then drops them; there is no dead-letter queue. The
  Azure alert posts each sign-in twice by design (the console records one
  incident when the alert carries the sign-in's time as a dimension, which
  was not exercised), can miss rows when a run is delayed by more than
  five minutes, and posts at most 6,000 sign-ins a run.
- **A cloud decoy's ingest secret is readable outside the console.** The
  module's Terraform state holds it with the key's secret. On AWS,
  EventBridge keeps it in a Secrets Manager secret in the account, readable
  by anyone allowed to read that secret; on Azure the action group's
  webhook address holds it, readable by anyone with Reader on the module's
  resource group or above.

  Whoever holds it can
  post events the console records as `key_used`, stating any address and
  any time within the window ingest trusts; can spend the token's 10 forced alerts of an hour, so that a real
  use is reported in a `critical` digest up to an hour later (its incident
  is recorded `critical` at once); and can pre-empt a real event's record
  by posting first a forged one with the same CloudTrail `eventID` or
  sign-in fields.

  An ingest secret cannot be rotated: delete the token,
  `terraform destroy` its module, and make a new one.
- **Deleting a cloud token removes nothing in the cloud.** Run
  `terraform destroy` with its module: the AWS access key has no end
  date, and the Azure client secret is valid until 2099.
- **The gateway's cloud body slots can be filled.** 16 sources (IPv4
  addresses, or IPv6 /48s) holding 4 stalled bodies each take all 64, for
  up to 10 seconds at a time; the cloud's posts are then answered `503`
  and depend on its own retries.

  Providers that post from one IPv6 /48
  share its 4 slots. A gateway origin with a path prefix is not supported:
  a module needs a bare `https` origin whose host is a token domain.
- **A cloud token's hold can be released wrongly in two ways.** An agent
  that reports a refusal it did not make releases the token of its own
  breadcrumb, whose key it already received; and a report of a changed
  file that arrives after a breadcrumb was released does not hold the
  token again.

## Directory monitoring

- **An Active Directory decoy is seen only where an agent reads the log,
  and only what the log holds.** The domain controllers must audit, success
  and failure, "Audit Kerberos Authentication Service" (4768, 4771),
  "Audit Kerberos Service Ticket Operations" (4769), "Audit Credential
  Validation" (4776) and "Audit Logon" (4624, 4625); without it nothing is
  logged and nothing is reported, while the sensor shows `running`.

  An
  event is logged only on the controller that handled the request, so
  every controller needs an agent with a `winlog` sensor. Directory reads
  and LDAP reconnaissance of the account (4662) and changes to it (5136)
  are not read.
- **The `winlog` sensor reads every 4624, 4769 and 4776 on a controller.**
  Its query names event ids only, and names are matched in the agent:
  4769 is logged for every service ticket the controller issues, and each
  is rendered and scanned. The scan of an event that names no decoy
  allocates nothing (`TestWinlogDropsOtherAccountsCheaply`, which also
  reads 100,000 such events); what this costs on a real controller was not
  measured.
- **What a `winlog` report means, and what it misses.** A Kerberoast that
  asks for an AES ticket is reported as well; `weak_etype` marks RC4 and
  DES. An NTLM logon to the controller itself gives two reports (its 4776
  and its 4624 or 4625). A backlog read after the agent was stopped can
  give up to 20 reports for each decoy, and 200 in all, for each second
  of it.

  An event log record over 64 KiB, or one Windows cannot render, is
  skipped and never parsed; since it may have named a decoy, its count is
  reported (`events_skipped`). A name the directory may
  resolve to the decoy but that differs in more than ASCII letter case (a
  full-width letter, the Kelvin sign) is not matched.

  A lost position (a
  cleared or wrapped log) is reported, and the events in between are not
  read. Reports of an `ad_account` token still in an agent's spool when a
  save unbinds it are refused, with `agent_report_refused`; a listed token
  is not hard-deleted, so deleting one does not raise it.
- **The event log binding's guards are syntactic.** `unsafe` in
  `agent/internal/winevt/winevt_windows.go` could still rewrite a loaded
  DLL's name through a pointer cast; that file is a reviewer's obligation
  ([Agent trust](agent-trust.md)).
- **The `ad_account` scripts can be recognised.** The source is public:
  their shape, and a password drawn as they draw it, can be matched by
  whoever finds a script. The object in the directory carries only what
  the operator chose.
- **The decoy object's shape is the same in every deployment.** A user
  decoy has no UPN, `displayName`, `givenName` or `sn`, its CN equals its
  account name, and its logon count is 0; a computer decoy has no
  `operatingSystem`. A careful attacker can fingerprint that shape.

  The
  operator may set those attributes by hand after the script has run;
  the sensor matches the account name only, so it is unaffected.
- **A `kerberoast` decoy's SPN must not name a real host or alias in the
  domain**: it could break Kerberos for that host's service. The schema
  checks the SPN's form, not what it names.
- **CI runs the SSH real-client tests but not the `smbclient` or
  `xfreerdp3` ones** (those binaries are not installed there, so the
  recorded fixtures are replayed), and it runs no e2e suite.

## Availability and triage

- **A large fleet and a console outage.** An API outage longer than five
  minutes raises one `agent_silent` and later one `agent_recovered` per
  agent. This has not been exercised with thousands of agents.
- **A suppression covers everyone in its network.** An intruder inside an
  authorised scanner's network, during its window, is recorded and listed
  but pages nobody, unless a hit is `critical` (a breadcrumb's password
  proved or a cloud key used). The limits (a /16 or /48 at most, 90 days at
  most, a reason, an announcement to every channel that takes system
  alerts) bound the blind spot; they do not remove it.

  Suppress the
  scanner's own addresses, for the time it runs. A DNS hit's source is the
  address its UDP query claims, which a sender can forge: a DNS-kind hit
  can be made to fall inside a suppressed network, or to carry a known
  network's label.
- **The last channel that takes system alerts can be silenced unannounced.**
  A channel change that can narrow what it receives (turning it off,
  deleting it, pointing it elsewhere, throttling it, its `system` switch
  off, a higher `minSeverity`, fewer token types, ids or tags) raises a
  `channel_changed` system alert (high) to the channels that took system
  alerts before the change, the changed one included unless it was turned
  off, deleted or pointed elsewhere; so is a token tag change that moves a
  tag a live suppression or an enabled channel's filter names
  (`token_tags_changed`).

  Turning off, deleting or re-pointing the last
  channel that takes system alerts is told to nobody, and after that a
  suppression is announced to nobody: the API answers `announced: false`
  and the console says so to the person making it, and an announcement no
  channel took is not sent later.

  A new secret or another signing is not
  announced: deliveries then fail, which `channel_failing` reports.
  Revoking or hard-deleting tokens stops their detection and is audited
  (`token.status`, `token.delete`, `token.bulk`), not announced. Review
  those rows in the audit log.
- **One group save stops a sensor on every member.** A profile save that
  removes or disables a sensor (`sensors: []` included) does so on all
  the group's members at their next heartbeat, with no step-up asked of
  the session. It is audited with the counts removed, disabled and still
  enabled, and announced as `group_sensors_reduced` (high) to the channels
  that take system alerts, past the hourly limit; with no such channel it
  is told to nobody.

  The agents keep sending heartbeats, so
  `agent_silent` does not fire. A save that keeps a sensor running but
  narrows what it covers (a `file_watch` path moved, an `smb` share's
  files dropped) raises nothing. Keep at least two channels with `system`
  on, and review `agent_group.update` and `agent_group.member_remove`
  rows.
- **A source label is a hint, not attribution.** An agent named beside an
  address is one whose last heartbeat, within the last 7 days, came from
  it, as the API saw it (through `F0_TRUSTED_PROXIES`): hosts behind one
  NAT share an address, a host that moved leaves its old address
  unlabelled, and whoever holds an agent's key can heartbeat from anywhere
  and so put that agent's name beside their address.

  A known network's
  label is what an operator typed. Neither changes a severity or a route.
- **Every role reads tokens' owners and placements, known networks,
  suppressions and agents' last addresses.** A placement says where a
  decoy was planted: together they are a map of the deception, readable by
  a `viewer` key and by the MCP server's `list_tokens`. They are kept out
  of a token's generated files, the gateway's internal routes and every
  alert payload, not from readers of the console.
- **Key confirmation proves possession.** Within 5 minutes of a
  confirmation, a session reveals as before; a bearer key is never asked,
  so a stolen key reveals whatever its role may; and viewing the bootstrap
  enrollment token asks for no step-up (an agent it enrolls is new and
  holds no breadcrumb).
- **ATT&CK techniques and coverage are labels and estimates.** A hit's
  techniques come from its token type, an `ad_account` kind and the
  reporting sensor's kind, which the agent states; they never set a
  severity, a route or a suppression.

  The Coverage page counts what
  would raise an incident as configured and last reported (active
  tokens, a cloud token only once its key is armed, an `ad_account`
  token only through a `winlog` sensor that lists it; enabled sensors of
  active tokens that their agent has not reported `failed`; delivered
  deployments; planted breadcrumbs; nothing on an agent not seen for
  more than 24 hours, which it lists as stale), not what an attacker
  would find.

  It trusts the agent's reports: a sensor's state and an
  agent's heartbeat come from the agent, so a compromised agent that
  keeps beating can keep its host covered, and a host down for less than
  24 hours still shows covered. It matches an
  agent to a known network by the address its last heartbeat came from,
  as the API saw it: hosts behind a NAT are counted where their outside
  address lies, and an agent's key held elsewhere can move it.
- **`tag_tokens` is checked by the MCP server, not the API.** The check
  that keeps it from bringing a token under a suppression or out of a
  channel reads the suppressions and channels, then posts: a change made
  between the two is not seen (a new suppression is still announced as
  `suppression_changed`, and the tag change, when it moves a tag a live
  suppression or an enabled channel's filter names, as
  `token_tags_changed`), and
  a client that calls `POST /api/v1/tokens/bulk-tags` itself with the same
  key is not checked at all.

## Release verification gaps

The following scenarios were outside the end-to-end checks for this release. These include the release workflow with
the real signing secret; an installer run by an operator whose uid is not
1000, through `sudo docker`, with user-namespace remapping or rootless
Docker (user-namespace remapping is not supported as installed);
receiving email tokens on port 25, and importing a real TLS certificate
for the token domain; a fleet of thousands of agents.

For the honeypots:
`mstsc`; Windows Explorer or any other Windows SMB client (the Windows
query and information classes the share answers are written from the
specification, and `FSCTL_VALIDATE_NEGOTIATE_INFO` is covered by a unit
test only); a client that starts with Kerberos; any client other than
`xfreerdp3`, `smbclient` and OpenSSH; the agent's key store on Windows.

For the agent packages: real systemd (the container tests stub
`systemctl`), an arm64 install, the MSI on a Windows host other than CI's
runner, and the MSI a release publishes (CI installs another build of the
same source).
For host writes and breadcrumbs: the writer's Go test suite ran on an
isolated Windows machine as a test binary (140 passed, 1 skipped), with
no enrolled agent.

Not exercised: macOS (`/private` and APFS case
folding); an agent running as root writing into another account's home
(the `/home/<name>` and `/root` branches, and the change of owner to
that account); an agent not running as root; cloud-synced folders on
Windows (OneDrive's); a full disk; NTLMv1 with extended session security
from a real client; `net.exe` given a quoted password that starts with
`-` or `?`; `mstsc` opening a planted `.rdp` file (FreeRDP did).

For cloud decoys, nothing was applied to a live AWS account or Azure
tenant. `terraform validate` passed on both modules at their lowest
provider versions and the newest at the time (Terraform 1.17.3; aws
5.27.0 and 6.75.0, azuread 3.10.0, azurerm 5.16.0); the `azurerm` 4.11
floor was validated once, on 2026-12-12, at 4.11.0.

Validation checks no
query and nothing the provider checks at apply. The provider events the tests post are
written from the providers' documentation
(`packages/shared/test-vectors/cloud-events`), not captured.

The following remain unverified.

- **Provisioning** — Terraform plan and apply, Azure Resource Manager acceptance of the alert query and the Entra ID P1 or P2 license requirement for sign-in logs.
- **AWS** — Delivery of read-only or denied calls to EventBridge, retries, latency and events close to the 256 KiB limit. AWS GovCloud and China are unsupported.
- **Azure** — Ingestion and alert delays, late sign-in timestamps, multiple sign-ins in one alert, preservation of `CreatedDateTime` as a dimension and delivery of a `Resolved` notification.
- **File compatibility** — The end-to-end script uses a small reader. The AWS CLI, AWS SDKs and Azure SDKs have yet to read the planted files in these tests.

For Active Directory decoys there was no domain controller and no
domain. Neither script was run (no PowerShell was available): both were
read as text and reviewed, and their generation is tested. No Kerberos
event and no 4776 came from a real controller: the event fixtures were
written from, and checked against, Microsoft's documentation of each
event.

Run by hand on 2026-12-12 on an isolated Windows machine without a
domain, with test binaries and no enrolled agent: the subscription read
real 4624 records from the Security log, saved a bookmark and resumed
after it; the whole sensor reported a real logon of the test's own
account as `logon_succeeded`, and reported nothing for an absent account
while reading other events.

Not exercised: a cleared or wrapped Security
log under the strict bookmark; a restart of the event log service; the
sensor's cost and throughput on a real controller; the binding's
behaviour on an Event Log service restart and on a very large batch
(`RPC_S_INVALID_BOUND`) was not verified.

For organisation and triage: the incident group backfill was measured on
a developer machine with generated data, about 0.4 s for 50,000 incidents
and 4.4 s for 400,000, and survived a process killed in the middle of it;
it was not run on a production-size database.

Suppressions were exercised
with generated hits only, not against a real scanner.
For fleet policy: groups were exercised with up to five members, not with
a group of hundreds; approval with the agent's own tests on Linux and with
agents faked over HTTP, not on a Windows host.

The agent's partial restart and its held
values were exercised on Linux; on Windows the agent's packages were
compiled and vetted (`GOOS=windows`), not run.
For the agent packages: the deb and rpm were installed, upgraded, removed
and purged in Debian 12 and Rocky Linux 9 containers with no network, with
`systemctl` a stub that records its calls and a test console on the
container's loopback address; real systemd never ran them.

The arm64
packages were inspected, never installed. The MSI was installed, upgraded
and uninstalled on GitHub-hosted `windows-latest` runners only (a failed
enrollment rolled back, the launch condition, an enrollment against a test
console on the runner's loopback address, the service running with the
recovery actions the agent set, a property-less upgrade, the move from an
agent enrolled before), never on a real Windows host outside CI. There is
no apt or dnf repository.
