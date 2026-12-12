# Coverage: honeypots that hold a real client, breadcrumbs, cloud decoys that detect use, Active Directory decoys

Date: 2026-12-11. Status: approved by the maintainer's standing instruction
(phases 2 to 5 run on the author's rulings). Phase 3 of the roadmap.

## 1. Why

f0_hpot's promise is that an intruder who touches a decoy is seen. A survey
of `master` found four places where that promise does not hold today:

1. **The honeypots do not hold a real client.** The RDP sensor reads the
   wrong byte of the connection request, so a standards-conformant client is
   never reported. The SSH sensor ends the session after one line, gets a
   new host key at every start, and records only passwords. The SMB sensor
   captures an NTLM hash and then refuses: there is nothing to browse.
2. **Nothing leads an intruder to a decoy.** A planted file's default
   content points at nothing, and a credential captured by a honeypot cannot
   be traced back to where the intruder found it.
3. **The cloud decoys cannot detect use.** The AWS and Azure tokens are
   made-up key text; the readme's steps cannot be followed (the cloud
   assigns key ids and app ids), and the gateway drops the body of the
   event that would say who used the key.
4. **There is nothing for Active Directory**, where most intrusions in an
   enterprise network become visible (Kerberoasting, AS-REP roasting,
   password spraying, enumeration of accounts).

## 2. Goals

- A real client (`xfreerdp`, `mstsc`, `smbclient`, OpenSSH) completes
  enough of each protocol against a honeypot to be reported with what it
  sent, and an intruder who logs in sees something worth exploring.
- A breadcrumb planted on an endpoint carries a credential that exists
  nowhere else; when a honeypot captures that credential the incident names
  the breadcrumb and the host it was planted on.
- An AWS or Azure decoy is a real, powerless identity in the operator's
  account; its use is reported with the caller's address, the action and
  the time, and a request that does not come from the cloud's event
  pipeline cannot forge that report.
- A decoy account in Active Directory is watched on the domain
  controllers; a Kerberos ticket request, a failed logon or a successful
  logon naming it is reported with the source address.

## 3. Non-goals

- No high-interaction honeypot: no real shell, no real file system, no
  code an intruder supplies is ever run. Every answer is canned or
  rendered from configuration.
- The product never holds cloud administrator credentials or domain
  administrator rights. It generates what the operator applies
  (Terraform, a PowerShell script) and watches the result.
- Breadcrumbs never modify a file that exists (no editing of shell
  history, SSH configuration, browser stores or the registry).
- No new outbound connection from the API to an endpoint or to a cloud.
- Fleet-scale performance, console layout below 500 px, and the items the
  previous phase assigned to phases 4 and 5.

## 4. Anti-goals

- A decoy that can be used as a stepping stone (an SSH honeypot that
  forwards, an SMB share that accepts writes and serves them back, a
  cloud identity with any permission).
- A breadcrumb or decoy that an attacker who reads it can recognise as
  f0_hpot (a product name, a fixed string, a default that never varies).
- A console that can write over a file on a host. A compromised console
  must not gain more power over endpoints than it has today; this phase
  reduces that power (section 6.4).

## 5. Approaches considered

**A. Emulate more, in the agent (chosen).** Extend the Go sensors with
bounded protocol state machines and canned content. Keeps one binary, the
existing limits and panic guards, the fuzz targets, and the rule that a
sensor runs nothing. Cost: each protocol level is hand-written and needs
real-client tests.

**B. Wrap existing honeypots (Cowrie, Dionaea, OpenCanary) in containers
managed by the agent.** Deeper interaction for free. Rejected: the agent
would have to run a container runtime and third-party Python as root on
endpoints, the trust model and the five-platform single binary would go,
and none of the evidence would pass through the spool, the vault or the
size caps.

**C. Proxy to a central high-interaction honeynet.** Rejected: it makes
every endpoint a tunnel into another network and needs infrastructure a
self-hosted single-tenant product should not require.

For cloud and directory decoys: **generate what the operator applies and
ingest the platform's own audit events (chosen)**, against holding
administrator credentials and creating resources from the API (rejected:
the API would become the most valuable target in the deployment).

## 6. Design

The phase is delivered as four pull requests in this order, each with its
own plan, review and merge: 6.1 honeypots, 6.2 breadcrumbs, 6.3 cloud
decoys, 6.4 hardening of host writes ships with 6.2, 6.5 Active Directory.

### 6.1 Honeypots that hold a real client

**RDP.**
- Parse the X.224 Connection Request as the standard gives it: TPKT
  header, length indicator, CR code `0xE0` in the high nibble of the next
  byte, then the variable part: an optional routing token or
  `Cookie: mstshash=<name>\r\n`, then an optional `RDP_NEG_REQ` (type
  `0x01`, flags, length `0x0008`, requested protocols as a little-endian
  32-bit value). The cookie name is reported as `cookie_user` (capped).
- Answer with `RDP_NEG_RSP` selecting CredSSP (hybrid) when the client
  offers it, TLS when it offers only TLS, and a `RDP_NEG_FAILURE`
  (`SSL_REQUIRED_BY_SERVER`) to a client that offers neither, after
  reporting it.
- The TLS certificate is generated once per sensor and kept in the
  agent's state directory (same key across restarts), with a subject taken
  from the persona's host name.
- After CredSSP the NTLM exchange is captured as today (`hashcat` line).
- The old non-conformant layout is no longer accepted; tests and
  `agent/scripts/rdp_credssp_test.py` use the standard layout. A fuzz
  target feeds the CredSSP handler past the TLS layer (in-memory pipe).
- Real-client test: `xfreerdp3` against the sensor in a test that is
  skipped when the binary is absent; a byte fixture captured from that run
  is committed so CI exercises the same bytes.

**SMB.**
- SMB1 legacy session setup reads the account and domain from their real
  offsets.
- SMB2: negotiate up to dialect 2.1 (no signing required, no encryption).
  After the NTLM exchange is captured, the session is **accepted** as a
  guest session when the sensor has a share configured (today: always
  refused). Supported after that, each bounded and read-only:
  `TREE_CONNECT` (to `IPC$` and to the configured share name),
  `CREATE` (open for read of the share root or a configured file),
  `QUERY_DIRECTORY` (lists the configured files), `QUERY_INFO` (the
  minimum a client needs), `READ`, `CLOSE`, `TREE_DISCONNECT`, `LOGOFF`.
  Every write, rename, delete, IOCTL other than the validation a client
  requires, named pipe open and lock is refused with
  `STATUS_ACCESS_DENIED` and reported.
- Share content is configuration: up to 16 files, each a name, a size and
  either inline text (at most 8 KiB) or a reference to a token artifact
  the API resolves when it sends the sensor its configuration (so a
  `word_doc` or `aws_keys` token can sit on the share). Reported events:
  `share_listed` (medium), `file_read` with the file name (high).
- Real-client test with `smbclient` (skipped when absent), plus a
  committed byte fixture and a fuzz target for the new commands.

**SSH.**
- The host key is generated once per sensor and kept in the state
  directory.
- Public-key attempts are reported (key type and SHA-256 fingerprint,
  never accepted). Password attempts are accepted as today.
- An accepted session gets an **emulated shell**: a prompt built from the
  persona (user, host), a fixed set of commands answered from
  configuration and persona (`whoami`, `id`, `hostname`, `uname`, `pwd`,
  `ls`, `cat`, `cd`, `ps`, `w`, `env`, `history`, `exit`/`logout`, and
  `sudo`, which asks for a password and reports it), a small read-only
  file tree from configuration (same file model as the SMB share, shared
  code), and `command not found` for the rest. Nothing is executed.
  `exec` requests get the same answers. Each command line is reported
  (`command`, capped at 512 bytes, at most 64 per session, then one
  `session_truncated`); port forwarding, agent forwarding, subsystems
  (`sftp`) and X11 are refused and reported.
- Limits: the existing connection cap, idle and total timeouts; output
  per session capped at 256 KiB.

**Carry-overs from the previous phase, in this pull request:** the agent
stops re-sending a sensor-state report the API refused with 400 (it logs
once and reports again only when the states change); the API validates
`banner` (printable ASCII, at most 200); `TestStartAllReleasesPortsBeforeRestart`
passes under `-count=2`; the console's sensor form keeps configuration
keys it does not show; a deployment of a cloud token sends the
credentials file, not the readme.

### 6.2 Breadcrumbs

A breadcrumb is a file planted on an enrolled endpoint that advertises a
decoy and carries a credential created for that breadcrumb alone.

- **Model.** A table `breadcrumbs`: id, agent (the host it is planted
  on), kind, path, target (a honeypot sensor of any agent, by sensor id),
  the username, an HMAC of the password under a key derived from the
  master key (or a random key stored in `pipeline_state` in plaintext
  mode), state, timestamps. The password itself is stored sealed so the
  file can be re-rendered.
- **Kinds** (each a template rendered by the API, never by the console):
  `ssh_config` (a `Host` block and a note file naming the decoy host and
  user), `rdp_file` (a `.rdp` file for the decoy with the username),
  `credentials_note` (a text or `.kdbx`-looking note: host, user,
  password), `aws_profile` and `azure_profile` (the credentials file of
  a cloud decoy token, section 6.3), `script` (a shell or PowerShell
  script with the credential inline, as an administrator's leftover).
  Wording varies per breadcrumb from small word lists so that two
  breadcrumbs do not share a fixed string.
- **Planting.** The breadcrumb is delivered to the agent as a sensor of
  the existing `planted_credential` kind with the rendered content, so
  planting, access polling and the `bait_file_touched` report reuse what
  exists. The agent creates the file only if nothing is at the path.
- **Attribution.** At ingest, after the vault split, the API computes the
  HMAC of each captured password and looks it up in `breadcrumbs`
  (also the username for an NTLM capture, where only a hash is captured:
  username match plus target match gives a weaker `likely` link). A match
  sets `breadcrumb` on the incident: `{id, kind, plantedOn: {agentId,
  hostname}, match: "password" | "username"}`, raises severity to
  critical for a password match, and the alert text says where the
  credential was planted. A new alert kind is not needed.
- **Console.** A Breadcrumbs section on the agent drawer: plant (kind,
  path with a suggested default per platform and kind, target sensor),
  list with state and last access, retire (the agent deletes the file if
  it still matches what was planted). Incident detail shows the link.
- **MCP.** `list_breadcrumbs` (read) only.

### 6.3 Cloud decoys that detect use

- **AWS.** The `aws_keys` token becomes two steps. `generate()` produces
  a Terraform module: an IAM user with an inline deny-all policy and one
  access key; a CloudTrail trail is assumed (documented), an EventBridge
  rule matching events whose `userIdentity.accessKeyId` is the decoy's,
  and an API destination that POSTs the event to
  `https://<gateway>/<id>/aws` with a per-token secret in a header. The
  operator applies it and pastes back the access key id and secret; the
  token then renders the `credentials` file (sealed at rest). A token
  whose key has not been pasted back shows "not armed".
- **Azure.** `azure_config` likewise: a Terraform module for an app
  registration with a client secret and no role assignment, a diagnostic
  setting sending Entra sign-in logs (service principal sign-ins) to a
  Log Analytics workspace, and a scheduled query alert whose action group
  calls the gateway URL with the per-token secret.
- **Gateway.** For the cloud paths only, the gateway reads a JSON body up
  to 64 KiB (the general rule of no body stays), extracts a fixed list of
  fields into capped strings (AWS: `eventName`, `eventSource`,
  `sourceIPAddress`, `userAgent`, `awsRegion`, `eventTime`, `errorCode`,
  `userIdentity.accessKeyId`; Azure: `appId`, `ipAddress`, `resultType`,
  `resourceDisplayName`, `createdDateTime`, and the common alert schema's
  envelope), and forwards them in `detail.cloud` with the presented
  secret. It keeps nothing else of the body.
- **API.** `matchTrigger` compares the presented secret with the token's
  (constant time). With the right secret the incident is `key_used`
  (critical) and its source address is the caller's address from the
  cloud event, not the forwarder's. Without it the event is a `probe`
  (low): someone found the URL. The secret never appears in an incident,
  alert or log (it joins the captured-field list's handling at ingest).
- **Tests** use event bodies taken from the providers' public
  documentation; nothing is exercised against a live account, and the
  pull request says so.

### 6.4 Host writes: less power for the console

Found by the survey: a console deployment writes a file as root or
SYSTEM, creating directories and **overwriting** whatever is at the path,
and no document mentions it.

- The agent keeps a manifest in its state directory of every file it
  created (path, SHA-256, created time). A deployment or planted file is
  written only if the path does not exist, or exists and matches the
  manifest (the agent's own earlier write). Otherwise it is refused and
  reported; nothing is overwritten.
- Paths must be absolute, at most 400 characters, without `..` segments,
  and not under a small deny-list per platform (system binaries and
  configuration: `/etc`, `/bin`, `/sbin`, `/usr`, `/boot`, `/lib*`,
  `/proc`, `/sys`, `/dev`, the agent's own directories;
  `C:\Windows`, `C:\Program Files*`; `/System`, `/Library` on macOS),
  checked by the API when the request is made and again by the agent
  after resolving symbolic links in the parent directory.
- Files are created with mode 0600 (owner: the directory's owner when the
  agent runs as root, so that a file in a user's home looks like theirs)
  and parent directories are not created outside a home directory.
- `docs/SECURITY-OVERVIEW.md` states what the console can make an agent
  write, and that it can run nothing.

### 6.5 Active Directory decoys

- **Token type `ad_account`.** Configuration: the decoy's
  `sAMAccountName`, a kind (`kerberoast`: a user with a service principal
  name and a long random password; `asrep`: a user that does not require
  pre-authentication; `admin_lookalike`: a disabled-for-logon user whose
  name and description suggest privilege; `computer`: a computer account
  with a DNS name that resolves to a honeypot). `generate()` produces a
  PowerShell script (ActiveDirectory module) that creates the object with
  those properties and a random password it does not print, and one that
  removes it. The operator reads and runs it; f0_hpot never authenticates
  to the domain.
- **Sensor kind `winlog`** (Windows only; on other platforms it reports
  `unsupported` and stays stopped). It subscribes to the Security event
  log through the Windows Event Log API with a query for the configured
  account names and these events: 4768 (TGT requested: with
  pre-authentication type 0 it is an AS-REP roast), 4769 (service ticket
  requested: for the decoy's SPN it is a Kerberoast; the ticket
  encryption type is reported), 4771 and 4625 (failed pre-authentication
  and failed logon: spraying), 4624 (a successful logon as a decoy:
  critical), 4662 and 5136 are out of scope. Reported fields: event id,
  record id, time, account, source address and port, workstation name,
  encryption type, failure code. A bookmark is kept in the state
  directory so a restart neither repeats nor loses events; at most 20
  events a second are reported and the rest are counted in one summary.
- The agent that runs `winlog` is installed on domain controllers by the
  operator; the sensor needs only the right to read the Security log,
  which the service account (SYSTEM) has.
- **Console.** The `ad_account` token's page shows the scripts and which
  agents watch for it; the sensor form takes the account names (or "all
  `ad_account` tokens bound to this agent").
- **Tests.** Event parsing is tested on every platform from XML fixtures
  of each event id (taken from Microsoft's documentation of the events).
  The subscription itself can only run on Windows: it is cross-compiled
  in CI and exercised by hand on a Windows machine without a domain
  (events 4624/4625 for a local decoy account), in a test binary, not an
  enrolled agent. It is **not** exercised on a domain controller; the pull
  request says so.

## 7. Constraints

- Every new listener path keeps the connection cap, read limits,
  deadlines and panic guard; every new parser gets a fuzz target that
  runs in CI. No sensor runs a child process or opens an outbound
  connection.
- Shared shapes live in `packages/shared`; the sensor kind list is the
  shared one. Configuration is delivered through `agent_sensors`.
- New secrets (breadcrumb passwords, cloud decoy secrets and keys, the
  RDP and SSH host keys on the agent) are sealed at rest in the API and
  written 0600 in the agent's state directory.
- A sensor's configuration stays within the 1 MiB request limit and the
  64-sensor cap; share and shell content is bounded as stated.
- Apache-2.0 headers on new files; no real domain, host name or address
  in code, tests or documents.

## 8. Acceptance

1. `xfreerdp3 /v:127.0.0.1:<port> /u:alice /p:x` produces an incident
   with `cookie_user` or the NTLM user `alice` and a `hashcat` capture.
2. `smbclient //127.0.0.1/<share> -p <port> -U alice%x -c 'ls; get <file>'`
   lists the configured files and fetches one; incidents `share_listed`
   and `file_read` name them; a `put` is refused and reported.
3. `ssh -p <port> root@127.0.0.1` twice shows the same host key; a
   session that runs `whoami; ls; cat <file>; sudo -l` is reported command
   by command and nothing is executed on the host.
4. A breadcrumb planted on host A for a honeypot on host B, then the
   credential used against B: the incident is critical and names the
   breadcrumb and host A; the alert says so.
5. An AWS event body with the right secret produces a critical
   `key_used` incident whose source address is the event's; the same body
   without the secret produces a low `probe`; a 65 KiB body is refused.
6. A deployment to a path that holds a file the agent did not create is
   refused and reported; the file is unchanged.
7. Fixtures of events 4768 (pre-authentication type 0), 4769 (RC4) and
   4624 for a decoy account produce the three reports with the documented
   fields; an event for another account produces none.
8. `docs/SECURITY-OVERVIEW.md`, `docs/AGENT-GUIDE.md`,
   `docs/TOKEN-TYPES.md` and `CHANGELOG.md` say what each of these does,
   what it does not, and what was not exercised against a real domain or
   cloud account.

## 9. Design calls made without the maintainer

1. Four pull requests, not one: each is reviewable on its own and the
   later ones depend only on merged code.
2. Emulation in the agent over wrapping third-party honeypots (section 5).
3. SMB sessions are accepted as guest once a share is configured: an
   intruder who is refused learns nothing more; one who is admitted
   reveals what they look for. The share is read-only and serves only
   configured content.
4. The old RDP layout is dropped, not kept alongside the standard one.
5. Breadcrumbs only create files; they never edit an existing one.
6. Host writes become create-only with a manifest and a path deny-list:
   a change of behaviour for deployments that overwrote a file.
7. Cloud decoys require the operator to apply Terraform and paste the
   key back; the product creates nothing in a cloud account.
8. The gateway reads a request body for the two cloud paths only.
9. Active Directory: a generated script the operator runs, and an event
   log sensor on domain controllers; no LDAP bind from the product.
10. `winlog` ships without having run on a domain controller.
