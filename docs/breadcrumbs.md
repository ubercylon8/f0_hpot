# Connect two hosts

## Trace the source

A breadcrumb placed on one host points to a sensor on another. A verified password match links the incident to the planting host. A username alone gives a weaker link.

```mermaid
flowchart TD
  A[Planting host] -->|Decoy points to| B[Sensor host]
  B -->|Report| API --> Attribution
```

## Plant a breadcrumb

A breadcrumb is a file planted on a host that leads to one of your
honeypots, with a user name and a password made for that breadcrumb
alone. When the credential is used against a honeypot, the incident names
the breadcrumb and the host it was planted on: the intruder was on that
host and read that file.

A cloud breadcrumb (an AWS credentials file, an
Azure service principal file) carries an armed cloud decoy's key instead,
and names no honeypot: when the key is used, the cloud reports it and the
incident names the breadcrumb and its host the same way.

**Plant** (operator or admin): open the drawer of the agent whose host
gets the file, and fill in **Breadcrumbs**:

- **Kind**, and the honeypot sensors it can lead to:

  | Kind | File | Targets |
  |---|---|---|
  | SSH client config (`ssh_config`) | An OpenSSH client configuration, with the user name, and the password in a comment | `ssh` |
  | RDP connection file (`rdp_file`) | An `.rdp` file naming the host and the user name; it carries no password | `rdp` |
  | Credentials note (`credentials_note`) | A text note with the host, the user name and the password | `ssh`, `rdp`, `smb`, `http_login` |
  | Script (`script`) | A shell script (Linux, macOS) or PowerShell script (Windows) that connects with the user name and the password | `ssh`, `rdp`, `smb` |
  | AWS credentials file (`aws_profile`) | An AWS `credentials` file with an armed AWS key decoy's key under a profile, and a `region` line | none: a cloud token |
  | Azure service principal file (`azure_profile`) | An armed Azure decoy's tenant id, client id and client secret, as `.env` lines or JSON (by the file's name, otherwise drawn) | none: a cloud token |

- **Target**: a honeypot sensor of any enrolled agent, of a kind the
  breadcrumb leads to. A script to an `smb` target needs a sensor that
  serves a share, and a Windows script one on port 445. A cloud breadcrumb
  takes a **Cloud token** instead: an active, armed cloud decoy whose key
  no other breadcrumb carries and no sensor serves as a decoy file (a key
  is planted in one place only; otherwise `409 cloud_token_in_use`).

  Its
  optional profile name (AWS) is drawn when empty and is never
  `default`, which the host's own AWS tools would use without being
  asked. A cloud breadcrumb is not sent to the agent while its token is
  paused or revoked.
- **Path**: suggested from the kind and the agent's platform, under the
  home of a user you name in place of `<user>` (for example
  `/home/<user>/notes/access.txt`, `C:\Users\<user>\Desktop\access.txt`);
  **another name** draws another file name. Any path the host path rules
  accept will do, and one already used by a breadcrumb, a sensor or a
  deployment of this agent is refused.
- **User name** (optional): drawn when empty; otherwise 3 to 32 of `a-z`,
  `0-9`, `.`, `_` and `-`. A target has each user name once. Choose a name
  that is no real account's: the API creates no account with it, and the
  file's credential is tried wherever the file points.
- **Target host** (optional): the host name or bracketed IPv6 address the
  file names; by default the target agent's host name. Set it when the
  planting host reaches the honeypot by another name or address, and only
  to a name or address of the honeypot: the API accepts any host name, and
  a file naming a real host sends its attempts there (possibly locking a
  real account out of it) and makes no incident. An `rdp` or `smb` target
  cannot be named by an IPv6 address.

The API generates the password; nobody types it. **plant breadcrumb**
stores it as pending, and the agent writes the file on its next
heartbeat. A refusal is shown next to the field it concerns. Planting
needs an agent that has reported a host-write record (one of an earlier
release, or one not heard from since it was enrolled, is refused as
`agent_too_old`: upgrade it, or wait for its first heartbeat), and is
refused while the agent's re-enrollment window is open.

**The list** shows each breadcrumb's kind, path, target, state and when
it was last touched (the newest incident on its token: a read, a change
or a deletion). In the drawer, the breadcrumbs not yet retired come
first; when an agent has more than the list holds, it says how many.

A read of the file is an incident on the
breadcrumb's own reference token, a `honeypot` token named
`<host> · breadcrumb <kind>`; while that token is paused or revoked, reads
are not recorded, and the list says so.

| State | Meaning |
|---|---|
| pending | Stored; the agent plants it on its next heartbeat |
| planted | The agent wrote the file and watches it |
| refused | The agent could not plant or keep the file (a file was already at the path, the file was changed, …); the error says why |
| removal requested | Retired; the agent removes the file on its next heartbeat |
| retired | The agent confirmed the file removed, or nothing was there |
| removal refused | The agent left the file in place (it changed, or it is not the agent's); the error says why |
| orphaned | The planting agent was deleted: the file stays on its host and no agent can remove it |
| abandoned | An operator gave up a removal that was refused (the file was left on the host) or never confirmed (it may still be there) |

**Reveal** (analyst or admin) shows the password in a dialog, and it is
gone when the dialog closes. A copied password stays on the clipboard:
closing the dialog says so, and the console does not clear it. Every
reveal is in the audit log (never the password), and reveals are limited
to 30 a minute together with the incident reveal.

**Retire** (operator or admin) asks the agent to remove the file: the
breadcrumb shows "removal requested" until the agent confirms. The agent
removes the file only if it created it and it is unchanged. When it
refuses, **abandon** gives up: the file stays on the host, and the path
and user name are free for another breadcrumb.

A removal requested and
never confirmed can be abandoned too, and its confirmation says when to:
"Do this only when the host is gone or its agent will never answer: an
agent that is merely slow removes the file on its next heartbeat, and its
answer is ignored once this is abandoned."

The file may then still be on
the host: remove it there by hand if it is. Retired, orphaned and
abandoned breadcrumbs keep attributing: a credential used later still
names them.

**What an incident shows.** When a breadcrumb's password is used against
any honeypot (an SSH login, or an NTLM response over SMB or RDP that the
password computes), the incident is **critical** and the link is
*confirmed*. When a cloud breadcrumb's key is used, the incident is on the
cloud token, **critical**, and its link to the breadcrumb is *confirmed*
too, whatever state the breadcrumb is in.

A user name alone (an `.rdp` breadcrumb, a wrong password,
the `http_login` honeypot, which does not capture the password) makes a
*likely* link on the honeypot the breadcrumb names, and leaves the
severity as the sensor set it.

In the Incidents list a linked incident carries a mark, "breadcrumb:
confirmed" or "breadcrumb: likely". Its detail says the link in the words
the alerts use, followed by **show this breadcrumb**, which opens its row
on the Breadcrumbs page:

- confirmed: `Credential from breadcrumb <kind> <id> planted on <host>
  (<agent id>): the password matched` (`the password matched (NTLM
  response)` for SMB and RDP);
- confirmed, a cloud key: `Key from breadcrumb <kind> <id> planted on
  <host> (<agent id>): the cloud key was used (AWS)` (or `(Azure)`);
- likely: `The user name of breadcrumb <kind> <id> (planted on <host>,
  <agent id>) was tried: ` and then what the password check found:
  - `the password did not match the planted one`: a captured password or
    NTLM response was compared with the breadcrumb's and did not match;
  - `no password was captured to check`: the event carried none;
  - `the password could not be checked against the planted one (treat as
    possibly the planted credential)`: one was captured but could not be
    compared (it did not parse, or the breadcrumb's stored password cannot
    be used). Treat it as the planted credential until you know otherwise.

Notes follow when they apply: the credential was used on another honeypot
than the breadcrumb's target, the breadcrumb is no longer `planted` (it
still attributes when retired, orphaned or abandoned), or, for a likely
link, more than one breadcrumb had that user name on the target.

The same
link is the `breadcrumb` object of the API's incident
(`GET /api/v1/incidents` and `/incidents/:id`) and of
`get_incident_detail`, and is in every alert
([`docs/ALERTING.md`](payload.md)).

## After a critical incident

**What it proves.** A *confirmed* password link means a honeypot received the
breadcrumb's password, typed over SSH or as an NTLM response it computes.
The API generated that password for this breadcrumb alone; outside the
console (and whoever revealed it), it exists only in the file on the
planting host.

So someone, or something, read that file on that host and
used what was in it: treat the planting host, and the account the file
sat in (its home directory, its owner), as compromised. The honeypot
took the login and ran nothing: the SSH honeypot accepts any password
into an emulated shell, whose commands are in the incidents it reports;
the SMB honeypot refuses the logon or, with a share, serves its read-only
decoy files; the RDP honeypot ends the logon. None of them gives access to
anything real.

**What to do.**

- Start incident response on the planting host (the incident names it:
  `planted on <host> (<agent id>)`). The incident's source address is
  where the attempt reached the honeypot from, which may be another host
  than the planting one.
- Keep the breadcrumb while you investigate: retiring it removes the file
  from the host, and with it the file's access times. Its other incidents
  (a read, a change, a deletion) are on its own token.
- Reveal the password only if you need it (to search logs for it, say):
  every reveal is in the audit log.
- Afterwards, retire it and plant a new one with a new user name.

**A *likely* link** means only that the breadcrumb's user name was tried
on the honeypot it names; nothing proves the password came from the file.

It is a lead for the investigation, not proof. What the password check
found says how far to take it: `the password did not match the planted
one` (someone tried that name with another password), `no password was
captured to check` (the honeypot captured no password: `http_login`, or
an `.rdp` breadcrumb, which carries none), or `the password could not be
checked against the planted one (treat as possibly the planted
credential)`: handle that one as a confirmed link until you know
otherwise.
