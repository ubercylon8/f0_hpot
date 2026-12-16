# Place honeypots

In **Agents**, open an agent and choose **edit sensors → Guide me through a honeypot**. Select a service, review its TCP port and choose **Add to draft**. The editor checks for conflicts with configured sensors. Verify that the port is available on the host before choosing **save & deploy**. The agent receives the configuration on a heartbeat.

| Sensor | Port | What it captures |
|---|---|---|
| ssh | 2222 | usernames, passwords (to the credential vault), public keys offered (refused), each command typed in an emulated shell that runs nothing, passwords given to `sudo` and the like (to the vault), refused forwarding |
| http_login | 8081 | login POST creds (user + pass length) |
| smb | 445 | negotiate probes, **NTLM user/domain/hash** (hashcat format, to the credential vault); with a `share`, a guest's listing and reads of the decoy files and every refused write |
| rdp | 3389 | each connection request (`cookie_user`, the protocols offered), and the **NTLM user/domain/hash** of a CredSSP (NLA) logon (to the credential vault); exercised with FreeRDP, not `mstsc`. See `docs/AGENT-GUIDE.md`, "The `rdp` sensor" |
| planted_credential | — | bait file reads, changes of its metadata (`bait_file_metadata_changed`, medium), tampering, deletion |
| file_watch | — | access/modification of real sensitive files |
| winlog | — | on a domain controller (Windows agents only): the Security log events that name an `ad_account` decoy, ticket requests (Kerberoasting, AS-REP roasting), failed and successful logons, NTLM validations. Lists its tokens; one per agent. See [The `winlog` sensor](winlog.md) |

Deployment tips:

- Put agents on juicy subnets (DC-adjacent, user VLANs, DMZ), and a
  `winlog` sensor on every domain controller that watches a decoy account:
  each controller logs only the requests it handled, and only when its
  audit policy says so ([The `winlog` sensor](winlog.md))
- Name sensors' tokens clearly (`memo: "DC-adjacent SMB"` etc.)
- For `file_watch`, good targets: `/etc/shadow`, browser cookie stores,
  KeePass databases
- For `planted_credential`, use believable names: `passwords.txt`,
  `.env.prod`, `servicenow_creds.txt` — content ships with plausible defaults
- An agent never writes over a file it did not create: a planted file or a
  deployment at a path that already holds another file is refused and
  that file is left as it is. Files are written `0600`, and a missing
  directory is made only inside a home directory.

  The deployment form
  starts with no directory; type one. An agent with no host-write record
  (an earlier release, or one not heard from since it was enrolled) is
  refused deployments and new or changed planted files (`agent_too_old`)
  until a heartbeat carries one: an earlier release could overwrite files
  or make directories anywhere.

  See [Files the agent writes](host-files.md), for each refusal and what to do about it.
