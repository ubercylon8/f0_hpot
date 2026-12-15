# SSH

**Banner.** `banner` is the identification line the sensor sends; the
default is `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`, the line Ubuntu
24.04's OpenSSH package sends (the shell's `ssh -V` names the same
release). A value without the `SSH-2.0-` prefix
gets it, and the prefix is never sent twice.

The console refuses a
`banner` that is not 1 to 200 printable ASCII characters. The agent checks
it again: a value that holds a control character or a byte outside
US-ASCII, is longer than 200 bytes or is empty is not one the console
takes, so the default is sent instead and the agent's log says why. A banner that names another OpenSSH version
still gets OpenSSH 9.6's algorithm lists.

**Host keys.** The sensor has three host keys, as a stock OpenSSH server
has: RSA-3072, ECDSA P-256 and Ed25519. It offers them in OpenSSH's order
(`rsa-sha2-512`, `rsa-sha2-256`, `ecdsa-sha2-nistp256`, `ssh-ed25519`) and
never signs with `ssh-rsa`. Each key is made at the sensor's first start
and kept in the agent's [key store](keystore.md), so a
client sees the same keys after a restart.

When the key store cannot be
read or written, the sensor runs on keys held in memory until the agent
restarts, and logs that once. The key exchange, cipher and MAC lists are
OpenSSH 9.6's, without the algorithms the SSH library does not implement
([`docs/SECURITY-OVERVIEW.md`](limits.md)).

**Authentication.** Any password for any user is accepted and reported as
`credential_attempt`; the password goes to the console's credential vault,
and the agent's log records its length only. Every public key a client
offers is refused and reported as `publickey_attempt`, with the key's type
and SHA-256 fingerprint; the key itself is not reported. A connection ends
at its sixth failed authentication attempt, as with OpenSSH's
`MaxAuthTries`.

**The shell.** An accepted session gets an emulated shell of an Ubuntu
24.04 server. On a terminal it shows a login banner and the prompt
`<user>@<host>:<dir>$ ` (`#` for `root`); without one it shows neither and
echoes nothing. `<user>` is the login name (one that is not a valid Linux
user name shows as `admin`).

`<host>` is the first label of `hostname`, in
lower case, or `ubuntu` when that is not a valid host name label. The home
directory is `/root` for `root` and `/home/<user>` for anyone else, and it
holds the sensor's [decoy files](decoys.md). An `exec` request
(`ssh host 'cmd'`) gets the same answers as the shell.

- The line is parsed as bash parses it: `;`, `&&`, `||`, pipes, groups,
  redirections, quotes, variables, aliases, here-documents and
  here-strings, command substitution one level deep and integer
  arithmetic (`$((…))`).
- These commands are answered: the common bash builtins (`cd`, `pwd`,
  `echo`, `printf`, `export`, `unset`, `alias`, `type`, `which`,
  `history`, `test`, `read`, `set`, `declare`, `exit`, `logout` and
  others); `whoami`, `id`, `hostname`, `uname`, `ps`, `w`, `who`, `last`,
  `env`, `date`, `uptime`, `nproc`, `free`, `df`, `ip`, `mount`,
  `findmnt`, `dmesg`, `sleep`; `ls`, `cat`, `grep`, `egrep`, `fgrep`,
  `head`, `tail`, `wc`, `cut`, `sort`, `uniq`, `awk`, `tee`, `base64`,
  `xargs` over a read-only tree held in memory, which includes the
  persona's files under `/etc` and `/proc`; `crontab`, `apt`, `apt-get`,
  `dpkg`, `python3`, `perl`, `sh`, `bash`, `dash`.
- `sudo`, `su`, `passwd` and `chpasswd` take passwords as the real tools
  do, report each as `sudo_password` (to the credential vault), and accept
  none: nothing changes.
- `wget`, `curl`, `nc`, `ssh` and `scp` fail as on a host without a way
  out: the connection is refused, or the name does not resolve. Nothing
  is looked up and nothing is dialled. `ssh -V` prints the version of
  Ubuntu 24.04's client.
- `ls` on a terminal quotes a name as GNU `ls` does (`'Q3 budget.xlsx'`);
  written to a pipe it lists one name a line, unquoted.
- Every write (`touch`, `mkdir`, `rm`, `mv`, `cp`, `chmod`, `chown`, a
  redirection into a file) fails with `Read-only file system`, and
  `mount` shows `/` mounted read-only. `python3` and `perl` run nothing:
  they print their version when asked for it, and otherwise nothing.
- Any other command answers `<name>: command not found`.
- On a terminal the line can be edited as in bash's readline for the
  common keys: Left, Right, Home, End, Backspace, Delete, Ctrl-A, -E, -B,
  -F, -U, -K, -W, -L, Up and Down over the session's last 128 lines, and
  Tab, which completes a word that has one candidate and lists up to 64 at
  a second Tab.

  A completed name is quoted as bash quotes it (a backslash
  before a space and the other characters bash escapes), and a word with
  an escaped space is one word.

**Reports.** Each command is reported as one `command` incident: a line
`whoami; ls` gives two. Before a text is reported, each control
character, Unicode format character and byte that is not part of a UTF-8
character becomes one `?`, so a report is never longer than its text and
a line (at most 512 bytes) is never cut.

Two texts can still be longer
than 512 bytes and are then cut, with `truncated: true`: a command with
the body of its here-document after it, and a line of a script piped to a
shell that was assembled from several writes. The lines of a script fed
to `sh`, `bash` or `dash` on standard input are reported as commands, each
with `via` naming the shell.

When a command's report was cut, every
command run inside it (by `bash -c`, `sh -c` or `dash -c`, in a command
substitution or in a group) is also reported on its own, with `via` set to
`bash`, `sh`, `dash`, `substitution` or `group`; the rest of the cut text
(arguments, a here-document body no shell runs) is not reported.

A
command that connects somewhere (`wget`, `curl`, `nc`, `ssh`, `scp`, a
redirection to `/dev/tcp` or `/dev/udp`) carries `targets`: the
addresses as expanded, each cut to 256 bytes, and `target_hosts`: the
host and port each names (`host:port`, at most 256 bytes), so a host past
the cut of its target is still reported (a host name of the full 253
bytes with a port loses its last bytes to that 256).

A command acts on at most 8
targets: a ninth is not fetched or connected to, and the command goes on
as if it had failed. A decoy file a command reads (`cat`, `head`, `grep`
and the other commands that read a file, or a redirection `< file`) is
reported as `file_read`, once a session for each file, before the file
is shown.

A session sends at most 64 reports, `command`, `file_read` and
`sudo_password` together. At the cap it sends one `session_truncated`
(`reason: "reports"`) and the connection is dropped: the command that
would have been the 65th is not acted on, and a file whose `file_read`
would have been the 65th is not shown, so nothing the shell answers goes
unreported.

**Passwords.** A password given to `sudo`, `su`, `passwd` or `chpasswd`
is reported as `sudo_password` (at most 512 bytes; at most 9 such reports
a session). A password a command hands to `sudo -S`, `passwd` or
`chpasswd` through a pipe, a here-string or a here-document is replaced
by `********` in that command's report and its `targets`, which then
carry `masked: true`, and the values masked travel in the same
`command` event's `password` field: one per line, each at most 512 bytes,
at most 4 KiB in all, with `passwords_left_out` counting those that did
not fit.

The console moves `password` to the credential vault, so the
`command` incident keeps only its length. A password a command delivered
past the ninth is therefore still captured, in that command's event; one
typed at a prompt past the ninth is not. The line's other
commands and later lines are reported as typed, and so is any other
command text: a password typed as an argument (`mysql -pX`) is in the
incident as evidence, not in the vault.

**Limits.**

- A line is at most 512 bytes; one line runs at most 16 commands; an
  `exec` request is cut to 64 KiB and 256 lines.
- A session writes at most 256 KiB to the client, then reports
  `session_truncated` (`reason: "output"`) and ends with status 1.
- A session may pass at most 32 MiB through its pipes and substitutions
  and run at most 4 096 lines; past either it reports
  `session_truncated` (`reason: "work"`) and the connection is closed.
- The pauses a session's commands make (`sudo` after a wrong password,
  `sleep`, a name that does not resolve) add up to at most 30 seconds;
  after that they take no time.
- A sensor runs at most a quarter of the host's processors' worth of shell
  lines at once (at least one); the others wait.
- The agent runs its Go code on at most half the host's processors, but
  on at least two unless the Go runtime's own default is lower (a
  one-processor host, or a container's processor limit), which it never
  raises; so on a two-processor host it can use both.

  It logs the number
  at start. Under attack it can use that much; this does not bound
  its memory. Set `GOMAXPROCS` lower in the agent's environment to give it
  less; when `GOMAXPROCS` is set, the agent leaves it as it is.
- A connection holds at most 10 sessions at once, as with OpenSSH's
  `MaxSessions`, and a sensor at most 128 across its connections; one more
  is refused (past a sensor's, as a server out of resources refuses it)
  and reported once a connection as `forward_refused` with
  `kind: "session"`.

  Input a session
  has not read is kept up to 64 KiB; the rest is dropped.
- Each connection gets 30 seconds idle and 300 seconds in total.

**Refused and reported** (`forward_refused`): a `direct-tcpip` or any other
channel that is not a session, `tcpip-forward`, `cancel-tcpip-forward`,
`streamlocal-forward@openssh.com`, agent forwarding, X11 forwarding, every
subsystem (`sftp` included) and a session over the connection's 10 or the
sensor's 128. Each is refused as an
OpenSSH server that does not allow it refuses it. A connection reports at
most 16 refusals; the rest are refused unreported.
