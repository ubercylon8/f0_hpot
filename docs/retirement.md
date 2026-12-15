# Retirement

See limitation 2 above for the mechanism and the deliberate reasoning
behind it, and [Trigger spool](spool.md) for what happens to
undelivered triggers. In short: retiring stops sensors and idles the process; it is
never a substitute for `--uninstall` run on the host itself.

Retiring an agent removes none of the files it wrote. Its breadcrumbs
become `orphaned`: their files stay on the host, no agent can remove them,
and the console says how many, in the confirmation before and, after
the agent is retired, in its message (`agent retired; <n> breadcrumb
file(s) left on its host: see Breadcrumbs`); the Breadcrumbs page ("files left on hosts") and
`GET /api/v1/breadcrumbs?state=orphaned,abandoned` list their paths.

Retire the breadcrumbs first and wait until they show `retired` (the
agent removes each file at its next heartbeat; one still `retiring` when
the agent is deleted becomes `orphaned`), or delete the files on the
host; `host-writes.json` in the state directory lists every file the
agent wrote.

**Uninstalling leaves the state directory and the planted files.**
`--uninstall` removes the systemd unit, the launchd agent or the Windows
service, and no code of the agent removes its state directory:
`/root/.f0-deception/` for the shipped systemd unit (`~/.f0-deception/`
of the account running it on Linux and macOS), `%PROGRAMDATA%\f0-deception\`
on Windows.

It keeps the agent's key and enrollment (`agent.yaml`), the
key store (`keys/`, with `host-writes.json` and the honeypots' host keys),
and any spool file not yet sent, which holds usernames and commands typed
in clear, and, from an agent of an earlier release not yet upgraded, a
captured password ([Trigger spool](spool.md)).

They stay on the host until you
delete the directory by hand after uninstalling. Neither does
uninstalling remove a file the agent planted or deployed: retire the
agent's breadcrumbs, wait until they show `retired`, then retire and
uninstall the agent. Removing a package is the same, but for `apt purge`,
which deletes the state directory and with it the record of those files
([Installing from a package](packages.md)).

**The old Windows state file.** Agents enrolled before the state directory
moved to `%PROGRAMDATA%\f0-deception` kept their identity in the enrolling
administrator's profile (`%USERPROFILE%\.f0-deception\agent.yaml`). An
agent that finds that file copies it into the protected state directory,
reads the copy back, and only then deletes the old one (and its directory,
when that leaves it empty).

At every start it also deletes an old copy it
left behind earlier, provided it holds the same identity. The service runs
as LocalSystem, whose profile is not the administrator's, so a copy in an
administrator's profile is removed only when that administrator next runs
the binary: delete it by hand, or run the binary once as that account. Until
then it holds the agent's key outside the protected directory.
