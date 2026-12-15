# Host write rules

The console can make an agent write three things and nothing else: the
file of a token deployment (`POST /api/v1/agents/:id/deploy`), the
`content` of a `planted_credential` sensor (a canned text when it has
none), and a breadcrumb's file as the API rendered it. On an agent of
this release all three go through one writer, `agent/internal/hostwrite`.

The agent also writes one thing no answer of the console decides: on
Windows, when it runs enrolled as the MSI's service, the registry value
`HKLM\Software\f0_hpot\agent\Enrolled` (a DWORD `1`), by which a later
MSI upgrade knows to start the service (`agent/enrolled_marker_windows.go`).
It is a registry value, not a file, so the host-write rules above do not
apply to it; the MSI's uninstall deletes its key.

An agent of an earlier release has no such writer, and its heartbeat
carries no host-write record (`hostWrites` stays `null`; no version is
read). An agent enrolled or re-enrolled that has not sent a heartbeat
since has none either (a re-enrollment forgets the previous one), and
the API cannot tell the two apart: either way it sends the agent nothing
new to write until a heartbeat carries a record.

So enroll an agent and
wait for its first heartbeat before deploying or planting on it.

- a deployment is refused, `409 agent_too_old` after the path rules,
  because that release writes a deployment's file over an existing one,
  readable by every user (`0644`), and makes its directory anywhere; a
  deployment queued before the API was upgraded fails at the agent's next
  heartbeat and is never sent (one audit row, `agent.deploy`, outcome
  `error`, by the system);
- adding, changing or enabling a `planted_credential` sensor is refused,
  `409 agent_too_old`, because that release makes a planted file's
  directories anywhere and writes through a link at its path (it does not
  write over an existing file); one saved enabled before is still
  delivered and may be saved back unchanged, and a disabled one is saved,
  since that release runs no disabled sensor;
- a breadcrumb is refused, `409 agent_too_old`; at a heartbeat that
  carries no record, a breadcrumb not yet on the host (`pending` or
  `refused`) is refused with `agent_too_old` and not delivered, and a
  `planted` one stays planted.

Each `409` names both causes and what that release does with that kind of
write; a refusal at a heartbeat with no record says the agent is of an
earlier release.

`file_watch` and the honeypot sensors are not affected. Once the agent is
upgraded, its next heartbeat carries the record and nothing else is
needed. What stays open is in [Known limits](limits.md).
`TestConsoleReachableCodeWritesOnlyThroughTheHostWriter`
(`agent/writeguard_test.go`) reads the source files of the code the
console's answers reach (the heartbeat client, the deployments, the
sensors, the main loop) on every test run and fails when one of them
calls a listed function that writes, moves, removes or changes a file
(`os.WriteFile`, `os.Rename`, `syscall.Unlink` and the like) or imports
`io/ioutil` or `golang.org/x/sys`, outside the places allowed.

It is a
syntactic guard, not a sandbox: it does not read the key store, the
spool, the state directory's code (`internal/config`) or the
self-update, and it does not see a call made through reflection, through
another package, or in third-party code.

## The console can run nothing

No answer the console sends names a
command, starts a process or sets an executable bit: the writer creates
regular files with mode `0600` and directories with `0700`, and the
Semgrep rule `sensors-no-exec-in-handler` refuses process calls in the
writer and the deployments as in the sensors ([Agent trust](agent-trust.md)).

What the writer cannot rule out is software already on the host acting on
a file it finds ([Known limits](limits.md)).

The writer:

- **Creates a file only where nothing is.** The create is exclusive, so a
  link at the name makes it fail rather than be followed. The file is
  `0600`; when the agent runs as root it is given the owner and group of
  its directory.

  On Windows its owner is the agent's account and it
  inherits the folder's permissions.
- **Records each file before it creates it**, in a manifest in the key
  store, `<state dir>/keys/host-writes.json` (`0600`, at most 256 entries
  in at most 1.5 MiB, written without HTML escaping).
  At 256, or when the manifest would not fit, the writer refuses
  (`manifest_full`); it never evicts the entry of a file that still exists
  (entries of files that are gone are dropped at start and when the
  manifest is full).

  A recorded file whose place the rule now refuses as
  `denied` is set aside: kept and counted, logged at each start, never
  read, changed or removed, and a sensor or breadcrumb on it fails
  `denied`. A
  manifest it cannot read refuses every write and removal
  (`manifest_unreadable`), and each heartbeat reports the writer's state
  (`host_writes`: `ok`, `full`, `unreadable` or `unavailable`). The
  manifest's parser is fuzzed in CI (`FuzzParseManifest`).
- **Never writes over a file it did not create.** A file found at the path
  that holds exactly the bytes asked for is used, and recorded as
  `present` (files an earlier release wrote are found so): it is never
  overwritten or removed by the agent. Any other file is refused
  (`exists_not_ours`) and left as it is.
- **Writes again only over its own unchanged file**, by writing a new
  file beside it and renaming it over the name, never by writing into the
  existing file. A recorded file whose bytes changed is refused
  (`changed_since_written`), and so is one that is no longer a regular
  file with one link (`not_regular`).
- **Removes only its own unchanged file**: it moves the file aside,
  checks that what moved is the file it hashed, and deletes it; otherwise
  it puts it back. A removal reports `removed`, `missing`, `changed`,
  `not_ours` or `refused`. The rule runs before anything is looked up: a
  removal whose path is refused for its form (on Windows a network share
  among them) is `refused` without a lookup, and one under a denied place
  is refused `denied` before anything is looked at.
- **Makes a missing parent directory only inside a home**: on Linux
  `/root`, `/home/<name>` and `/var/home/<name>`; on macOS
  `/Users/<name>` (not `/Users/Shared`) and `/var/root`; on Windows
  `<drive>:\Users\<name>` (not `Public`, `Default`, `Default User` or
  `All Users`); and on every platform the agent's own home directory.
  Anywhere else a missing directory is refused (`parent_outside_home`).
- **Refuses every path under the deny lists.** The API checks the path
  when a deployment is queued, a `planted_credential` sensor is saved or
  a breadcrumb is planted, and again when a queued deployment is delivered (one queued before these rules is then
  `failed`, `refused by the host path rules: <reason>`).

  The agent checks
  it again after resolving the parent directory's links, and holds every
  directory from the volume's root down while it writes, each checked to
  be the plain directory it resolved.

  It also refuses, at run time, the
  directory of its own executable, its state and key directories, a file
  directly in an absolute directory on its own `PATH` (that directory
  alone, not what is under it, since `PATH` is searched by name in it
  only; resolved through its links; the console cannot know a host's
  `PATH`, so this check is the agent's alone), and, on Windows, the
  system directories its environment names.

  The fixed lists refuse whole
  subtrees. On Windows a
  junction or a symbolic link on the way is refused, and so is any reparse
  point at the file's own path.

**The deny lists** are written twice, `HOST_PATH_DENY` in
`packages/shared/src/host-path.ts` and `Deny` in
`agent/internal/hostwrite/paths.go`, and both are held to the deny lists
and 443 vectors of `packages/shared/test-vectors/host-paths.json`. A
prefix matches whole components from the root (a final `*` the rest of
its last component); a sequence matches consecutive components anywhere.

Both sides are folded on every platform (ASCII case, and a short table of
Unicode letters that fold to ASCII, such as `ß` and `ſ`):

| Platform | Prefixes | Sequences, anywhere in the path |
|---|---|---|
| Linux | `/etc`, `/bin`, `/sbin`, `/usr`, `/boot`, `/lib*`, `/proc`, `/sys`, `/dev`, `/run`, `/var/run`, `/var/spool/cron`, `/var/spool/anacron`, `/var/spool/at`, `/opt/f0-deception`, `/var/lib/polkit-1` | `.f0-deception`; `bin`; `.ssh/authorized_keys`, `.ssh/authorized_keys2`, `.ssh/config`, `.ssh/rc`, `.ssh/environment`; the start-up files of bash, zsh, csh, tcsh, ksh and fish (`.bashrc`, `.profile`, `.zshrc` and the rest), `.login`, `.logout`, `.pam_environment`, `.forward`; X and desktop sessions (`.xinitrc`, `.xsession`, `.xsessionrc`, `.xprofile`, `.Xclients`, `.config/autostart`, `.config/autostart-scripts`, `.config/plasma-workspace`) and the configurations of i3, sway, Hyprland, awesome, Openbox, bspwm, Qtile, xmonad, river, labwc, niri, Fluxbox and herbstluftwm; `.config/systemd`, `.config/environment.d`, `.local/share/systemd`; `.gitconfig`, `.config/git`; `.aws/config` (a `credential_process` line names a command the AWS CLI and SDKs run), `.aws/cli` (a `!` alias runs a shell command; plugins load code), `.azure/cliextensions` (the Azure CLI loads extensions from it as Python) and `.azure/config` (its `dev_sources` names more such directories); `.local/lib`, `.local/bin` |
| macOS | as Linux, and `/System`, `/Library`, `/private/etc`, `/private/var/run`, `/private/var/at` | as Linux, and `Library/LaunchAgents`, `Library/LaunchDaemons` |
| Windows (any drive) | `C:\Windows`, `C:\Program Files*`, `C:\ProgramData\f0-deception`, `C:\ProgramData\ssh`, `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp` | `AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup`, `Start Menu`, `WindowsPowerShell`, `PowerShell`, `.ssh/authorized_keys`, `.ssh/config`, `AppData/Local/Microsoft/WindowsApps`, `.gitconfig`, `.config/git`, `.aws/config`, `.aws/cli`, `.azure/cliextensions`, `.azure/config`, `.f0-deception`, `Word/STARTUP`, `Excel/XLSTART`, `Microsoft/Templates`, `bin`, and the legacy link names `Documents and Settings`, `All Users`, `Default User`, `Application Data`, `Local Settings`, `My Documents` |

The exact entries are in the shared file. Before any list, the rule
refuses a path that is empty, longer than 400 characters, not absolute,
a UNC path, or that holds a control or other refused character, a `.` or
`..` component, and on Windows an alternate data stream, a trailing dot or
space, a device name or an 8.3 short name.

The API answers a refused path
`400 path_refused` with the reason, or `409 platform_unknown` when the
agent has not reported a platform the rule knows.
