# Agent keys

The honeypots keep what they must present the same way across restarts in
`<state dir>/keys/`: `~/.f0-deception/keys/` of the agent's account on
Linux and macOS (`/root/.f0-deception/keys/` under the shipped systemd
unit), `%PROGRAMDATA%\f0-deception\keys\` on Windows. The agent creates the
directory `0700` and refuses one that is a symbolic link; on Windows it
gets the state directory's access list.

Each value is one file, written
`0600` through a temp file and a rename; a file found readable by other
accounts is set back to `0600`, and one with a second hard link is refused
(Linux and macOS).
Files are named by sensor kind and port, because the console's sensor ids
do not survive a save (the `winlog` sensor, one per agent, has no port):

| File | Holds |
|---|---|
| `rdp-<port>.pem` | The `rdp` sensor's RSA-2048 key and certificate, as PEM |
| `ssh-<port>-rsa.key`, `ssh-<port>-ecdsa.key`, `ssh-<port>.key` | The `ssh` sensor's RSA-3072, ECDSA P-256 and Ed25519 host keys, each one PKCS#8 PEM block |
| `ssh-<port>.seed` | 32 random bytes the `ssh` sensor's shell derives what differs between honeypots from |
| `ssh-<port>.pids` | The highest process id the shell has reserved and the persona's boot it belongs to, so the ids a session sees do not start again after a restart |
| `smb-<port>.seed` | 32 random bytes the `smb` sensor derives its server GUID, volume and file ids from |
| `decoy-epoch` | The time this agent first set up the directory: default file dates and the shell persona's dates count back from it |
| `decoy-seed` | 32 random bytes the default file dates are derived from |
| `winlog-bookmark` | The `winlog` sensor's position in the Security log: the bookmark Windows renders for the last event it read, empty after a lost position ([The `winlog` sensor](winlog.md)) |
| `host-writes.json` | The host writer's record of the files the console made the agent write ([Files the agent writes](host-files.md)) |

The keys and seeds are not encrypted, and nothing in this directory is
sent to the console. A sensor reads its files when it starts. Changing a
sensor's port gives it new files, and so a new key; the old port's files
stay until you delete them.

Deleting a file makes a new value at the
sensor's next start: a client that pinned the old SSH host key or RDP
certificate sees a changed key, and every value derived from a seed or the
epoch changes, which an intruder who came before can notice.

When the
directory cannot be used, the sensors run on values held in memory, which
change at every start of the agent.
