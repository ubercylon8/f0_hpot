//go:build !windows

package config

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
)

// stateDir resolves the agent's state directory.
//
// os.UserHomeDir() fails outright when HOME is unset, which is exactly the
// case under systemd (services get no HOME unless the unit sets one). That
// used to abort startup with "load state: $HOME is not defined" and
// crash-loop the service, so fall back to the invoking user's passwd home
// — /root for the root-owned service.
func stateDir() (string, error) {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, StateDir), nil
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		return filepath.Join(u.HomeDir, StateDir), nil
	}
	if os.Geteuid() == 0 {
		return filepath.Join("/root", StateDir), nil
	}
	return "", errors.New("cannot resolve home directory for agent state (set HOME)")
}

// No migration needed on unix: the state path has not moved.
func legacyStateDir() (string, error) { return "", nil }

// RestrictDir is a no-op off Windows: the directory was created 0700, which
// already limits it to the agent's own user.
func RestrictDir(string) error { return nil }

// makeDir creates dir, and its parents, 0700 if it is not there.
func makeDir(dir string) error { return os.MkdirAll(dir, 0o700) }

// checkDirOwner accepts every owner off Windows: the directory is 0700
// under the agent's own home, which no other account can create.
func checkDirOwner(string, string) error { return nil }
