// Package config manages agent state persisted outside the repo.
package config

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"gopkg.in/yaml.v3"
)

const StateDir = ".f0-deception"

// State is the agent's persisted identity. Hot-reloadable fields live in
// SensorConfig delivered by the server; enrollment-bound fields never change.
type State struct {
	ServerURL string `yaml:"server_url"`
	AgentID   string `yaml:"agent_id"`
	AgentKey  string `yaml:"agent_key"`
}

func statePath() (string, error) {
	dir, err := openStateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "agent.yaml"), nil
}

// openStateDir creates the state directory if needed and restricts who can
// read it. The directory holds the agent key and, under spool/, captured
// credentials; the restriction is reapplied on every start so a directory
// created by an older agent is tightened too. If it cannot be applied the
// directory is refused, which stops the agent at start: better no sensor on
// this host, visibly offline in the console, than its secrets left readable.
// So is, at an enrolment, a directory another account owns (checkOwner;
// Windows only), since its owner could undo the restriction; an agent
// enrolled already uses it with a warning unless a package installed it
// (SetOwnerPolicy).
func openStateDir() (string, error) {
	dir, err := stateDir()
	if err != nil {
		return "", err
	}
	if err := makeDir(dir); err != nil {
		return "", err
	}
	if err := checkDirOwnerFor("state directory", dir); err != nil {
		return "", err
	}
	if err := restrictDir(dir); err != nil {
		return "", fmt.Errorf("cannot restrict access to the state directory %s, and the agent keeps no key or captured credentials where other accounts may read them: %w", dir, err)
	}
	return dir, nil
}

// restrictDir is RestrictDir, replaceable in tests.
var restrictDir = RestrictDir

// checkOwner is checkDirOwner, replaceable in tests. It only reads.
var checkOwner = checkDirOwner

// SpoolDir returns <state dir>/spool, creating it 0700. It holds triggers
// waiting to be sent to the console.
func SpoolDir() (string, error) {
	dir, err := openStateDir()
	if err != nil {
		return "", err
	}
	spool := filepath.Join(dir, "spool")
	if err := os.MkdirAll(spool, 0o700); err != nil {
		return "", err
	}
	return spool, nil
}

// KeysDir returns <state dir>/keys, creating it 0700 and restricting who
// can read it. It holds the honeypots' host keys and certificates. A keys
// path that is not a plain directory (a link to somewhere else, say) is
// refused rather than followed, and, on Windows, one another account owns
// is treated as the state directory's owner is (checkDirOwnerFor).
func KeysDir() (string, error) {
	dir, err := openStateDir()
	if err != nil {
		return "", err
	}
	keys := filepath.Join(dir, "keys")
	if err := makeDir(keys); err != nil {
		return "", err
	}
	fi, err := os.Lstat(keys)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		return "", fmt.Errorf("the key directory %s is not a plain directory (mode %v)", keys, fi.Mode())
	}
	if err := checkDirOwnerFor("key directory", keys); err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" {
		// makeDir leaves an existing directory's mode alone.
		if err := os.Chmod(keys, 0o700); err != nil {
			return "", err
		}
	}
	if err := restrictDir(keys); err != nil {
		return "", fmt.Errorf("cannot restrict access to the key directory %s: %w", keys, err)
	}
	return keys, nil
}

// Load reads persisted state; returns zero State if absent.
func Load() (State, error) {
	p, err := statePath()
	if err != nil {
		return State{}, err
	}
	s, err := readState(p)
	if os.IsNotExist(err) {
		// One-time migration from the pre-service per-user location so an
		// agent enrolled before the state moved keeps its identity.
		if migrated, ok := migrateLegacy(p); ok {
			return migrated, nil
		}
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	removeStaleLegacy(s)
	return s, nil
}

// readState reads and parses the state file at p. A missing file is the
// os.ReadFile error, so os.IsNotExist holds for it.
func readState(p string) (State, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return State{}, err
	}
	var s State
	if err := yaml.Unmarshal(data, &s); err != nil {
		return State{}, fmt.Errorf("corrupt agent state: %w", err)
	}
	return s, nil
}

// Save atomically persists state with restrictive permissions.
func Save(s State) error {
	p, err := statePath()
	if err != nil {
		return err
	}
	data, err := yaml.Marshal(s)
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Enrolled reports whether the agent has an identity.
func (s State) Enrolled() bool {
	return s.AgentID != "" && s.AgentKey != ""
}

// legacyDir is legacyStateDir, replaceable in tests.
var legacyDir = legacyStateDir

// migrateLegacy loads an enrolled identity from the previous location, if
// there is one, and copies it to the state file at p. The legacy copy sits
// in a per-user directory without the state directory's protection, so it
// is deleted, together with its directory when that leaves it empty; but
// only once the new copy has been read back and found equal. Until then
// the legacy file may be the only copy of the identity, and it stays.
func migrateLegacy(p string) (State, bool) {
	dir, err := legacyDir()
	if err != nil || dir == "" {
		return State{}, false
	}
	legacy := filepath.Join(dir, "agent.yaml")
	s, err := readState(legacy)
	if err != nil || !s.Enrolled() {
		return State{}, false
	}
	if err := Save(s); err != nil {
		log.Printf("state: kept %s: copying it to the state directory failed: %v", legacy, err)
		return s, true
	}
	if saved, err := readState(p); err != nil || saved != s {
		log.Printf("state: kept %s: the copy in the state directory could not be confirmed (read back: %v)", legacy, err)
		return s, true
	}
	log.Printf("state: copied %s to the state directory", legacy)
	removeLegacy(dir, legacy)
	return s, true
}

// removeStaleLegacy removes a legacy state file that an earlier agent
// copied into the state directory and left behind, which holds the agent
// key outside the protected directory. It runs on every start, so a
// removal that failed once is tried again. A legacy file that holds
// another identity, or none, is not this agent's to delete: it stays, with
// a warning. Nothing here stops the agent from starting.
func removeStaleLegacy(current State) {
	dir, err := legacyDir()
	if err != nil || dir == "" {
		return
	}
	legacy := filepath.Join(dir, "agent.yaml")
	data, err := os.ReadFile(legacy)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		log.Printf("state: warning: left %s in place: cannot read it: %v", legacy, err)
		return
	}
	// The parse error is not logged: it can quote the file's contents.
	var old State
	if yaml.Unmarshal(data, &old) != nil {
		log.Printf("state: warning: left %s in place: it is not valid agent state", legacy)
		return
	}
	if !sameIdentity(old, current) {
		log.Printf("state: warning: left %s in place: it holds another agent identity than the state directory", legacy)
		return
	}
	removeLegacy(dir, legacy)
}

// sameIdentity compares agent id and key, the key in constant time.
func sameIdentity(a, b State) bool {
	keys := subtle.ConstantTimeCompare([]byte(a.AgentKey), []byte(b.AgentKey)) == 1
	return a.AgentID == b.AgentID && keys
}

// removeLegacy removes the legacy state file, then its directory if that
// leaves it empty. It removes nothing unless the directory is a plain
// directory and the file a regular file: a link (a symlink, or on Windows
// a junction or other reparse point, which Lstat reports as ModeSymlink or
// ModeIrregular) may lead somewhere this agent has no business deleting.
// Every failure is a log line.
func removeLegacy(dir, legacy string) {
	di, err := os.Lstat(dir)
	if err != nil {
		log.Printf("state: could not remove %s: %v", legacy, err)
		return
	}
	if !di.IsDir() || di.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		log.Printf("state: did not remove %s: %s is not a plain directory (mode %v)", legacy, dir, di.Mode())
		return
	}
	fi, err := os.Lstat(legacy)
	if err != nil {
		log.Printf("state: could not remove %s: %v", legacy, err)
		return
	}
	if !fi.Mode().IsRegular() {
		log.Printf("state: did not remove %s: it is not a regular file (mode %v)", legacy, fi.Mode())
		return
	}
	if err := os.Remove(legacy); err != nil {
		log.Printf("state: could not remove %s: %v", legacy, err)
		return
	}
	_ = os.Remove(dir) // fails, harmlessly, unless the directory is now empty
	log.Printf("state: removed the legacy copy %s", legacy)
}
