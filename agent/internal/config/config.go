// Package config manages agent state persisted outside the repo.
package config

import (
	"fmt"
	"log"
	"os"
	"path/filepath"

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
func openStateDir() (string, error) {
	dir, err := stateDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := restrictDir(dir); err != nil {
		return "", fmt.Errorf("cannot restrict access to the state directory %s, and the agent keeps no key or captured credentials where other accounts may read them: %w", dir, err)
	}
	return dir, nil
}

// restrictDir is RestrictDir, replaceable in tests.
var restrictDir = RestrictDir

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
	return s, err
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
	if err := os.Remove(legacy); err != nil {
		log.Printf("state: could not remove %s after moving it to the state directory: %v", legacy, err)
		return s, true
	}
	_ = os.Remove(dir) // fails, harmlessly, unless the directory is now empty
	log.Printf("state: moved %s to the state directory", legacy)
	return s, true
}
