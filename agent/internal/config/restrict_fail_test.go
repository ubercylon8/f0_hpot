// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A state directory the agent could not restrict may be readable by other
// accounts, so nothing may be read from or written to it: Load, Save and
// SpoolDir all fail, which stops the agent at start.
func TestUnrestrictableStateDirIsRefused(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix state directory root
	t.Setenv("PROGRAMDATA", home) // Windows state directory root
	dir, err := stateDir()
	if err != nil {
		t.Fatal(err)
	}
	denied := errors.New("access is denied")
	orig := restrictDir
	restrictDir = func(string) error { return denied }
	t.Cleanup(func() { restrictDir = orig })

	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, denied) {
			t.Fatalf("%s: want the restriction failure, got %v", name, err)
		}
		if !strings.Contains(err.Error(), dir) {
			t.Fatalf("%s: error does not name the directory: %v", name, err)
		}
	}
	_, err = Load()
	check("Load", err)
	check("Save", Save(State{ServerURL: "http://x", AgentID: "a", AgentKey: "k"}))
	_, err = SpoolDir()
	check("SpoolDir", err)

	for _, leaked := range []string{"agent.yaml", "agent.yaml.tmp", "spool"} {
		if _, err := os.Stat(filepath.Join(dir, leaked)); !os.IsNotExist(err) {
			t.Fatalf("%s was created in a directory that could not be restricted (stat err: %v)", leaked, err)
		}
	}
}
