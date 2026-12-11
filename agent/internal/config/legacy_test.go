// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"gopkg.in/yaml.v3"
)

var legacyIdentity = State{ServerURL: "https://console.example.com", AgentID: "agt_legacy", AgentKey: "fdk_" + "x"}

// withLegacyState points the state directory at a fresh temp dir and the
// legacy directory at another holding agent.yaml with legacyIdentity. It
// returns the legacy file's path.
func withLegacyState(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix state directory root
	t.Setenv("PROGRAMDATA", home) // Windows state directory root

	old := filepath.Join(t.TempDir(), "legacy", StateDir)
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := yaml.Marshal(legacyIdentity)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(old, "agent.yaml")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	orig := legacyDir
	legacyDir = func() (string, error) { return old, nil }
	t.Cleanup(func() { legacyDir = orig })
	return file
}

func TestLegacyStateIsDeletedAfterMigration(t *testing.T) {
	legacyFile := withLegacyState(t)

	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got != legacyIdentity {
		t.Fatalf("Load = %+v, want the legacy identity", got)
	}
	p, err := statePath()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("the new state file: %v", err)
	}
	var saved State
	if err := yaml.Unmarshal(data, &saved); err != nil || saved != legacyIdentity {
		t.Fatalf("the new state file holds %+v (%v), want the legacy identity", saved, err)
	}
	if _, err := os.Stat(legacyFile); !os.IsNotExist(err) {
		t.Fatalf("the legacy file is still there (stat: %v)", err)
	}
	if _, err := os.Stat(filepath.Dir(legacyFile)); !os.IsNotExist(err) {
		t.Fatalf("the emptied legacy directory is still there (stat: %v)", err)
	}

	// The next start reads the new file and does not need the old one.
	again, err := Load()
	if err != nil || again != legacyIdentity {
		t.Fatalf("second Load = %+v, %v", again, err)
	}
}

// A legacy directory that holds anything else is left in place.
func TestLegacyDirectoryWithOtherFilesIsKept(t *testing.T) {
	legacyFile := withLegacyState(t)
	other := filepath.Join(filepath.Dir(legacyFile), "notes.txt")
	if err := os.WriteFile(other, []byte("operator notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacyFile); !os.IsNotExist(err) {
		t.Fatalf("the legacy file is still there (stat: %v)", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("another file in the legacy directory was touched: %v", err)
	}
}

// If the new copy cannot be written, the legacy file is the only copy of
// the agent's identity and must stay. The write is made to fail by putting
// a directory where Save writes its temporary file, which holds for root
// and on every platform.
func TestLegacyStateIsKeptWhenTheCopyCannotBeConfirmed(t *testing.T) {
	legacyFile := withLegacyState(t)
	p, err := statePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}

	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got != legacyIdentity {
		t.Fatalf("Load = %+v, want the legacy identity", got)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("a new state file exists although the save failed (stat: %v)", err)
	}
	if _, err := os.Stat(legacyFile); err != nil {
		t.Fatalf("the legacy file was removed although the copy failed: %v", err)
	}
}

// The same, with the state directory itself read-only (unix, not root:
// root writes regardless of mode bits).
func TestLegacyStateIsKeptWhenTheStateDirectoryIsReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("mode bits do not stop this user writing")
	}
	legacyFile := withLegacyState(t)
	dir, err := openStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	got, err := Load()
	if err != nil || got != legacyIdentity {
		t.Fatalf("Load = %+v, %v; want the legacy identity", got, err)
	}
	if _, err := os.Stat(legacyFile); err != nil {
		t.Fatalf("the legacy file was removed although the copy failed: %v", err)
	}
}
