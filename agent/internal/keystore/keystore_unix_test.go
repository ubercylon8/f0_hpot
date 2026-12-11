// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package keystore

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestValuesAreWritten0600(t *testing.T) {
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })
	dir := t.TempDir()
	s := Open(dir)
	p := filepath.Join(dir, "ssh-2222.key")
	if _, _, err := s.LoadOrCreate("ssh-2222.key", func() ([]byte, error) { return []byte("v1"), nil }); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, p); m != 0o600 {
		t.Fatalf("after LoadOrCreate: mode %v, want 0600", m)
	}
	// A temp file left wide by an interrupted write must not pass its mode
	// on: O_TRUNC keeps an existing file's mode, hence the Chmod.
	if err := os.WriteFile(p+".tmp", []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Replace("ssh-2222.key", []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, p); m != 0o600 {
		t.Fatalf("after Replace: mode %v, want 0600", m)
	}
	leftovers, err := filepath.Glob(filepath.Join(dir, "*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temp files left behind: %v", leftovers)
	}
}

func TestAFileWidenedTo0644IsNarrowedBeforeUse(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "rdp-3389.pem")
	if err := os.WriteFile(p, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	got, created, err := Open(dir).LoadOrCreate("rdp-3389.pem", func() ([]byte, error) {
		t.Fatal("create called for a stored value")
		return nil, nil
	})
	if err != nil || created || string(got) != "v1" {
		t.Fatalf("LoadOrCreate: %q %v %v", got, created, err)
	}
	if m := mode(t, p); m != 0o600 {
		t.Fatalf("mode %v, want 0600", m)
	}
}
