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

// The write path has two guards on the mode, and each case below fails
// without one of them:
//   - the Remove of a stale <name>.tmp before the exclusive open: without it
//     O_EXCL refuses the stale file and Replace fails (and without O_EXCL,
//     O_TRUNC would keep the stale file's 0644);
//   - the Chmod after the write: the create mode goes through the umask,
//     which can only narrow it, but a umask of 0277 narrows it to 0400; the
//     Chmod makes it exactly 0600.
func TestValuesAreWritten0600(t *testing.T) {
	dir := t.TempDir() // made before the umask changes, so it stays writable
	for _, umask := range []int{0, 0o277} {
		old := syscall.Umask(umask)
		s := Open(dir)
		name := "ssh-2222.key"
		if umask != 0 {
			name = "ssh-2223.key"
		}
		p := filepath.Join(dir, name)
		if _, _, err := s.LoadOrCreate(name, func() ([]byte, error) { return []byte("v1"), nil }); err != nil {
			syscall.Umask(old)
			t.Fatalf("umask %#o: %v", umask, err)
		}
		if m := mode(t, p); m != 0o600 {
			syscall.Umask(old)
			t.Fatalf("umask %#o, after LoadOrCreate: mode %v, want 0600", umask, m)
		}
		// A temp file left wide by an interrupted write.
		err := os.WriteFile(p+".tmp", []byte("stale"), 0o600)
		if err == nil {
			err = os.Chmod(p+".tmp", 0o644)
		}
		if err != nil {
			syscall.Umask(old)
			t.Fatal(err)
		}
		err = s.Replace(name, []byte("v2"))
		syscall.Umask(old)
		if err != nil {
			t.Fatalf("umask %#o, Replace over a stale temp file: %v", umask, err)
		}
		if m := mode(t, p); m != 0o600 {
			t.Fatalf("umask %#o, after Replace: mode %v, want 0600", umask, m)
		}
	}
	leftovers, err := filepath.Glob(filepath.Join(dir, "*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temp files left behind: %v", leftovers)
	}
}

// A link at the temp path is not followed: one left there before the write
// is removed (fails without the Remove: the open would follow it, or with
// O_EXCL refuse it), and one planted between the Remove and the open makes
// the write fail (fails without O_EXCL: the open would follow it).
func TestALinkAtTheTempPathIsNotFollowed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	writeTarget := func() {
		if err := os.WriteFile(target, []byte("not a key"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	checkTarget := func() {
		t.Helper()
		if data, err := os.ReadFile(target); err != nil || string(data) != "not a key" {
			t.Fatalf("the link's target was written: %q %v", data, err)
		}
	}
	s := Open(dir)
	tmp := filepath.Join(dir, "ssh-2222.key.tmp")

	writeTarget()
	if err := os.Symlink(target, tmp); err != nil {
		t.Fatal(err)
	}
	if err := s.Replace("ssh-2222.key", []byte("v1")); err != nil {
		t.Fatalf("Replace with a link left at the temp path: %v", err)
	}
	checkTarget()

	beforeTempOpen = func(p string) {
		if err := os.Symlink(target, p); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeTempOpen = nil })
	if err := s.Replace("ssh-2222.key", []byte("v2")); err == nil {
		t.Fatal("Replace wrote through a link planted at the temp path")
	}
	checkTarget()
	beforeTempOpen = nil
	if got, _, err := s.LoadOrCreate("ssh-2222.key", nil); err != nil || string(got) != "v1" {
		t.Fatalf("the stored value after the refused write: %q %v", got, err)
	}
}

// A key file with a second hard link may be the same inode as a file
// elsewhere: it is not read, and its mode is not touched.
func TestAHardLinkedKeyFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "rdp-3389.pem")
	if err := os.WriteFile(p, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(p, filepath.Join(t.TempDir(), "other")); err != nil {
		t.Skipf("cannot make a hard link here: %v", err)
	}
	called := false
	got, _, err := Open(dir).LoadOrCreate("rdp-3389.pem", func() ([]byte, error) { called = true; return []byte("v"), nil })
	if err == nil {
		t.Fatalf("read a hard-linked key file: %q", got)
	}
	if called {
		t.Fatal("create was called for a hard-linked key file")
	}
	if m := mode(t, p); m != 0o644 {
		t.Fatalf("mode %v: a hard-linked file was chmodded", m)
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
