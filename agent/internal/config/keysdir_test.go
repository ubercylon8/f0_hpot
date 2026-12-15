// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestKeysDirIsPrivateAndUnderTheStateDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix state directory root
	t.Setenv("PROGRAMDATA", home) // Windows state directory root
	state, err := stateDir()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := KeysDir()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(dir) != "keys" || filepath.Dir(dir) != state {
		t.Fatalf("KeysDir() = %s, want keys under %s", dir, state)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsDir() {
		t.Fatalf("%s: mode %v, want a directory", dir, fi.Mode())
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Fatalf("%s: mode %v, want 0700", dir, fi.Mode())
	}
	// A second call (the next start) finds it and narrows it again.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if again, err := KeysDir(); err != nil || again != dir {
		t.Fatalf("second KeysDir() = %s, %v", again, err)
	}
	if fi, err := os.Lstat(dir); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700) {
		t.Fatalf("after the second call: %v %v", fi.Mode(), err)
	}
}

// The key directory holds host keys: one whose access cannot be restricted
// is refused, like the state directory.
func TestAnUnrestrictableKeysDirIsRefused(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PROGRAMDATA", home)
	denied := errors.New("access is denied")
	orig := restrictDir
	restrictDir = func(dir string) error {
		if filepath.Base(dir) == "keys" {
			return denied
		}
		return nil
	}
	t.Cleanup(func() { restrictDir = orig })
	_, err := KeysDir()
	if !errors.Is(err, denied) || !strings.Contains(err.Error(), "keys") {
		t.Fatalf("want the restriction failure naming the directory, got %v", err)
	}
}

func TestASymlinkedKeysDirIsRefused(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PROGRAMDATA", home)
	state, err := openStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(state, "keys")); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	if dir, err := KeysDir(); err == nil {
		t.Fatalf("KeysDir() = %s through a symlink, want an error", dir)
	}
}
