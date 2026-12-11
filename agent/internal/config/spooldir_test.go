// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSpoolDirIsAPrivateDirUnderTheStateDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir, err := SpoolDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, StateDir, "spool"); dir != want {
		t.Fatalf("SpoolDir() = %s, want %s", dir, want)
	}
	for _, d := range []string{filepath.Dir(dir), dir} {
		fi, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s: mode %v, want a 0700 directory", d, fi.Mode())
		}
	}
}
