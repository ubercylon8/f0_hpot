// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hostwrite

// These run as an ordinary user from the test binary alone
// (GOOS=windows go test -c), entirely inside t.TempDir(). A junction is made
// with `cmd /c mklink /J`, which needs no privilege; where it fails the test
// is skipped and says why.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// junctionOrSkip makes link a junction to target (both inside the test's
// temporary directory).
func junctionOrSkip(t *testing.T, link, target string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Skipf("cannot make a junction here: %v: %s", err, strings.TrimSpace(string(out)))
	}
	fi, err := os.Lstat(link)
	if err != nil {
		t.Skipf("the junction is not there: %v", err)
	}
	if fi.IsDir() {
		t.Skipf("Go reports the junction %s as a directory (mode %v): GODEBUG winsymlink=0?", link, fi.Mode())
	}
}

func emptyDir(t *testing.T, dir string) {
	t.Helper()
	names, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if n.Name() != "sub" {
			t.Fatalf("written in %s: %v", dir, names)
		}
	}
	if names, _ := os.ReadDir(filepath.Join(dir, "sub")); len(names) != 0 {
		t.Fatalf("written in %s\\sub: %v", dir, names)
	}
}

func TestWindowsAJunctionInAMiddleDirectoryIsRefused(t *testing.T) {
	f := setup(t)
	real := filepath.Join(f.tmp, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	j := f.path("j")
	junctionOrSkip(t, j, real)
	for _, p := range []string{filepath.Join(j, "x"), filepath.Join(j, "sub", "x")} {
		_, err := f.w.Create(p, []byte("x"), "deployment:t1")
		r := refusal(t, err, "denied")
		if !strings.Contains(r.Detail, "changed while it was opened") {
			t.Fatalf("%s: detail %q", p, r.Detail)
		}
	}
	// With a directory still to be made below the junction: refused too.
	if _, err := f.w.Create(filepath.Join(j, "new", "x"), []byte("x"), "deployment:t1"); err == nil {
		t.Fatal("created through a junction")
	}
	if _, err := os.Lstat(filepath.Join(real, "new", "x")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file was made through the junction")
	}
	os.Remove(filepath.Join(real, "new"))
	emptyDir(t, real)
	if len(f.manifest(t)) != 0 {
		t.Fatal("recorded")
	}
	// A junction swapped in for a plain directory after the check.
	d := f.path("docs")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	replace(t, &hook, func(point, _, _ string) {
		if point == pointParentResolved {
			if err := os.Rename(d, d+".moved"); err != nil {
				t.Error(err)
			}
			if out, err := exec.Command("cmd", "/c", "mklink", "/J", d, real).CombinedOutput(); err != nil {
				t.Errorf("mklink: %v: %s", err, out)
			}
		}
	})
	_, err := f.w.Create(filepath.Join(d, "x"), []byte("x"), "deployment:t1")
	refusal(t, err, "denied")
	emptyDir(t, real)
}

func TestWindowsAJunctionAtTheFinalPathIsRefused(t *testing.T) {
	f := setup(t)
	real := filepath.Join(f.tmp, "real")
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := f.path("jf")
	junctionOrSkip(t, p, real)
	_, err := f.w.Create(p, []byte("x"), "deployment:t1")
	refusal(t, err, "exists_not_ours")
	if got, err := f.w.Remove(p); err != nil || got != NotOurs {
		t.Fatalf("Remove = %q, %v", got, err)
	}
	if fi, err := os.Lstat(p); err != nil || fi.IsDir() {
		t.Fatal("the junction went")
	}
	emptyDir(t, real)
}

func TestWindowsAPlainTreeIsAccepted(t *testing.T) {
	f := setup(t)
	p := f.path("a", "b", "notes.txt")
	mustCreate(t, f.w, p, "one", Created)
	mustCreate(t, f.w, p, "one", Unchanged)
	mustCreate(t, f.w, p, "two", Replaced)
	if readString(t, p) != "two" {
		t.Fatal("not replaced")
	}
	if fi, err := os.Lstat(f.path("a", "b")); err != nil || !fi.IsDir() {
		t.Fatalf("the parents were not made: %v", err)
	}
	r, err := os.OpenRoot(f.home)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if !heldDirectoryIsPlain(r) {
		t.Fatal("a plain directory is not plain")
	}
	file, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	rp, err := isReparsePoint(file)
	file.Close()
	if err != nil || rp {
		t.Fatalf("a plain file is a reparse point: %v %v", rp, err)
	}
	if got, err := f.w.Remove(p); err != nil || got != Removed {
		t.Fatalf("Remove = %q, %v", got, err)
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("not removed")
	}
	if names, _ := os.ReadDir(f.path("a", "b")); len(names) != 0 {
		t.Fatalf("left behind: %v", names)
	}
}

func TestWindowsTheCreateIsExclusive(t *testing.T) {
	f := setup(t)
	theirs := f.path("theirs.txt")
	before := writeFile(t, theirs, "theirs")
	_, err := f.w.Create(theirs, []byte("ours"), "deployment:t1")
	refusal(t, err, "exists_not_ours")
	untouched(t, theirs, "theirs", before)
	// Planted between the look and the create.
	p := f.path("raced.txt")
	replace(t, &hook, func(point, dir, base string) {
		if point == pointBeforeCreate {
			if err := os.WriteFile(filepath.Join(dir, base), []byte("raced"), 0o600); err != nil {
				t.Error(err)
			}
		}
	})
	_, err = f.w.Create(p, []byte("ours"), "deployment:t1")
	refusal(t, err, "exists_not_ours")
	if readString(t, p) != "raced" {
		t.Fatal("the planted file was written")
	}
	if len(f.manifest(t)) != 0 {
		t.Fatal("the entry stayed")
	}
}

func TestWindowsRemoval(t *testing.T) {
	f := setup(t)
	ours, changed, raced := f.path("ours"), f.path("changed"), f.path("raced")
	for _, p := range []string{ours, changed, raced} {
		mustCreate(t, f.w, p, "payload", Created)
	}
	if err := os.WriteFile(changed, []byte("edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := f.w.Remove(ours); err != nil || got != Removed {
		t.Fatalf("Remove(ours) = %q, %v", got, err)
	}
	if got, err := f.w.Remove(changed); err != nil || got != Changed {
		t.Fatalf("Remove(changed) = %q, %v", got, err)
	}
	replace(t, &hook, func(point, dir, base string) {
		if point == pointBeforeRemove {
			sub := filepath.Join(dir, "substitute")
			if err := os.WriteFile(sub, []byte("theirs"), 0o600); err != nil {
				t.Error(err)
			}
			if err := os.Rename(sub, filepath.Join(dir, base)); err != nil {
				t.Error(err)
			}
		}
	})
	if got, err := f.w.Remove(raced); err != nil || got != Changed {
		t.Fatalf("Remove(raced) = %q, %v", got, err)
	}
	if readString(t, raced) != "theirs" || readString(t, changed) != "edited" {
		t.Fatal("a file that was not the agent's unchanged file was removed")
	}
	if _, err := os.Lstat(ours); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ours is still there")
	}
	names, _ := os.ReadDir(f.home)
	if len(names) != 2 {
		t.Fatalf("left in the home: %v", names)
	}
}
