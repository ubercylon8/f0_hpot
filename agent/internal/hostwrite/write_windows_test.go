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
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/f0rt1ka/f0-deception-agent/internal/decoyhash"
	"golang.org/x/sys/windows"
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
		if !strings.Contains(r.Detail, "not a plain directory") {
			t.Fatalf("%s: detail %q", p, r.Detail)
		}
	}
	// With a directory still to be made below the junction: refused too.
	_, err := f.w.Create(filepath.Join(j, "new", "x"), []byte("x"), "deployment:t1")
	refusal(t, err, "denied")
	// Removal and Owns through the junction: typed, and nothing is touched.
	if _, err := f.w.Remove(filepath.Join(j, "sub", "x")); err != nil {
		refusal(t, err, "denied")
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
	_, err = f.w.Create(filepath.Join(d, "x"), []byte("x"), "deployment:t1")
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

// A file another program holds open (here the test, without sharing
// delete access, as most programs open files): the agent cannot replace or
// remove it now, and says so with a typed refusal; it does not wait or
// retry. Once it is closed the same requests succeed.
func TestWindowsAFileHeldOpenIsRefusedTyped(t *testing.T) {
	f := setup(t)
	p := f.path("held.txt")
	mustCreate(t, f.w, p, "old", Created)
	h, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.w.Create(p, []byte("new"), "deployment:t1")
	r := refusal(t, err, "in_use")
	if !strings.Contains(r.Detail, "could not be replaced") {
		t.Fatalf("detail %q", r.Detail)
	}
	got, err := f.w.Remove(p)
	r = refusal(t, err, "in_use")
	if got != "" || !strings.Contains(r.Detail, "could not be removed") {
		t.Fatalf("Remove = %q, detail %q", got, r.Detail)
	}
	if readString(t, p) != "old" {
		t.Fatal("the held file changed")
	}
	if e := f.manifest(t); len(e) != 1 || e[0].SHA256 != decoyhash.Of([]byte("old")) {
		t.Fatalf("manifest %+v", e)
	}
	if names, _ := os.ReadDir(f.home); len(names) != 1 {
		t.Fatalf("left in the home: %v", names)
	}
	h.Close()
	mustCreate(t, f.w, p, "new", Replaced)
	if got, err := f.w.Remove(p); err != nil || got != Removed {
		t.Fatalf("Remove after closing = %q, %v", got, err)
	}
}

// lockExclusively opens p sharing nothing, as a program that holds a file
// exclusively does. release closes the handle once (closing a handle value
// twice could close an unrelated handle that reused it); the test's end
// releases it too.
func lockExclusively(t *testing.T, p string) (release func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Skipf("cannot open %s exclusively: %v", p, err)
	}
	var once sync.Once
	release = func() { once.Do(func() { windows.CloseHandle(h) }) }
	t.Cleanup(release)
	return release
}

// lockRange takes an exclusive byte-range lock on the whole of p through a
// handle that shares reading: another reader may open the file, but a read
// fails with ERROR_LOCK_VIOLATION.
func lockRange(t *testing.T, p string) (release func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Skipf("cannot open %s: %v", p, err)
	}
	ol := new(windows.Overlapped)
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, ^uint32(0), ^uint32(0), ol); err != nil {
		windows.CloseHandle(h)
		t.Skipf("cannot lock %s: %v", p, err)
	}
	var once sync.Once
	release = func() { once.Do(func() { windows.CloseHandle(h) }) }
	t.Cleanup(release)
	return release
}

// excluded reports, and logs, whether the test's own reader is shut out of
// p: the premise of a locked-file test.
func excluded(t *testing.T, p string) bool {
	t.Helper()
	probe, err := os.Open(p)
	if err != nil {
		t.Logf("a reader cannot open %s: %v", filepath.Base(p), err)
		return true
	}
	defer probe.Close()
	_, err = probe.Read(make([]byte, 1))
	t.Logf("a reader opened %s; a read gives %v", filepath.Base(p), err)
	return err != nil && !errors.Is(err, io.EOF)
}

// describe logs what Create or Remove answered and what is on disk.
func describe(t *testing.T, f *fixture, what string, outcome any, err error, p string) {
	t.Helper()
	var r *Refusal
	reason := ""
	if errors.As(err, &r) {
		reason = r.Reason
	}
	fi, lerr := os.Lstat(p)
	size := int64(-1)
	if lerr == nil {
		size = fi.Size()
	}
	t.Logf("%s(%s) = %q, err %v (reason %q); on disk: size %d (%v); manifest %+v", what, filepath.Base(p), outcome, err, reason, size, lerr, f.manifest(t))
}

func TestWindowsAFileLockedExclusivelyIsRefusedTyped(t *testing.T) {
	f := setup(t)
	ours := f.path("ours.txt")
	mustCreate(t, f.w, ours, "payload", Created)
	release := lockExclusively(t, ours)
	if !excluded(t, ours) {
		t.Fatal("the test's premise does not hold: a handle opened with share mode 0 does not shut out a reader on this machine")
	}
	got, err := f.w.Create(ours, []byte("new"), "deployment:t1")
	describe(t, f, "Create", got, err, ours)
	if r := refusal(t, err, "in_use"); !strings.Contains(r.Detail, "could not be read") {
		t.Fatalf("detail %q", r.Detail)
	}
	rgot, err := f.w.Remove(ours)
	describe(t, f, "Remove", rgot, err, ours)
	refusal(t, err, "in_use")
	release()
	if readString(t, ours) != "payload" {
		t.Fatal("the locked file changed")
	}
	// A file the agent did not create, held exclusively: it cannot be
	// shown to hold the bytes asked for, so it is not used.
	theirs := f.path("theirs.txt")
	writeFile(t, theirs, "payload")
	release = lockExclusively(t, theirs)
	if !excluded(t, theirs) {
		t.Fatal("the test's premise does not hold: a handle opened with share mode 0 does not shut out a reader on this machine")
	}
	got, err = f.w.Create(theirs, []byte("payload"), "deployment:t1")
	describe(t, f, "Create", got, err, theirs)
	if r := refusal(t, err, "exists_not_ours"); !strings.Contains(r.Detail, "could not be read") {
		t.Fatalf("detail %q", r.Detail)
	}
	release()
	if e := f.manifest(t); len(e) != 1 {
		t.Fatalf("manifest %+v", e)
	}
}

// A byte-range lock: the file opens, but reading it fails. The agent's own
// file is in_use; a file not its own is not used.
func TestWindowsALockedRangeIsRefusedTyped(t *testing.T) {
	f := setup(t)
	ours := f.path("ours.txt")
	mustCreate(t, f.w, ours, "payload", Created)
	release := lockRange(t, ours)
	if !excluded(t, ours) {
		t.Fatal("the test's premise does not hold: an exclusive byte-range lock does not stop a read")
	}
	got, err := f.w.Create(ours, []byte("new"), "deployment:t1")
	describe(t, f, "Create", got, err, ours)
	refusal(t, err, "in_use")
	rgot, err := f.w.Remove(ours)
	describe(t, f, "Remove", rgot, err, ours)
	refusal(t, err, "in_use")
	release()
	if readString(t, ours) != "payload" {
		t.Fatal("the locked file changed")
	}
	theirs := f.path("theirs.txt")
	writeFile(t, theirs, "payload")
	release = lockRange(t, theirs)
	if !excluded(t, theirs) {
		t.Fatal("the test's premise does not hold: an exclusive byte-range lock does not stop a read")
	}
	got, err = f.w.Create(theirs, []byte("payload"), "deployment:t1")
	describe(t, f, "Create", got, err, theirs)
	refusal(t, err, "exists_not_ours")
	release()
	if e := f.manifest(t); len(e) != 1 {
		t.Fatalf("manifest %+v", e)
	}
}

// A read-only file of the agent's: Windows may refuse to replace or delete
// it. Either the request succeeds or it is refused typed, the file intact.
func TestWindowsAReadOnlyFileIsRemovedOrRefusedTyped(t *testing.T) {
	f := setup(t)
	p := f.path("ro.txt")
	mustCreate(t, f.w, p, "payload", Created)
	if err := os.Chmod(p, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(p, 0o600) })
	if got, err := f.w.Create(p, []byte("new"), "deployment:t1"); err != nil {
		refusal(t, err, "in_use")
		if readString(t, p) != "payload" {
			t.Fatal("a refused replace changed the file")
		}
	} else if got != Replaced {
		t.Fatalf("Create = %q", got)
	}
	want := readString(t, p)
	got, err := f.w.Remove(p)
	if err != nil {
		refusal(t, err, "in_use")
		if readString(t, p) != want {
			t.Fatal("a refused removal changed the file")
		}
		if names, _ := os.ReadDir(f.home); len(names) != 1 {
			t.Fatalf("left in the home: %v", names)
		}
		return
	}
	if got != Removed {
		t.Fatalf("Remove = %q", got)
	}
}
