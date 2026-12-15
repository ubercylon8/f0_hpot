// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hostwrite

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestFilesAre0600AndDirectories0700UnderAnyUmask(t *testing.T) {
	f := setup(t)
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	p := f.path("a", "notes.txt")
	mustCreate(t, f.w, p, "one", Created)
	mustCreate(t, f.w, p, "two", Replaced)
	for path, want := range map[string]os.FileMode{p: 0o600, f.path("a"): 0o700, filepath.Join(f.keys, ManifestName): 0o600} {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", path, fi.Mode().Perm(), want)
		}
	}
}

func TestTheOwnerIsTheDirectorysWhenRoot(t *testing.T) {
	f := setup(t)
	type call struct{ uid, gid int }
	var calls []call
	replace(t, &geteuid, func() int { return 0 })
	replace(t, &chownFile, func(_ *os.File, uid, gid int) error {
		calls = append(calls, call{uid, gid})
		return nil
	})
	dir := f.path("docs")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Lstat(dir)
	uid, gid, ok := ownerOf(fi)
	if !ok {
		t.Fatal("no owner")
	}
	mustCreate(t, f.w, filepath.Join(dir, "a"), "x", Created)
	if len(calls) != 1 || calls[0] != (call{uid, gid}) {
		t.Fatalf("chown calls %v, want one with %d:%d", calls, uid, gid)
	}
	// A replace's new file is given the same owner.
	calls = nil
	mustCreate(t, f.w, filepath.Join(dir, "a"), "y", Replaced)
	if len(calls) != 1 || calls[0] != (call{uid, gid}) {
		t.Fatalf("replace: chown calls %v", calls)
	}
	// Each directory made is given the home's owner, then the file.
	calls = nil
	hi, _ := os.Lstat(f.home)
	huid, hgid, _ := ownerOf(hi)
	mustCreate(t, f.w, f.path("n1", "n2", "a"), "x", Created)
	if len(calls) != 3 || calls[0] != (call{huid, hgid}) || calls[1] != (call{huid, hgid}) {
		t.Fatalf("new directories: chown calls %v", calls)
	}
	// Not root: no owner change.
	calls = nil
	geteuid = func() int { return 1000 }
	mustCreate(t, f.w, f.path("b"), "x", Created)
	if len(calls) != 0 {
		t.Fatalf("chown as a user: %v", calls)
	}
	// An identical file found there is not chowned either.
	geteuid = func() int { return 0 }
	writeFile(t, f.path("c"), "x")
	mustCreate(t, f.w, f.path("c"), "x", AlreadyPresent)
	if len(calls) != 0 {
		t.Fatalf("chown of a present file: %v", calls)
	}
}

func mkfifoOrSkip(t *testing.T, p string) {
	t.Helper()
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
}

// A FIFO at the path, or swapped in between the look and the read, is
// refused without the writer blocking on it.
func TestAFIFOAtThePathIsRefusedWithoutBlocking(t *testing.T) {
	f := setup(t)
	p := f.path("fifo")
	mkfifoOrSkip(t, p)
	done := make(chan error, 1)
	go func() { _, err := f.w.Create(p, []byte("x"), "deployment:t1"); done <- err }()
	select {
	case err := <-done:
		refusal(t, err, "exists_not_ours")
	case <-time.After(10 * time.Second):
		t.Fatal("blocked on a FIFO")
	}

	// A regular file that becomes a FIFO between the Lstat and the open.
	q := f.path("same")
	writeFile(t, q, "x")
	replace(t, &hook, func(point, dir, base string) {
		if point == pointAfterLstat {
			os.Remove(filepath.Join(dir, base))
			if err := syscall.Mkfifo(filepath.Join(dir, base), 0o600); err != nil {
				t.Error(err)
			}
		}
	})
	go func() { _, err := f.w.Create(q, []byte("x"), "deployment:t1"); done <- err }()
	select {
	case err := <-done:
		refusal(t, err, "exists_not_ours")
	case <-time.After(10 * time.Second):
		t.Fatal("blocked on a FIFO swapped in")
	}

	// One of the agent's own files swapped for a FIFO before a removal.
	r := f.path("ours")
	hook = func(string, string, string) {}
	mustCreate(t, f.w, r, "x", Created)
	hook = func(point, dir, base string) {
		if point == pointAfterLstat {
			os.Remove(filepath.Join(dir, base))
			if err := syscall.Mkfifo(filepath.Join(dir, base), 0o600); err != nil {
				t.Error(err)
			}
		}
	}
	type result struct {
		got RemoveOutcome
		err error
	}
	rdone := make(chan result, 1)
	go func() { got, err := f.w.Remove(r); rdone <- result{got, err} }()
	select {
	case res := <-rdone:
		if res.err != nil || res.got != Changed {
			t.Fatalf("Remove = %q, %v", res.got, res.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Remove blocked on a FIFO")
	}
	if fi, err := os.Lstat(r); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("the FIFO went")
	}
}

// A file of the agent's it may not read now, a file not its own it may not
// read, and a directory it may not write: each is a typed refusal, the
// file is untouched and stays recorded, and the same request succeeds once
// access is back. The agent does not wait or retry.
func TestAFileTheAgentMayNotReadOrMoveIsRefusedTyped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads and moves whatever the mode says")
	}
	f := setup(t)
	p := f.path("d", "ours.txt")
	mustCreate(t, f.w, p, "payload", Created)
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	_, err := f.w.Create(p, []byte("new"), "deployment:t1")
	if r := refusal(t, err, "in_use"); !strings.Contains(r.Detail, "could not be read") {
		t.Fatalf("detail %q", r.Detail)
	}
	got, err := f.w.Remove(p)
	if r := refusal(t, err, "in_use"); got != "" || !strings.Contains(r.Detail, "could not be read") {
		t.Fatalf("Remove = %q, detail %q", got, r.Detail)
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if readString(t, p) != "payload" || len(f.manifest(t)) != 1 {
		t.Fatal("the file or its entry changed")
	}

	// The directory may not be written: no replace, no removal.
	d := filepath.Dir(p)
	if err := os.Chmod(d, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(d, 0o700) })
	_, err = f.w.Create(p, []byte("new"), "deployment:t1")
	if r := refusal(t, err, "in_use"); !strings.Contains(r.Detail, "could not be replaced") {
		t.Fatalf("detail %q", r.Detail)
	}
	_, err = f.w.Remove(p)
	if r := refusal(t, err, "in_use"); !strings.Contains(r.Detail, "could not be removed") {
		t.Fatalf("detail %q", r.Detail)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if names, _ := os.ReadDir(d); len(names) != 1 || readString(t, p) != "payload" {
		t.Fatalf("left in the directory: %v", names)
	}
	if got, err := f.w.Remove(p); err != nil || got != Removed {
		t.Fatalf("Remove with access back = %q, %v", got, err)
	}

	// A file not the agent's that it may not read is not used.
	q := f.path("theirs.txt")
	writeFile(t, q, "payload")
	if err := os.Chmod(q, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(q, 0o600) })
	_, err = f.w.Create(q, []byte("payload"), "deployment:t1")
	if r := refusal(t, err, "exists_not_ours"); !strings.Contains(r.Detail, "could not be read") {
		t.Fatalf("detail %q", r.Detail)
	}
	if len(f.manifest(t)) != 0 {
		t.Fatal("recorded")
	}
}

// A directory renamed into the place of one the agent just made, between
// the mkdir and the open, is not set up: not given 0700, not given an
// owner. It is refused unless it is an empty directory of the agent's own,
// which gives no one anything.
func TestADirectorySwappedInAfterTheMkdirIsNotSetUp(t *testing.T) {
	for name, swap := range map[string]func(t *testing.T, made string){
		"a directory with something in it": func(t *testing.T, made string) {
			other := made + "-other"
			if err := os.Mkdir(other, 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(other, "keep"), "x")
			if err := os.Rename(made, made+"-gone"); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(other, made); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(made, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"a link to a directory": func(t *testing.T, made string) {
			other := made + "-other"
			if err := os.Mkdir(other, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(made, made+"-gone"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, made); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			var chowned []string
			replace(t, &geteuid, func() int { return 0 })
			replace(t, &chownFile, func(d *os.File, _, _ int) error {
				chowned = append(chowned, d.Name())
				return nil
			})
			made := f.path("docs")
			replace(t, &hook, func(point, dir, base string) {
				if point == pointAfterMkdir && filepath.Join(dir, base) == made {
					swap(t, made)
				}
			})
			_, err := f.w.Create(filepath.Join(made, "notes.txt"), []byte("x"), "deployment:t1")
			refusal(t, err, "denied")
			if len(chowned) != 0 {
				t.Fatalf("chowned %v", chowned)
			}
			target := made
			if fi, _ := os.Lstat(made); fi != nil && fi.Mode()&os.ModeSymlink != 0 {
				target = made + "-other"
			}
			fi, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o755 {
				t.Fatalf("the swapped-in directory is now %v", fi.Mode().Perm())
			}
			if len(f.manifest(t)) != 0 {
				t.Fatal("recorded")
			}
		})
	}
}

// A directory the agent made that is not the agent's own (another account
// put one there in the race) is refused.
func TestADirectoryNotTheAgentsOwnIsNotSetUp(t *testing.T) {
	f := setup(t)
	replace(t, &agentUID, func() int { return os.Geteuid() + 1 })
	_, err := f.w.Create(f.path("docs", "notes.txt"), []byte("x"), "deployment:t1")
	refusal(t, err, "denied")
}

// A link swapped in at a recorded path, before the look or between the look
// and the open, never has its target's times changed, and is not read.
func TestSetTimesNeverFollowsALinkSwappedIn(t *testing.T) {
	for _, when := range []string{"before the look", "after the look"} {
		t.Run(when, func(t *testing.T) {
			f := setup(t)
			p := f.path("notes.txt")
			mustCreate(t, f.w, p, "x", Created)
			target := f.path("target.txt")
			writeFile(t, target, "x")
			old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
			if err := os.Chtimes(target, old, old); err != nil {
				t.Fatal(err)
			}
			swap := func() {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				symlinkOrSkip(t, target, p)
			}
			if when == "before the look" {
				swap()
			} else {
				replace(t, &hook, func(point, _, _ string) {
					if point == pointAfterLstat {
						hook = func(string, string, string) {}
						swap()
					}
				})
			}
			err := f.w.SetTimes(p, time.Now(), time.Now())
			refusal(t, err, "not_regular")
			if fi, _ := os.Stat(target); !fi.ModTime().Equal(old) {
				t.Fatal("the link's target was given new times")
			}
		})
	}
}

// A FIFO swapped in between the look and the open does not block a probe.
func TestProbesDoNotBlockOnAFIFOSwappedIn(t *testing.T) {
	for name, probe := range map[string]func(w *Writer, p string) error{
		"SetTimes":  func(w *Writer, p string) error { return w.SetTimes(p, time.Now(), time.Now()) },
		"Stat":      func(w *Writer, p string) error { _, err := w.Stat(p); return err },
		"ReadProbe": func(w *Writer, p string) error { return w.ReadProbe(p) },
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			p := f.path("notes.txt")
			mustCreate(t, f.w, p, "x", Created)
			replace(t, &hook, func(point, _, _ string) {
				if point == pointAfterLstat {
					hook = func(string, string, string) {}
					if err := os.Remove(p); err != nil {
						t.Fatal(err)
					}
					mkfifoOrSkip(t, p)
				}
			})
			done := make(chan error, 1)
			go func() { done <- probe(f.w, p) }()
			select {
			case err := <-done:
				refusal(t, err, "not_regular")
			case <-time.After(5 * time.Second):
				t.Fatal("the probe blocked on the FIFO")
			}
		})
	}
}

// A directory the agent may not look into: Gone answers a typed refusal,
// not the system's text.
func TestGoneRefusesTypedWhereItCannotLook(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root looks into any directory")
	}
	f := setup(t)
	locked := f.path("locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	for _, p := range []string{filepath.Join(locked, "x"), filepath.Join(locked, "sub", "x")} {
		got, err := f.w.Gone(p)
		if got {
			t.Fatal("gone")
		}
		var r *Refusal
		if !errors.As(err, &r) {
			t.Fatalf("%s: %v (%T), want a refusal", p, err, err)
		}
		if strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("the system's text: %v", err)
		}
	}
}

// The parent is checked again once resolved, against the agent's own and
// the run-time denied directories too, not only the rule: a parent made a
// link into one of them after the first checks (here, while the second
// check runs) is refused, and nothing is written there.
func TestAParentSwappedIntoAnAgentOnlyDirectoryAfterTheChecksIsRefused(t *testing.T) {
	for _, into := range []string{"state", "exe"} {
		t.Run(into, func(t *testing.T) {
			f := setup(t)
			exe := filepath.Join(f.tmp, "exe")
			if err := os.Mkdir(exe, 0o700); err != nil {
				t.Fatal(err)
			}
			target := f.state
			if into == "exe" {
				target = exe
			}
			drop := f.path("drop")
			if err := os.Mkdir(drop, 0o700); err != nil {
				t.Fatal(err)
			}
			calls, swapped := 0, false
			replace(t, &extraDenied, func() []string {
				calls++
				if calls == 2 && !swapped {
					swapped = true
					if err := os.Rename(drop, drop+".old"); err != nil {
						t.Error(err)
					}
					if err := os.Symlink(target, drop); err != nil {
						t.Error(err)
					}
				}
				return []string{exe}
			})
			_, err := f.w.Create(filepath.Join(drop, "x"), []byte("x"), "deployment:t1")
			if !swapped {
				t.Fatalf("the parent was not swapped (%d checks)", calls)
			}
			refusal(t, err, "denied")
			if _, err := os.Lstat(filepath.Join(target, "x")); !os.IsNotExist(err) {
				t.Fatalf("written into %s: %v", into, err)
			}
		})
	}
}
