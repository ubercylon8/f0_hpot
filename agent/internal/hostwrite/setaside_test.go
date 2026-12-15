// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// reached records every directory the writer opens or resolves on the way
// to a file (the walk that follows no link, and link resolution).
type reached struct {
	mu   sync.Mutex
	dirs []string
}

func watchReached(t *testing.T) *reached {
	t.Helper()
	r := &reached{}
	prev := hook
	replace(t, &hook, func(point, dir, base string) {
		if point == pointOpenDir || point == pointResolveDir {
			r.mu.Lock()
			r.dirs = append(r.dirs, dir)
			r.mu.Unlock()
		}
		prev(point, dir, base)
	})
	return r
}

func (r *reached) under(dir string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, d := range r.dirs {
		if d == dir || strings.HasPrefix(d, dir+string(filepath.Separator)) {
			out = append(out, d)
		}
	}
	return out
}

func (r *reached) reset() { r.mu.Lock(); r.dirs = nil; r.mu.Unlock() }

// A recorded file whose path the rule now denies (here: its directory came
// onto the agent's PATH between two runs) is set aside: the manifest is
// still read, the entry is kept and counted, logged once at the start, and
// every operation on it is refused denied without reaching the path. The
// other entries work as before.
func TestARecordedPathNowDeniedIsSetAside(t *testing.T) {
	f := setup(t)
	aside, ok := f.path("aside", "x.txt"), f.path("ok", "y.txt")
	mustCreate(t, f.w, aside, "x", Created)
	mustCreate(t, f.w, ok, "y", Created)
	asideDir := filepath.Dir(aside)
	before, err := os.Stat(aside)
	if err != nil {
		t.Fatal(err)
	}

	replace(t, &pathDenied, func() []string { return []string{asideDir} })
	var logs bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&logs)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })
	r := watchReached(t)
	w := f.open() // a new run
	if st := w.Status(); st.State != "ok" || st.Entries != 2 || !strings.Contains(st.Error, "1 recorded file") {
		t.Fatalf("status %+v; want ok, 2 entries, a note of the one set aside", st)
	}
	if n := strings.Count(logs.String(), aside); n != 1 {
		t.Fatalf("the set-aside path is logged %d times at the start; want once:\n%s", n, logs.String())
	}
	if got := r.under(asideDir); len(got) != 0 {
		t.Fatalf("opening the writer reached %q", got)
	}

	setAside := func(what string, err error) {
		t.Helper()
		rf := refusal(t, err, "denied")
		if !strings.Contains(rf.Detail, "now a refused location") || !strings.Contains(rf.Detail, "left where it is") {
			t.Errorf("%s: detail %q", what, rf.Detail)
		}
	}
	r.reset()
	_, err = w.Create(aside, []byte("x"), "deployment:t1")
	setAside("Create, the same bytes", err)
	_, err = w.Create(aside, []byte("other"), "deployment:t1")
	setAside("Create, other bytes", err)
	out, err := w.Remove(aside)
	setAside("Remove", err)
	if out != "" {
		t.Errorf("Remove answered %q", out)
	}
	setAside("SetTimes", w.SetTimes(aside, time.Now(), time.Now()))
	_, err = w.Stat(aside)
	setAside("Stat", err)
	setAside("ReadProbe", w.ReadProbe(aside))
	g, err := w.Gone(aside)
	setAside("Gone", err)
	if g {
		t.Error("Gone answered true")
	}
	if w.Owns(aside) {
		t.Error("Owns answered true")
	}
	if got := r.under(asideDir); len(got) != 0 {
		t.Fatalf("the operations reached %q", got)
	}
	// Through a link to its directory: refused once resolved, and left.
	link := f.path("to-aside")
	symlinkOrSkip(t, asideDir, link)
	_, err = w.Remove(filepath.Join(link, "x.txt"))
	refusal(t, err, "denied")
	after, err := os.Stat(aside)
	if err != nil || !after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() {
		t.Fatalf("the set-aside file changed: %v", err)
	}
	holdsBytes(t, aside, "x")

	// The other entry works as before.
	if err := w.SetTimes(ok, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Stat(ok); err != nil {
		t.Fatal(err)
	}
	if out, err := w.Remove(ok); err != nil || out != Removed {
		t.Fatalf("Remove of the other entry: %q %v", out, err)
	}
	mustCreate(t, w, f.path("ok", "z.txt"), "z", Created)

	// Never dropped, even with its file gone: the record is the only trace.
	if err := os.Remove(aside); err != nil {
		t.Fatal(err)
	}
	r.reset()
	w = f.open()
	if !manifestHas(f.manifest(t), aside) {
		t.Fatal("the set-aside entry was dropped")
	}
	if got := r.under(asideDir); len(got) != 0 {
		t.Fatalf("opening the writer reached %q", got)
	}
}

// A leftover beside a set-aside entry is neither looked at nor forgotten.
func TestALeftoverOfASetAsideEntryIsKept(t *testing.T) {
	f := setup(t)
	aside := f.path("aside", "x.txt")
	mustCreate(t, f.w, aside, "x", Created)
	entries := f.manifest(t)
	entries[0].Leftover, entries[0].LeftoverSHA256 = aside+".0123abcd.tmp", entries[0].SHA256
	data, err := encodeManifest(entries)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.keys, ManifestName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(aside+".0123abcd.tmp", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	replace(t, &pathDenied, func() []string { return []string{filepath.Dir(aside)} })
	r := watchReached(t)
	f.open()
	if got := r.under(filepath.Dir(aside)); len(got) != 0 {
		t.Fatalf("reached %q", got)
	}
	if _, err := os.Stat(aside + ".0123abcd.tmp"); err != nil {
		t.Fatalf("the leftover was removed: %v", err)
	}
	if e := f.manifest(t); len(e) != 1 || e[0].Leftover == "" {
		t.Fatalf("the leftover's record was cleared: %+v", e)
	}
}

func manifestHas(entries []Entry, p string) bool {
	for _, e := range entries {
		if e.Path == p {
			return true
		}
	}
	return false
}

func holdsBytes(t *testing.T, p, want string) {
	t.Helper()
	got, err := os.ReadFile(p)
	if err != nil || string(got) != want {
		t.Fatalf("%s holds %q (%v); want %q", p, got, err, want)
	}
}
