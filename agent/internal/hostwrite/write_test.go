// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/decoyhash"
	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

// fixture is a writer over a key store in a temporary state directory, with
// a home directory beside it. Every path is resolved (on a Mac the temporary
// directory is behind /var → /private/var), so the paths the tests compare
// are the ones the writer records.
type fixture struct {
	tmp, state, keys, home string
	w                      *Writer
}

func setup(t *testing.T) *fixture {
	t.Helper()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{tmp: tmp, state: filepath.Join(tmp, "state"), home: filepath.Join(tmp, "home")}
	f.keys = filepath.Join(f.state, "keys")
	for _, d := range []string{f.keys, f.home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	replace(t, &extraDenied, func() []string { return nil })
	replace(t, &pathDenied, func() []string { return nil })
	replace(t, &userHomeDir, func() (string, error) { return f.home, nil })
	f.w = f.open()
	return f
}

// open is a new writer over the same store: a restart.
func (f *fixture) open() *Writer { return Open(keystore.OpenSized(f.keys, MaxManifestBytes)) }

func (f *fixture) path(parts ...string) string {
	return filepath.Join(append([]string{f.home}, parts...)...)
}

func (f *fixture) manifest(t *testing.T) []Entry {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.keys, ManifestName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	entries, err := parseManifest(data, PlatformOf(runtime.GOOS))
	if err != nil {
		t.Fatalf("the manifest on disk does not parse: %v", err)
	}
	return entries
}

func replace[T any](t *testing.T, v *T, with T) {
	t.Helper()
	old := *v
	*v = with
	t.Cleanup(func() { *v = old })
}

func refusal(t *testing.T, err error, reason string) *Refusal {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("error %v (%T), want a refusal %s", err, err, reason)
	}
	if r.Reason != reason {
		t.Fatalf("refusal %q (%s), want %q", r.Reason, r.Detail, reason)
	}
	return r
}

func mustCreate(t *testing.T, w *Writer, p, data string, want Outcome) {
	t.Helper()
	got, err := w.Create(p, []byte(data), "deployment:t1")
	if err != nil || got != want {
		t.Fatalf("Create(%s) = %q, %v; want %q", p, got, err, want)
	}
}

func writeFile(t *testing.T, p, data string) os.FileInfo {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o640); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

// untouched fails unless p still has the bytes, mode and mtime it had.
func untouched(t *testing.T, p, data string, before os.FileInfo) {
	t.Helper()
	got, err := os.ReadFile(p)
	if err != nil || string(got) != data {
		t.Fatalf("%s: %q %v, want %q", p, got, err, data)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(fi, before) || fi.Mode() != before.Mode() || !fi.ModTime().Equal(before.ModTime()) {
		t.Fatalf("%s changed: mode %v→%v mtime %v→%v same %v", p, before.Mode(), fi.Mode(), before.ModTime(), fi.ModTime(), os.SameFile(fi, before))
	}
	if uid, gid, ok := ownerOf(before); ok {
		if u2, g2, _ := ownerOf(fi); u2 != uid || g2 != gid {
			t.Fatalf("%s: owner %d:%d → %d:%d", p, uid, gid, u2, g2)
		}
	}
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
}

func readString(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCreateWritesOnlyWhereNothingIs(t *testing.T) {
	f := setup(t)
	p := f.path("notes.txt")
	mustCreate(t, f.w, p, "one", Created)
	mustCreate(t, f.w, p, "one", Unchanged)
	mustCreate(t, f.w, p, "two", Replaced)
	if got := readString(t, p); got != "two" {
		t.Fatalf("after replace: %q", got)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
	entries := f.manifest(t)
	if len(entries) != 1 || entries[0].SHA256 != decoyhash.Of([]byte("two")) || entries[0].Kind != KindCreated {
		t.Fatalf("manifest %+v", entries)
	}
	// Nothing left beside it: no temp file from the replace.
	names, _ := os.ReadDir(f.home)
	if len(names) != 1 {
		t.Fatalf("the home holds %v", names)
	}
	if !f.w.Owns(p) {
		t.Fatal("Owns is false for a file the writer created")
	}
}

func TestCreateRefusesAFileItDidNotCreate(t *testing.T) {
	f := setup(t)
	p := f.path("theirs.txt")
	before := writeFile(t, p, "theirs")
	_, err := f.w.Create(p, []byte("ours"), "deployment:t1")
	r := refusal(t, err, "exists_not_ours")
	want := "a file is at " + p + " that this agent did not create; it is used only while its bytes are exactly what was asked for, and is never overwritten or removed by the agent: delete it on the host or choose another path"
	if r.Detail != want {
		t.Fatalf("detail %q", r.Detail)
	}
	untouched(t, p, "theirs", before)
	if len(f.manifest(t)) != 0 || f.w.Owns(p) {
		t.Fatal("a file the agent did not create was recorded")
	}
}

func TestAnIdenticalFileIsPresentNotCreated(t *testing.T) {
	f := setup(t)
	p := f.path("same.txt")
	before := writeFile(t, p, "payload")
	for range 2 {
		mustCreate(t, f.w, p, "payload", AlreadyPresent)
		untouched(t, p, "payload", before)
	}
	entries := f.manifest(t)
	if len(entries) != 1 || entries[0].Kind != KindPresent || entries[0].Path != p {
		t.Fatalf("manifest %+v", entries)
	}
	if f.w.Owns(p) {
		t.Fatal("a present file is owned")
	}
	// After a restart it is still present, not the agent's.
	mustCreate(t, f.open(), p, "payload", AlreadyPresent)
	if e := f.manifest(t); len(e) != 1 || e[0].Kind != KindPresent {
		t.Fatalf("after a restart: %+v", e)
	}
}

func TestAPresentFileIsNeverOverwritten(t *testing.T) {
	f := setup(t)
	p := f.path("same.txt")
	before := writeFile(t, p, "payload")
	mustCreate(t, f.w, p, "payload", AlreadyPresent)
	_, err := f.w.Create(p, []byte("other"), "deployment:t2")
	refusal(t, err, "exists_not_ours")
	untouched(t, p, "payload", before)
	if e := f.manifest(t); len(e) != 1 || e[0].Kind != KindPresent || e[0].SHA256 != decoyhash.Of([]byte("payload")) {
		t.Fatalf("manifest %+v", e)
	}
}

func TestAPresentFileIsNotRemoved(t *testing.T) {
	f := setup(t)
	p := f.path("same.txt")
	before := writeFile(t, p, "payload")
	mustCreate(t, f.w, p, "payload", AlreadyPresent)
	got, err := f.w.Remove(p)
	if got != NotOurs {
		t.Fatalf("Remove = %q", got)
	}
	r := refusal(t, err, "exists_not_ours")
	if r.Detail != p+" was present before the agent was asked to write it; left in place" {
		t.Fatalf("detail %q", r.Detail)
	}
	untouched(t, p, "payload", before)
	if e := f.manifest(t); len(e) != 1 || e[0].Kind != KindPresent {
		t.Fatalf("manifest %+v", e)
	}
}

func TestAnIdenticalLinkIsNotPresent(t *testing.T) {
	f := setup(t)
	target := filepath.Join(f.tmp, "elsewhere.txt")
	before := writeFile(t, target, "payload")
	sym := f.path("sym.txt")
	symlinkOrSkip(t, target, sym)
	_, err := f.w.Create(sym, []byte("payload"), "deployment:t1")
	refusal(t, err, "exists_not_ours")

	hard := f.path("hard.txt")
	if err := os.Link(target, hard); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	_, err = f.w.Create(hard, []byte("payload"), "deployment:t1")
	refusal(t, err, "exists_not_ours")
	before, _ = os.Lstat(target) // the link count changed; the bytes did not
	untouched(t, target, "payload", before)
	if len(f.manifest(t)) != 0 {
		t.Fatal("a link was recorded")
	}
}

func TestCreateRefusesAFileChangedSinceWritten(t *testing.T) {
	f := setup(t)
	p := f.path("notes.txt")
	mustCreate(t, f.w, p, "abcdef", Created)
	if err := os.WriteFile(p, []byte("abcdeX"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"abcdef", "new"} {
		_, err := f.w.Create(p, []byte(data), "deployment:t1")
		refusal(t, err, "changed_since_written")
	}
	if got := readString(t, p); got != "abcdeX" {
		t.Fatalf("the changed bytes went: %q", got)
	}
}

func TestCreateNeverFollowsALinkAtThePath(t *testing.T) {
	f := setup(t)
	target := filepath.Join(f.tmp, "outside.txt")
	before := writeFile(t, target, "outside")
	link := f.path("link.txt")
	symlinkOrSkip(t, target, link)
	_, err := f.w.Create(link, []byte("ours"), "deployment:t1")
	refusal(t, err, "exists_not_ours")
	untouched(t, target, "outside", before)
	// A dangling link too: the create must not make its target.
	dangling := f.path("dangling.txt")
	symlinkOrSkip(t, filepath.Join(f.tmp, "made-through-a-link"), dangling)
	_, err = f.w.Create(dangling, []byte("ours"), "deployment:t1")
	refusal(t, err, "exists_not_ours")
	if _, err := os.Lstat(filepath.Join(f.tmp, "made-through-a-link")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a dangling link was followed (%v)", err)
	}
}

func TestAHardLinkedFileIsNotOurs(t *testing.T) {
	f := setup(t)
	p := f.path("notes.txt")
	mustCreate(t, f.w, p, "ours", Created)
	other := filepath.Join(f.tmp, "other.txt")
	if err := os.Link(p, other); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	_, err := f.w.Create(p, []byte("new"), "deployment:t1")
	refusal(t, err, "not_regular")
	got, err := f.w.Remove(p)
	if err != nil || got != Changed {
		t.Fatalf("Remove = %q, %v; want changed", got, err)
	}
	for _, q := range []string{p, other} {
		if readString(t, q) != "ours" {
			t.Fatalf("%s was written", q)
		}
	}
}

func TestCreateResolvesTheParentAndRechecks(t *testing.T) {
	f := setup(t)
	denied := filepath.Join(f.tmp, "denied")
	if err := os.Mkdir(denied, 0o700); err != nil {
		t.Fatal(err)
	}
	replace(t, &extraDenied, func() []string { return []string{denied} })
	notes := f.path("notes")
	symlinkOrSkip(t, denied, notes)
	_, err := f.w.Create(filepath.Join(notes, "x"), []byte("x"), "deployment:t1")
	r := refusal(t, err, "denied")
	if !strings.Contains(r.Detail, "resolves to") {
		t.Fatalf("detail %q", r.Detail)
	}
	// The same through a missing directory below the link: nothing is made.
	_, err = f.w.Create(filepath.Join(notes, "a", "b", "x"), []byte("x"), "deployment:t1")
	refusal(t, err, "denied")
	if names, _ := os.ReadDir(denied); len(names) != 0 {
		t.Fatalf("written in the denied directory: %v", names)
	}
	// The deny list's own entries are refused before anything is resolved.
	_, err = f.w.Create(filepath.Join(f.home, ".ssh", "authorized_keys"), []byte("x"), "deployment:t1")
	refusal(t, err, "denied")
	if _, err := os.Lstat(filepath.Join(f.home, ".ssh")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a directory was made for a denied path")
	}
}

func TestParentsAreMadeOnlyInsideAHome(t *testing.T) {
	f := setup(t)
	p := f.path("a", "b", "f")
	mustCreate(t, f.w, p, "x", Created)
	for _, d := range []string{f.path("a"), f.path("a", "b")} {
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() {
			t.Fatalf("%s: %v %v", d, fi, err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s: mode %v", d, fi.Mode().Perm())
		}
	}
	elsewhere := filepath.Join(f.tmp, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, ok := homeOf(PlatformOf(runtime.GOOS), elsewhere, f.home); ok {
		t.Skipf("the temporary directory %s is inside a home on this machine", elsewhere)
	}
	_, err := f.w.Create(filepath.Join(elsewhere, "a", "f"), []byte("x"), "deployment:t1")
	refusal(t, err, "parent_outside_home")
	if names, _ := os.ReadDir(elsewhere); len(names) != 0 {
		t.Fatalf("made %v outside a home", names)
	}
	// An existing directory outside a home is fine: only making one is not.
	mustCreate(t, f.w, filepath.Join(elsewhere, "f"), "x", Created)
}

func TestTheManifestIs0600AndRecordsEachWrite(t *testing.T) {
	f := setup(t)
	p := f.path("notes.txt")
	start := time.Now().Add(-time.Second)
	if _, err := f.w.Create(p, []byte("payload"), "breadcrumb:bc_1"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(f.keys, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("manifest mode %v", fi.Mode().Perm())
	}
	e := f.manifest(t)
	if len(e) != 1 || e[0].Path != p || e[0].SHA256 != decoyhash.Of([]byte("payload")) || e[0].Origin != "breadcrumb:bc_1" ||
		e[0].Kind != KindCreated || e[0].Created.Before(start) {
		t.Fatalf("manifest %+v", e)
	}
	if st := f.w.Status(); st.State != "ok" || st.Entries != 1 {
		t.Fatalf("status %+v", st)
	}
	if _, err := f.w.Create(f.path("x"), []byte("x"), ""); err == nil {
		t.Fatal("an empty origin was taken")
	}
}

func TestATruncatedManifestRefusesEveryWrite(t *testing.T) {
	f := setup(t)
	p := f.path("notes.txt")
	mustCreate(t, f.w, p, "payload", Created)
	mustCreate(t, f.w, f.path("more.txt"), "payload", Created)
	mp := filepath.Join(f.keys, ManifestName)
	full, err := os.ReadFile(mp)
	if err != nil {
		t.Fatal(err)
	}
	half := full[:len(full)/2]
	if err := os.WriteFile(mp, half, 0o600); err != nil {
		t.Fatal(err)
	}
	w := f.open()
	st := w.Status()
	if st.State != "unreadable" || !strings.Contains(st.Error, ManifestName) {
		t.Fatalf("status %+v", st)
	}
	if strings.Contains(st.Error, "notes") || strings.Contains(st.Error, "payload") {
		t.Fatalf("the error repeats the manifest's content: %q", st.Error)
	}
	_, err = w.Create(f.path("new.txt"), []byte("x"), "deployment:t1")
	refusal(t, err, "manifest_unreadable")
	_, err = w.Remove(p)
	refusal(t, err, "manifest_unreadable")
	if w.Owns(p) {
		t.Fatal("an unreadable manifest owns a file")
	}
	if got, _ := os.ReadFile(mp); !bytes.Equal(got, half) {
		t.Fatal("the manifest was rewritten")
	}
	if _, err := os.Lstat(f.path("new.txt")); !errors.Is(err, os.ErrNotExist) || readString(t, p) != "payload" {
		t.Fatal("a file was touched")
	}
}

func TestALostManifestKnowsNothing(t *testing.T) {
	f := setup(t)
	p := f.path("notes.txt")
	mustCreate(t, f.w, p, "payload", Created)
	before, _ := os.Lstat(p)
	if err := os.Remove(filepath.Join(f.keys, ManifestName)); err != nil {
		t.Fatal(err)
	}
	w := f.open()
	if st := w.Status(); st.State != "ok" || st.Entries != 0 {
		t.Fatalf("status %+v", st)
	}
	mustCreate(t, w, p, "payload", AlreadyPresent)
	if e := f.manifest(t); len(e) != 1 || e[0].Kind != KindPresent {
		t.Fatalf("manifest %+v", e)
	}
	_, err := w.Create(p, []byte("other"), "deployment:t1")
	refusal(t, err, "exists_not_ours")
	if got, _ := w.Remove(p); got != NotOurs {
		t.Fatalf("Remove = %q", got)
	}
	untouched(t, p, "payload", before)
}

func TestTheManifestStopsAt256(t *testing.T) {
	f := setup(t)
	for i := range MaxEntries {
		mustCreate(t, f.w, f.path(fmt.Sprintf("f%03d", i)), "x", Created)
	}
	if st := f.w.Status(); st.State != "full" || st.Entries != MaxEntries {
		t.Fatalf("status %+v", st)
	}
	_, err := f.w.Create(f.path("one-more"), []byte("x"), "deployment:t1")
	r := refusal(t, err, "manifest_full")
	if r.Detail != "256 files written by this agent are recorded; retire or delete some" {
		t.Fatalf("detail %q", r.Detail)
	}
	if _, err := os.Lstat(f.path("one-more")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file was made at the cap")
	}
	// An identical file is not recorded either at the cap.
	writeFile(t, f.path("present"), "x")
	_, err = f.w.Create(f.path("present"), []byte("x"), "deployment:t1")
	refusal(t, err, "manifest_full")
	// A recorded path is still written at the cap.
	mustCreate(t, f.w, f.path("f000"), "y", Replaced)
	// Deleting one on the host makes room; nothing was evicted.
	if err := os.Remove(f.path("f001")); err != nil {
		t.Fatal(err)
	}
	mustCreate(t, f.w, f.path("one-more"), "x", Created)
	e := f.manifest(t)
	if len(e) != MaxEntries {
		t.Fatalf("%d entries", len(e))
	}
	for _, x := range e {
		if x.Path == f.path("f001") {
			t.Fatal("the deleted file is still recorded")
		}
	}
}

func TestRemoveDeletesOnlyAnUnchangedFileOfItsOwn(t *testing.T) {
	f := setup(t)
	ours, changed, gone, theirs := f.path("ours"), f.path("changed"), f.path("gone"), f.path("theirs")
	for _, p := range []string{ours, changed, gone} {
		mustCreate(t, f.w, p, "payload", Created)
	}
	if err := os.WriteFile(changed, []byte("edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	writeFile(t, theirs, "payload")
	for _, c := range []struct {
		path string
		want RemoveOutcome
	}{{ours, Removed}, {changed, Changed}, {gone, Missing}, {theirs, NotOurs}, {f.path("never"), NotOurs}} {
		got, err := f.w.Remove(c.path)
		if err != nil || got != c.want {
			t.Errorf("Remove(%s) = %q, %v; want %q", filepath.Base(c.path), got, err, c.want)
		}
	}
	if _, err := os.Lstat(ours); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ours is still there")
	}
	if readString(t, changed) != "edited" || readString(t, theirs) != "payload" {
		t.Fatal("a file that was not ours, or changed, was touched")
	}
	e := f.manifest(t)
	if len(e) != 1 || e[0].Path != changed {
		t.Fatalf("manifest %+v: only the changed file should stay recorded", e)
	}
	// A second removal of ours: it is no longer recorded.
	if got, err := f.w.Remove(ours); err != nil || got != NotOurs {
		t.Fatalf("Remove again = %q, %v", got, err)
	}
	names, _ := os.ReadDir(f.home)
	if len(names) != 2 {
		t.Fatalf("left in the home: %v (no temp file may stay)", names)
	}
}

func TestUnavailableRefusesEverything(t *testing.T) {
	setup(t)
	w := Unavailable("no state directory")
	if st := w.Status(); st.State != "unavailable" || st.Error != "no state directory" || st.Entries != 0 {
		t.Fatalf("status %+v", st)
	}
	p := filepath.Join(t.TempDir(), "x")
	_, err := w.Create(p, []byte("x"), "deployment:t1")
	refusal(t, err, "unavailable")
	_, err = w.Remove(p)
	refusal(t, err, "unavailable")
	if w.Owns(p) {
		t.Fatal("an unavailable writer owns a file")
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("written")
	}
	if Open(nil).Status().State != "unavailable" {
		t.Fatal("a writer without a store is available")
	}
	long := Unavailable(strings.Repeat("é", 400)).Status().Error
	if len(long) > 500 || !strings.HasPrefix(strings.Repeat("é", 400), long) {
		t.Fatalf("an error of %d bytes", len(long))
	}
}

// The agent's own directories, whatever they are on this host, after links
// are resolved: the state directory (and the key store in it) the writer
// was opened over, and extraDenied's (the executable's directory; on
// Windows the system's own).
func TestTheAgentsOwnDirectoriesAreRefused(t *testing.T) {
	f := setup(t)
	for _, p := range []string{filepath.Join(f.state, "x"), filepath.Join(f.keys, "x"), filepath.Join(f.keys, ManifestName)} {
		_, err := f.w.Create(p, []byte("x"), "deployment:t1")
		refusal(t, err, "denied")
	}
	exeReal := filepath.Join(f.tmp, "exe-real")
	if err := os.Mkdir(exeReal, 0o700); err != nil {
		t.Fatal(err)
	}
	exeLink := filepath.Join(f.tmp, "exe-link")
	symlinkOrSkip(t, exeReal, exeLink)
	// The denied directory named through a link refuses its real path, and
	// the real one refuses a path through the link.
	replace(t, &extraDenied, func() []string { return []string{exeLink} })
	_, err := f.w.Create(filepath.Join(exeReal, "x"), []byte("x"), "deployment:t1")
	refusal(t, err, "denied")
	replace(t, &extraDenied, func() []string { return []string{exeReal} })
	_, err = f.w.Create(filepath.Join(exeLink, "x"), []byte("x"), "deployment:t1")
	refusal(t, err, "denied")
	// A state directory reached through a link is refused by its real path.
	stateLink := filepath.Join(f.tmp, "state-link")
	symlinkOrSkip(t, f.state, stateLink)
	w := Open(keystore.OpenSized(filepath.Join(stateLink, "keys"), MaxManifestBytes))
	_, err = w.Create(filepath.Join(f.state, "y"), []byte("x"), "deployment:t1")
	refusal(t, err, "denied")
	if names, _ := os.ReadDir(exeReal); len(names) != 0 {
		t.Fatalf("written: %v", names)
	}
}

func TestRuntimeDeniedDirectories(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("no executable path: %v", err)
	}
	got := runtimeDenied(runtime.GOOS, os.Getenv, exe)
	if !contains(got, filepath.Dir(exe)) {
		t.Fatalf("%v does not hold the executable's directory", got)
	}
	env := map[string]string{
		"SystemRoot":         `D:\Win`,
		"ProgramFiles":       `D:\Apps`,
		"ProgramFiles(x86)":  `D:\Apps32`,
		"ProgramW6432":       `D:\Apps`,
		"ProgramData":        `E:\Shared Data`,
		"NotDeniedVariable1": `C:\x`,
	}
	got = runtimeDenied("windows", func(k string) string { return env[k] }, `F:\tools\agent.exe`)
	for _, want := range []string{`D:\Win`, `D:\Apps`, `D:\Apps32`, `E:\Shared Data\f0-deception`, `E:\Shared Data\ssh`,
		`E:\Shared Data\Microsoft\Windows\Start Menu\Programs\StartUp`, `F:\tools`} {
		if !contains(got, want) {
			t.Errorf("%v does not hold %s", got, want)
		}
	}
	// Unset variables add nothing (an empty prefix would deny everything).
	for _, d := range runtimeDenied("windows", func(string) string { return "" }, "") {
		if d == "" || d == "." {
			t.Fatalf("an empty prefix: %q", d)
		}
	}
	// On Windows the prefixes match on any drive.
	if !deniedBy("windows", `C:\Win\system32\x`, `D:\Win`) || deniedBy("windows", `C:\Window\x`, `D:\Win`) {
		t.Fatal("drive-independent matching")
	}
}

// Every directory on the agent's PATH is refused, on every platform: a
// file created there is a program a user or a service (running as root or
// SYSTEM) runs by name. An entry named through a link refuses its real
// path; the refusal says it is the PATH.
func TestADirectoryOnTheAgentsPathIsRefused(t *testing.T) {
	f := setup(t)
	real := f.path("tools", "cmds")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := f.path("cmds-link")
	symlinkOrSkip(t, real, link)
	other := f.path("tools", "other")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	sep := string(os.PathListSeparator)
	t.Setenv("PATH", "relative"+sep+sep+link+sep+filepath.Join(f.home, "tools", "x")+string(filepath.Separator)+".."+string(filepath.Separator)+"other")
	replace(t, &pathDenied, func() []string { return pathDirs(runtime.GOOS, os.Getenv("PATH")) })
	for _, p := range []string{filepath.Join(real, "x"), filepath.Join(link, "y"), filepath.Join(other, "z")} {
		_, err := f.w.Create(p, []byte("x"), "deployment:t1")
		r := refusal(t, err, "denied")
		if !strings.Contains(r.Detail, "PATH") {
			t.Errorf("%s: detail %q does not say it is the PATH", p, r.Detail)
		}
	}
	// A directory beside them is not refused.
	if _, err := f.w.Create(f.path("tools", "x.txt"), []byte("x"), "deployment:t1"); err != nil {
		t.Fatal(err)
	}
	if names, _ := os.ReadDir(real); len(names) != 0 {
		t.Fatalf("written: %v", names)
	}
}

func TestPathDirs(t *testing.T) {
	for _, c := range []struct {
		goos, env string
		want      []string
	}{
		{"linux", "/usr/local/bin::rel/bin:/home/a/.local/share/../bin:/opt/tool/bin/:.", []string{"/usr/local/bin", "/home/a/.local/share/../bin", "/home/a/.local/bin", "/opt/tool/bin"}},
		{"darwin", "/opt/homebrew/bin:/usr/bin", []string{"/opt/homebrew/bin", "/usr/bin"}},
		{"windows", `C:\Tools\bin;;relative\dir;"D:\Quoted Dir\x";\\server\share\bin;E:\Go\bin\;F:;G:\`, []string{`C:\Tools\bin`, `D:\Quoted Dir\x`, `E:\Go\bin`, `G:\`}},
		{"windows", `C:\Tools\x\..\bin;c:/a//b/./c/;D:\..\..\e;F:\x\..`, []string{`C:\Tools\x\..\bin`, `C:\Tools\bin`, `c:/a//b/./c`, `c:\a\b\c`, `D:\..\..\e`, `D:\e`, `F:\x\..`, `F:\`}},
		{"linux", "", nil},
	} {
		got := pathDirs(c.goos, c.env)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s %q: %q; want %q", c.goos, c.env, got, c.want)
		}
	}
}

func TestHomeOf(t *testing.T) {
	for _, c := range []struct {
		platform, dir, agentHome, want string
	}{
		{"unix", "/home/alice/Documents", "", "/home/alice"},
		{"unix", "/home/alice", "", "/home/alice"},
		{"unix", "/root/x", "", "/root"},
		{"unix", "/var/home/alice/x", "", "/var/home/alice"},
		{"unix", "/var/homes/alice/x", "", ""},
		{"unix", "/home", "", ""},
		{"unix", "/srv/x", "", ""},
		{"unix", "/HOME/alice", "", ""},
		{"unix", "/srv/agent/x", "/srv/agent", "/srv/agent"},
		{"unix", "/srv/agentx/y", "/srv/agent", ""},
		{"darwin", "/Users/alice/Documents", "", "/Users/alice"},
		{"darwin", "/users/alice", "", "/users/alice"},
		{"darwin", "/Users/Shared/x", "", ""},
		{"darwin", "/var/root/x", "", "/var/root"},
		{"darwin", "/private/var/root/x", "", "/private/var/root"},
		{"darwin", "/Library/x", "", ""},
		{"windows", `C:\Users\alice\Documents`, "", `C:\Users\alice`},
		{"windows", `d:\users\bob`, "", `D:\users\bob`},
		{"windows", `C:\Users\Public\x`, "", ""},
		{"windows", `C:\Users\Default\x`, "", ""},
		{"windows", `C:\Users\Default User\x`, "", ""},
		{"windows", `C:\Users\All Users\x`, "", ""},
		{"windows", `C:\Data\x`, `C:\Data`, `C:\Data`},
		{"windows", `D:\Data\x`, `C:\Data`, ""},
	} {
		got, ok := homeOf(c.platform, c.dir, c.agentHome)
		if ok != (c.want != "") || got != c.want {
			t.Errorf("homeOf(%s, %s, %q) = %q, %v; want %q", c.platform, c.dir, c.agentHome, got, ok, c.want)
		}
	}
}

// A console that names one file by two spellings writes one file and keeps
// one entry.
func TestTwoSpellingsAreOneFile(t *testing.T) {
	f := setup(t)
	real := f.path("real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := f.path("link")
	symlinkOrSkip(t, real, link)
	sep := string(filepath.Separator)
	mustCreate(t, f.w, filepath.Join(real, "f"), "one", Created)
	mustCreate(t, f.w, link+sep+"f", "one", Unchanged)
	mustCreate(t, f.w, real+sep+sep+"f", "two", Replaced)
	if e := f.manifest(t); len(e) != 1 || e[0].Path != filepath.Join(real, "f") {
		t.Fatalf("manifest %+v", e)
	}
	if !f.w.Owns(filepath.Join(link, "f")) {
		t.Fatal("not owned through the link")
	}
	if got, err := f.w.Remove(filepath.Join(link, "f")); err != nil || got != Removed {
		t.Fatalf("Remove through the link = %q, %v", got, err)
	}
	// A case-insensitive file system: the same file by another case.
	mustCreate(t, f.w, filepath.Join(real, "g"), "one", Created)
	if _, err := os.Lstat(filepath.Join(real, "G")); err != nil {
		return // case-sensitive here: nothing more to test
	}
	mustCreate(t, f.w, filepath.Join(real, "G"), "one", Unchanged)
	_, err := f.w.Create(filepath.Join(real, "G"), []byte("two"), "deployment:t1")
	if err != nil {
		t.Fatalf("the file by another case is not ours: %v", err)
	}
	if e := f.manifest(t); len(e) != 1 {
		t.Fatalf("two entries for one file: %+v", e)
	}
}

// A link swapped into a parent directory between the check and the create
// is not followed: the writer holds every directory from the root down,
// each checked to be the directory it looked at.
func TestALinkSwappedIntoTheParentIsRefused(t *testing.T) {
	f := setup(t)
	denied := filepath.Join(f.tmp, "denied")
	if err := os.Mkdir(denied, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := f.path("docs")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	probe := f.path("probe")
	symlinkOrSkip(t, denied, probe)
	os.Remove(probe)
	replace(t, &hook, func(point, d, base string) {
		if point == pointParentResolved {
			if err := os.Rename(dir, dir+".moved"); err != nil {
				t.Error(err)
			}
			if err := os.Symlink(denied, dir); err != nil {
				t.Error(err)
			}
		}
	})
	_, err := f.w.Create(filepath.Join(dir, "x"), []byte("x"), "deployment:t1")
	r := refusal(t, err, "denied")
	if !strings.Contains(r.Detail, "changed while it was opened") {
		t.Fatalf("detail %q", r.Detail)
	}
	if names, _ := os.ReadDir(denied); len(names) != 0 {
		t.Fatalf("written through the swapped link: %v", names)
	}
	if len(f.manifest(t)) != 0 {
		t.Fatal("recorded")
	}
}

// Something planted at the name between the check and the create: the
// exclusive create fails, nothing is followed, nothing stays recorded.
func TestSomethingPlantedBeforeTheCreateIsNotFollowed(t *testing.T) {
	f := setup(t)
	target := filepath.Join(f.tmp, "victim")
	before := writeFile(t, target, "victim")
	probe := filepath.Join(f.tmp, "probe")
	symlinkOrSkip(t, target, probe)
	for _, plant := range []struct {
		name string
		do   func(p string) error
	}{
		{"symlink", func(p string) error { return os.Symlink(target, p) }},
		{"hard link", func(p string) error { return os.Link(target, p) }},
		{"directory", func(p string) error { return os.Mkdir(p, 0o700) }},
		{"file", func(p string) error { return os.WriteFile(p, []byte("x"), 0o600) }},
	} {
		t.Run(plant.name, func(t *testing.T) {
			p := f.path(strings.ReplaceAll(plant.name, " ", "-"))
			replace(t, &hook, func(point, dir, base string) {
				if point == pointBeforeCreate {
					if err := plant.do(filepath.Join(dir, base)); err != nil {
						t.Skipf("cannot plant a %s: %v", plant.name, err)
					}
				}
			})
			_, err := f.w.Create(p, []byte("ours"), "deployment:t1")
			refusal(t, err, "exists_not_ours")
			if len(f.manifest(t)) != 0 || f.w.Status().Entries != 0 {
				t.Fatal("the entry stayed")
			}
		})
	}
	before, _ = os.Lstat(target)
	untouched(t, target, "victim", before)
}

func TestADirectoryAtThePathIsRefused(t *testing.T) {
	f := setup(t)
	p := f.path("dir")
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := f.w.Create(p, []byte("x"), "deployment:t1")
	refusal(t, err, "exists_not_ours")
	// One the agent created and that became a directory is not_regular.
	q := f.path("was-a-file")
	mustCreate(t, f.w, q, "x", Created)
	if err := os.Remove(q); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(q, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = f.w.Create(q, []byte("x"), "deployment:t1")
	refusal(t, err, "not_regular")
	if got, err := f.w.Remove(q); err != nil || got != Changed {
		t.Fatalf("Remove = %q, %v", got, err)
	}
	if fi, err := os.Lstat(q); err != nil || !fi.IsDir() {
		t.Fatal("the directory went")
	}
}

// A file replaced between the hash check and the removal is not removed:
// the writer moves the name aside, checks that what it moved is the file it
// hashed, and puts anything else back.
func TestAFileReplacedBeforeItsRemovalIsKept(t *testing.T) {
	f := setup(t)
	p := f.path("notes.txt")
	mustCreate(t, f.w, p, "payload", Created)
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
	got, err := f.w.Remove(p)
	if err != nil || got != Changed {
		t.Fatalf("Remove = %q, %v; want changed", got, err)
	}
	if readString(t, p) != "theirs" {
		t.Fatal("the substitute was not put back")
	}
	names, _ := os.ReadDir(f.home)
	if len(names) != 1 {
		t.Fatalf("left in the home: %v", names)
	}
}

// A write that fails part-way (a full disk) leaves no file and no entry.
func TestAWriteErrorLeavesNothing(t *testing.T) {
	f := setup(t)
	full := errors.New("no space left on device")
	replace(t, &writeData, func(file *os.File, data []byte) error {
		if _, err := file.Write(data[:len(data)/2]); err != nil {
			return err
		}
		return full
	})
	p := f.path("a", "notes.txt")
	if _, err := f.w.Create(p, []byte("payload"), "deployment:t1"); !errors.Is(err, full) {
		t.Fatalf("Create: %v", err)
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a partial file stayed")
	}
	if len(f.manifest(t)) != 0 || f.w.Status().Entries != 0 {
		t.Fatal("an entry stayed")
	}
	// A replace that fails keeps the old file and its entry.
	writeData = func(file *os.File, data []byte) error { _, err := file.Write(data); return err }
	mustCreate(t, f.w, p, "old", Created)
	writeData = func(*os.File, []byte) error { return full }
	if _, err := f.w.Create(p, []byte("new"), "deployment:t1"); !errors.Is(err, full) {
		t.Fatalf("replace: %v", err)
	}
	if readString(t, p) != "old" {
		t.Fatal("the old file was lost")
	}
	if e := f.manifest(t); len(e) != 1 || e[0].SHA256 != decoyhash.Of([]byte("old")) {
		t.Fatalf("manifest %+v", e)
	}
	if names, _ := os.ReadDir(filepath.Dir(p)); len(names) != 1 {
		t.Fatalf("a temp file stayed: %v", names)
	}
}

// failingStore stores nothing: the manifest cannot be written.
type failingStore struct{}

func (failingStore) LoadOrCreate(string, func() ([]byte, error)) ([]byte, bool, error) {
	return []byte(`{"version":1,"entries":[]}`), false, nil
}
func (failingStore) Replace(string, []byte) error { return errors.New("disk full") }

func TestAManifestThatCannotBeWrittenCreatesNothing(t *testing.T) {
	f := setup(t)
	w := Open(failingStore{})
	p := f.path("notes.txt")
	if _, err := w.Create(p, []byte("x"), "deployment:t1"); err == nil {
		t.Fatal("created without a record")
	}
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file was made that is not recorded")
	}
	if w.Status().Entries != 0 {
		t.Fatal("an entry stayed in memory")
	}
}

// The writer records a file before creating it. A crash at any point
// leaves a state the next run handles without ever writing over or
// removing a file it did not create.
func TestACrashLeavesAStateTheNextRunHandles(t *testing.T) {
	crash := func(t *testing.T, w *Writer, p, data string) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatal("no crash")
			}
		}()
		w.Create(p, []byte(data), "deployment:t1")
	}
	t.Run("recorded, not yet created", func(t *testing.T) {
		f := setup(t)
		p := f.path("notes.txt")
		replace(t, &hook, func(point, _, _ string) {
			if point == pointBeforeCreate {
				panic("crash")
			}
		})
		crash(t, f.w, p, "payload")
		hook = func(string, string, string) {}
		if len(f.manifest(t)) != 1 {
			t.Fatal("the entry was not recorded first")
		}
		w := f.open() // the entry's file is gone: dropped
		if st := w.Status(); st.Entries != 0 {
			t.Fatalf("status %+v", st)
		}
		mustCreate(t, w, p, "payload", Created)
	})
	t.Run("recorded, written part-way", func(t *testing.T) {
		f := setup(t)
		p := f.path("notes.txt")
		replace(t, &writeData, func(file *os.File, data []byte) error {
			file.Write(data[:3])
			// A crash closes every handle; this one is closed after the
			// test (Windows cannot delete the temp directory otherwise).
			t.Cleanup(func() { file.Close() })
			panic("crash")
		})
		crash(t, f.w, p, "payload")
		writeData = func(file *os.File, data []byte) error { _, err := file.Write(data); return err }
		w := f.open()
		_, err := w.Create(p, []byte("payload"), "deployment:t1")
		refusal(t, err, "changed_since_written")
		if got, err := w.Remove(p); err != nil || got != Changed {
			t.Fatalf("Remove = %q, %v", got, err)
		}
		if readString(t, p) != "pay" {
			t.Fatal("the partial file was touched")
		}
	})
	t.Run("created, not recorded", func(t *testing.T) {
		// What a lost manifest leaves, or an earlier release's file: the
		// file is there and not recorded.
		f := setup(t)
		p := f.path("notes.txt")
		before := writeFile(t, p, "payload")
		w := f.open()
		_, err := w.Create(p, []byte("other"), "deployment:t1")
		refusal(t, err, "exists_not_ours")
		mustCreate(t, w, p, "payload", AlreadyPresent)
		untouched(t, p, "payload", before)
		q := f.path("partial.txt")
		writeFile(t, q, "pay")
		_, err = w.Create(q, []byte("payload"), "deployment:t1")
		refusal(t, err, "exists_not_ours")
	})
	t.Run("replace written, not yet renamed", func(t *testing.T) {
		// The temporary file was recorded before it was made: the next
		// start removes it, and the file is the agent's as before.
		f := setup(t)
		p := f.path("notes.txt")
		mustCreate(t, f.w, p, "old", Created)
		replace(t, &hook, func(point, _, _ string) {
			if point == pointBeforeRename {
				panic("crash")
			}
		})
		crash(t, f.w, p, "new")
		hook = func(string, string, string) {}
		if leftovers(t, p) != 1 {
			t.Fatal("no temporary file to clean up")
		}
		w := f.open()
		if n := leftovers(t, p); n != 0 {
			t.Fatalf("%d temporary files left", n)
		}
		if readString(t, p) != "old" {
			t.Fatal("the file was touched")
		}
		for _, e := range f.manifest(t) {
			if e.Leftover != "" || e.LeftoverSHA256 != "" {
				t.Fatalf("the leftover is still recorded: %+v", e)
			}
		}
		mustCreate(t, w, p, "new", Replaced)
	})
	t.Run("removal moved aside, not yet deleted", func(t *testing.T) {
		f := setup(t)
		p := f.path("notes.txt")
		mustCreate(t, f.w, p, "payload", Created)
		replace(t, &hook, func(point, _, _ string) {
			if point == pointAsideMoved {
				panic("crash")
			}
		})
		func() {
			defer func() { _ = recover() }()
			_, _ = f.w.Remove(p)
		}()
		hook = func(string, string, string) {}
		if leftovers(t, p) != 1 {
			t.Fatal("nothing was moved aside")
		}
		w := f.open()
		if n := leftovers(t, p); n != 0 {
			t.Fatalf("%d files left aside", n)
		}
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("the file is back")
		}
		if len(f.manifest(t)) != 0 || w.Status().Entries != 0 {
			t.Fatal("the entry was kept")
		}
	})
	t.Run("a leftover that is no longer the agent's bytes", func(t *testing.T) {
		// Whatever is at the recorded name and is not the bytes the agent
		// wrote there is left in place; only the record is cleared.
		f := setup(t)
		p := f.path("notes.txt")
		mustCreate(t, f.w, p, "old", Created)
		replace(t, &hook, func(point, _, _ string) {
			if point == pointBeforeRename {
				panic("crash")
			}
		})
		crash(t, f.w, p, "new")
		hook = func(string, string, string) {}
		tmp := f.manifest(t)[0].Leftover
		if err := os.Remove(tmp); err != nil {
			t.Fatal(err)
		}
		writeFile(t, tmp, "someone else's")
		f.open()
		if readString(t, tmp) != "someone else's" {
			t.Fatal("the file at the leftover's name was touched")
		}
		if e := f.manifest(t)[0]; e.Leftover != "" {
			t.Fatalf("the leftover is still recorded: %+v", e)
		}
	})
}

// leftovers counts the temporary and aside files beside p.
func leftovers(t *testing.T, p string) int {
	t.Helper()
	m, err := filepath.Glob(p + ".*.tmp")
	if err != nil {
		t.Fatal(err)
	}
	return len(m)
}

// Deployments and sensors share one writer: creates and removals from many
// goroutines leave a manifest that parses and holds exactly what is there.
func TestConcurrentWritersKeepTheManifestWhole(t *testing.T) {
	f := setup(t)
	const workers, each = 8, 12
	var wg sync.WaitGroup
	for g := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				p := f.path(fmt.Sprintf("w%d", g), fmt.Sprintf("f%d", i))
				if _, err := f.w.Create(p, []byte(p), fmt.Sprintf("deployment:%d", g)); err != nil {
					t.Error(err)
				}
				if i%3 == 0 {
					if got, err := f.w.Remove(p); err != nil || got != Removed {
						t.Errorf("Remove = %q, %v", got, err)
					}
				}
			}
		}()
	}
	wg.Wait()
	e := f.manifest(t)
	want := workers * (each - (each+2)/3)
	if len(e) != want || f.w.Status().Entries != want {
		t.Fatalf("%d entries on disk, %d in memory; want %d", len(e), f.w.Status().Entries, want)
	}
	for _, x := range e {
		if readString(t, x.Path) != x.Path {
			t.Fatalf("%s holds the wrong bytes", x.Path)
		}
	}
}

func TestOpenDropsEntriesWhoseFileIsGone(t *testing.T) {
	f := setup(t)
	mustCreate(t, f.w, f.path("a"), "x", Created)
	mustCreate(t, f.w, f.path("b"), "x", Created)
	if err := os.Remove(f.path("a")); err != nil {
		t.Fatal(err)
	}
	w := f.open()
	if st := w.Status(); st.Entries != 1 {
		t.Fatalf("status %+v", st)
	}
	if e := f.manifest(t); len(e) != 1 || e[0].Path != f.path("b") {
		t.Fatalf("manifest %+v", e)
	}
}

func TestTheManifestJSONShape(t *testing.T) {
	f := setup(t)
	mustCreate(t, f.w, f.path("a"), "x", Created)
	data, err := os.ReadFile(filepath.Join(f.keys, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Version int              `json:"version"`
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(data, &raw); err != nil || raw.Version != 1 || len(raw.Entries) != 1 {
		t.Fatalf("%s: %v", data, err)
	}
	for _, k := range []string{"path", "sha256", "created", "origin", "kind"} {
		if _, ok := raw.Entries[0][k]; !ok {
			t.Errorf("no %q in %s", k, data)
		}
	}
}

// A file swapped for a link between the look and the read is refused as a
// file that is not the agent's, and nothing behind the link is read into a
// decision or written.
func TestAFileSwappedForALinkBeforeTheReadIsRefused(t *testing.T) {
	f := setup(t)
	outside := filepath.Join(f.tmp, "outside.txt")
	before := writeFile(t, outside, "payload")
	probe := filepath.Join(f.tmp, "probe")
	symlinkOrSkip(t, outside, probe)
	swap := func(point, dir, base string) {
		if point == pointAfterLstat {
			p := filepath.Join(dir, base)
			if err := os.Remove(p); err != nil {
				t.Error(err)
			}
			if err := os.Symlink(outside, p); err != nil {
				t.Error(err)
			}
		}
	}
	// Not recorded: an identical file to be used as present.
	p := f.path("same.txt")
	writeFile(t, p, "payload")
	replace(t, &hook, swap)
	_, err := f.w.Create(p, []byte("payload"), "deployment:t1")
	refusal(t, err, "exists_not_ours")
	// Recorded: the agent's own file, about to be replaced, or removed.
	hook = func(string, string, string) {}
	q := f.path("ours.txt")
	mustCreate(t, f.w, q, "payload", Created)
	hook = swap
	_, err = f.w.Create(q, []byte("new"), "deployment:t1")
	refusal(t, err, "not_regular")
	hook = func(string, string, string) {}
	r := f.path("ours2.txt")
	mustCreate(t, f.w, r, "payload", Created)
	hook = swap
	if got, err := f.w.Remove(r); err != nil || got != Changed {
		t.Fatalf("Remove = %q, %v", got, err)
	}
	before, _ = os.Lstat(outside)
	untouched(t, outside, "payload", before)
	if e := f.manifest(t); len(e) != 2 {
		t.Fatalf("manifest %+v", e)
	}
}

// A file where a directory should be, at any depth: a typed refusal for a
// create, and for a removal or Owns nothing is touched.
func TestAFileInTheMiddleOfThePathIsRefusedTyped(t *testing.T) {
	f := setup(t)
	file := f.path("file.txt")
	before := writeFile(t, file, "x")
	for _, p := range []string{filepath.Join(file, "x"), filepath.Join(file, "a", "x"), filepath.Join(file, "a", "b", "x")} {
		_, err := f.w.Create(p, []byte("x"), "deployment:t1")
		if r := refusal(t, err, "denied"); !strings.Contains(r.Detail, "not a plain directory") {
			t.Fatalf("%s: detail %q", p, r.Detail)
		}
		if got, err := f.w.Remove(p); err != nil {
			refusal(t, err, "denied")
		} else if got != NotOurs {
			t.Fatalf("Remove(%s) = %q", p, got)
		}
		if f.w.Owns(p) {
			t.Fatal("owned")
		}
	}
	untouched(t, file, "x", before)
}

// Status answers while a write is stuck in the file system: the heartbeat
// that reports it must not hang with the write.
func TestStatusDoesNotWaitForAStuckWrite(t *testing.T) {
	f := setup(t)
	mustCreate(t, f.w, f.path("a"), "x", Created)
	stuck, release := make(chan struct{}), make(chan struct{})
	replace(t, &hook, func(point, _, _ string) {
		if point == pointBeforeCreate {
			close(stuck)
			<-release
		}
	})
	done := make(chan error, 1)
	go func() {
		_, err := f.w.Create(f.path("b"), []byte("y"), "deployment:t1")
		done <- err
	}()
	<-stuck
	got := make(chan Status, 1)
	go func() { got <- f.w.Status() }()
	select {
	case st := <-got:
		if st.State != "ok" || st.Entries < 1 {
			t.Errorf("status %+v", st)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("Status waited for the write")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if st := f.w.Status(); st.Entries != 2 {
		t.Fatalf("after the write: %+v", st)
	}
}

// A file planted between the record and the exclusive create, and gone
// again before the writer looks at the name, is still a refusal: the
// create said something was there.
func TestAPlantedFileGoneAgainIsStillNotOurs(t *testing.T) {
	f := setup(t)
	p := f.path("notes.txt")
	replace(t, &hook, func(point, _, _ string) {
		switch point {
		case pointBeforeCreate:
			writeFile(t, p, "planted")
		case pointCreateRefused:
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}
	})
	_, err := f.w.Create(p, []byte("x"), "deployment:t1")
	refusal(t, err, "exists_not_ours")
	if len(f.manifest(t)) != 0 {
		t.Fatal("the entry was kept")
	}
}

// A directory on PATH is searched for a program or a DLL by name, itself
// only: it refuses a file directly in it, not below it. A stray / or C:\
// on PATH, or a home, does not refuse everything under it.
func TestDirectlyIn(t *testing.T) {
	for _, c := range []struct {
		platform, path, dir string
		want                bool
	}{
		{"unix", "/x", "/", true},
		{"unix", "/home/alice/x", "/", false},
		{"unix", "/home/alice/x", "/home/alice", true},
		{"unix", "/home/alice/Documents/x", "/home/alice", false},
		{"unix", "/home/alice/x", "/home/Alice", false},
		{"darwin", "/Users/alice/x", "/users/ALICE", true},
		{"windows", `C:\x.exe`, `C:\`, true},
		{"windows", `C:\Users\alice\x.exe`, `C:\`, false},
		{"windows", `C:\Tools\a.dll`, `c:\tools`, true},
		{"windows", `C:\Tools\a.dll`, `C:/Tools`, true},
		{"windows", `D:\Tools\a.dll`, `C:\Tools`, false},
		{"windows", `C:\Tools\sub\a.dll`, `C:\Tools`, false},
		{"windows", `C:\Tools`, `C:\Tools`, false},
	} {
		if got := directlyIn(c.platform, c.path, c.dir); got != c.want {
			t.Errorf("%s: directlyIn(%q, %q) = %v; want %v", c.platform, c.path, c.dir, got, c.want)
		}
	}
}

// With the home (or the root) on PATH, a file directly in it is refused,
// and one in a directory below it is not.
func TestAHomeOnPathRefusesOnlyFilesDirectlyInIt(t *testing.T) {
	f := setup(t)
	replace(t, &pathDenied, func() []string { return []string{f.home, "/"} })
	_, err := f.w.Create(f.path("x.txt"), []byte("x"), "deployment:t1")
	r := refusal(t, err, "denied")
	if !strings.Contains(r.Detail, "PATH") {
		t.Errorf("detail %q", r.Detail)
	}
	mustCreate(t, f.w, f.path("Documents", "x.txt"), "x", Created)
}
