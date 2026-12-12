// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// near: two times within the precision a file system keeps (a microsecond
// covers Linux, macOS and NTFS).
func near(a, b time.Time) bool {
	d := a.Sub(b)
	return d < time.Microsecond && d > -time.Microsecond
}

func TestSetTimesAndStatOnARecordedFile(t *testing.T) {
	f := setup(t)
	created, present := f.path("created.txt"), f.path("present.txt")
	mustCreate(t, f.w, created, "x", Created)
	writeFile(t, present, "y")
	mustCreate(t, f.w, present, "y", AlreadyPresent)
	atime := time.Date(2026, 1, 2, 3, 4, 5, 678_901_234, time.UTC)
	mtime := time.Date(2026, 1, 2, 4, 4, 5, 123_456_789, time.UTC)
	for _, p := range []string{created, present} {
		if err := f.w.SetTimes(p, atime, mtime); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		fi, err := f.w.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		byName, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if !near(fi.ModTime(), mtime) || !fi.ModTime().Equal(byName.ModTime()) || !os.SameFile(plainInfo(fi), byName) {
			t.Fatalf("%s: mtime %v by the writer, %v by name; want %v", p, fi.ModTime(), byName.ModTime(), mtime)
		}
		if err := f.w.ReadProbe(p); err != nil {
			t.Fatal(err)
		}
	}
	if readString(t, created) != "x" || readString(t, present) != "y" {
		t.Fatal("a byte was written")
	}
}

// Stat gives the file's change time (ChangeTime) on every platform; it
// moves when the file's metadata does (here, its times set).
func TestStatGivesTheChangeTime(t *testing.T) {
	f := setup(t)
	p := f.path("c.txt")
	mustCreate(t, f.w, p, "x", Created)
	fi, err := f.w.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	c0, ok := ChangeTime(fi)
	if !ok || c0.IsZero() {
		t.Fatalf("no change time in %T", fi.Sys())
	}
	time.Sleep(50 * time.Millisecond)
	old := time.Now().Add(-48 * time.Hour)
	if err := f.w.SetTimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	if fi, err = f.w.Stat(p); err != nil {
		t.Fatal(err)
	}
	if c1, ok := ChangeTime(fi); !ok || !c1.After(c0) {
		t.Fatalf("change time %v -> %v (%v); want later", c0, c1, ok)
	}
}

func TestSetTimesStatAndReadProbeRefuseWhatIsNotRecorded(t *testing.T) {
	f := setup(t)
	theirs := f.path("theirs.txt")
	before := writeFile(t, theirs, "z")
	err := f.w.SetTimes(theirs, time.Now(), time.Now())
	refusal(t, err, "exists_not_ours")
	_, err = f.w.Stat(theirs)
	refusal(t, err, "exists_not_ours")
	refusal(t, f.w.ReadProbe(theirs), "exists_not_ours")
	untouched(t, theirs, "z", before)

	// Gone: the error says so the way os.Stat's does.
	ours := f.path("ours.txt")
	mustCreate(t, f.w, ours, "x", Created)
	if err := os.Remove(ours); err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		f.w.SetTimes(ours, time.Now(), time.Now()),
		func() error { _, err := f.w.Stat(ours); return err }(),
		f.w.ReadProbe(ours),
		func() error { _, err := f.w.Stat(f.path("no-dir", "x")); return err }(),
	} {
		if !os.IsNotExist(err) || !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%v (%T), want not-exist", err, err)
		}
	}
}

// Changed bytes: the times are not set (the writer would be arming a file
// that is no longer what it planted).
func TestSetTimesRefusesAChangedFile(t *testing.T) {
	f := setup(t)
	p := f.path("notes.txt")
	mustCreate(t, f.w, p, "x", Created)
	if err := os.WriteFile(p, []byte("edited"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	err := f.w.SetTimes(p, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	refusal(t, err, "changed_since_written")
	if now, _ := os.Stat(p); !now.ModTime().Equal(fi.ModTime()) {
		t.Fatal("the times were set")
	}
	// Stat does not read the file, so it describes it all the same.
	if _, err := f.w.Stat(p); err != nil {
		t.Fatal(err)
	}
}

// The probes of an unavailable writer are refused like its writes.
func TestProbesOfAnUnreadableManifestAreRefused(t *testing.T) {
	w := Unavailable("no state directory")
	refusal(t, w.SetTimes("/home/alice/x", time.Now(), time.Now()), "unavailable")
	_, err := w.Stat("/home/alice/x")
	refusal(t, err, "unavailable")
	refusal(t, w.ReadProbe("/home/alice/x"), "unavailable")
}

// Gone tells a removal already done (its answer lost in a crash, say) from
// a path where something is that the agent did not record.
func TestGoneSaysWhetherAnythingIsAtThePath(t *testing.T) {
	f := setup(t)
	ours, theirs := f.path("ours.txt"), f.path("theirs.txt")
	mustCreate(t, f.w, ours, "x", Created)
	if got, err := f.w.Remove(ours); err != nil || got != Removed {
		t.Fatalf("Remove = %q, %v", got, err)
	}
	writeFile(t, theirs, "y")
	if err := os.Mkdir(f.path("dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{
		ours:                      true,
		f.path("never"):           true,
		f.path("no-dir", "never"): true,
		theirs:                    false,
		f.path("dir"):             false,
	} {
		got, err := f.w.Gone(p)
		if want && (err != nil || !got) {
			t.Errorf("Gone(%s) = %v, %v; want true", p, got, err)
		}
		if !want && got {
			t.Errorf("Gone(%s) = true", p)
		}
	}
	// A link is something, whatever it leads to.
	if err := os.Symlink(f.path("never"), f.path("link")); err == nil {
		if got, err := f.w.Gone(f.path("link")); got || err != nil {
			t.Errorf("Gone(link) = %v, %v", got, err)
		}
	}
}

// Gone answers only for a path the writer may act on, and with a typed
// refusal otherwise, never the system's own error.
func TestGoneAnswersOnlyForAPathTheWriterMayActOn(t *testing.T) {
	f := setup(t)
	own := filepath.Join(f.keys, "x")
	_, err := f.w.Gone(own)
	refusal(t, err, "denied")
	denied := "/etc/shadow"
	if f.w.platform == "windows" {
		denied = `C:\Windows\System32\config\SAM`
	}
	if _, err := f.w.Gone(denied); err == nil {
		t.Fatalf("Gone answered for %s", denied)
	} else {
		var r *Refusal
		if !errors.As(err, &r) {
			t.Fatalf("%v (%T), want a refusal", err, err)
		}
	}
	_, err = f.w.Gone("relative/x")
	if !errors.As(err, new(*Refusal)) {
		t.Fatalf("relative: %v (%T)", err, err)
	}
	// A link that resolves into a denied directory.
	if os.Symlink(f.state, f.path("l")) == nil {
		_, err := f.w.Gone(f.path("l", "x"))
		refusal(t, err, "denied")
	}
}
