package sensors

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// plantFile creates data at name in the fixture's directory through its
// writer, as the sensor plants a file, and returns the path.
func plantFile(t *testing.T, f *plantedFixture, name, data string) string {
	t.Helper()
	p := filepath.Join(f.dir, name)
	if _, err := f.w.Create(p, []byte(data), "sensor:planted_credential"); err != nil {
		t.Fatal(err)
	}
	return p
}

// A planted credential exists to catch someone *reading* it. The signature
// previously covered only mtime, so `cat bait.txt` produced no incident.
func TestStatSignatureCoversAccessTime(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("atimeOf is a stub on windows; signature degrades to mtime-only")
	}
	f := plantedSetup(t)
	path := plantFile(t, f, "passwords.txt", "vpn: admin / Summer2026!\n")
	// Backdate atime/mtime the way the sensor does when planting, so the
	// first read is guaranteed to move atime even under relatime.
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}

	before, err := statSignature(f.w, path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := os.ReadFile(path); err != nil {
		t.Fatal(err)
	}

	after, err := statSignature(f.w, path)
	if err != nil {
		t.Fatal(err)
	}
	if after == before {
		t.Fatalf("read did not change the signature (%q); reads would go undetected", before)
	}
	// A read must not look like tampering: mtime is unchanged.
	if mtimePart(after) != mtimePart(before) {
		t.Fatalf("read changed the mtime half: %q -> %q", mtimePart(before), mtimePart(after))
	}
}

func TestStatSignatureDistinguishesWrites(t *testing.T) {
	f := plantedSetup(t)
	path := plantFile(t, f, "bait.env", "a\n")
	before, err := statSignature(f.w, path)
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(path, []byte("a\nb\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	after, err := statSignature(f.w, path)
	if err != nil {
		t.Fatal(err)
	}
	if mtimePart(after) == mtimePart(before) {
		t.Fatal("write did not move the mtime half of the signature")
	}
}

func TestMtimePartHandlesMissingAtime(t *testing.T) {
	// Windows (and noatime mounts) yield an empty atime half.
	if got := mtimePart("2026-08-29T10:00:00Z|"); got != "2026-08-29T10:00:00Z" {
		t.Fatalf("got %q", got)
	}
	if got := mtimePart("2026-08-29T10:00:00Z"); got != "2026-08-29T10:00:00Z" {
		t.Fatalf("got %q", got)
	}
}

// Under relatime (the Linux default) the kernel refreshes atime only when
// it is already older than mtime. A bait file the sensor did not create —
// or one it already detected a read on — therefore stops firing unless the
// trap is re-armed. This is the difference between a working tripwire and
// one that silently never triggers.
func TestArmAtimePutsAccessBehindModify(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("atime is a stub on windows")
	}
	f := plantedSetup(t)
	path := plantFile(t, f, "passwords.txt", "vpn: admin / hunter2\n")
	// Simulate the failure case: a file whose atime is NEWER than its mtime,
	// exactly what a previously-read bait file looks like.
	mtime := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, time.Now(), mtime); err != nil {
		t.Fatal(err)
	}

	if err := armAtime(f.w, path); err != nil {
		t.Fatal(err)
	}

	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	atime := atimeOf(st)
	if atime == "" {
		t.Skip("atime unavailable on this filesystem")
	}
	if !(atime < st.ModTime().UTC().Format(time.RFC3339Nano)) {
		t.Fatalf("atime %q must be older than mtime %q after arming", atime, st.ModTime())
	}
	// mtime must survive untouched: moving it would read as tampering and
	// flip the read-vs-modified classification.
	if !st.ModTime().Equal(mtime) {
		t.Fatalf("arming changed mtime: %v -> %v", mtime, st.ModTime())
	}
}

// The sensor must know whether this filesystem will report reads at all,
// rather than inferring it from GOOS: a noatime mount on Linux and NTFS
// with last-access updates disabled both leave the sensor blind to the
// read it exists to catch, and both should be announced, not assumed.
func TestReadsAreDetectableProbesTheFilesystem(t *testing.T) {
	f := plantedSetup(t)
	path := plantFile(t, f, "bait.txt", "vpn: admin / hunter2\n")

	got := readsAreDetectable(f.w, path)

	// On a normal Linux temp dir (relatime) the probe must succeed; where
	// atime is unavailable it must report false rather than claim coverage.
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if atimeOf(st) == "" {
		if got {
			t.Fatal("claimed read detection on a filesystem with no atime")
		}
		t.Skip("atime unavailable here; probe correctly reported false")
	}
	if runtime.GOOS == "linux" && !got {
		t.Skip("atime present but not updated on read (noatime mount?) — probe returned false, which is the honest answer")
	}
	if !got {
		t.Fatal("probe should detect reads on a filesystem that updates atime")
	}

	// The probe must leave the file armed for the real watch that follows.
	if err := armAtime(f.w, path); err != nil {
		t.Fatal(err)
	}
	st2, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if atimeOf(st2) >= st2.ModTime().UTC().Format(time.RFC3339Nano) {
		t.Fatal("file left unarmed after probing")
	}
}

// Through the writer, a file it did not record is refused rather than
// described, timed or read.
func TestThePlantedHelpersActOnlyOnARecordedFile(t *testing.T) {
	f := plantedSetup(t)
	p := filepath.Join(f.dir, "theirs.txt")
	oldFile(t, p, "theirs\n")
	before := stampOf(t, p)
	if _, err := statSignature(f.w, p); err == nil {
		t.Fatal("statSignature described a file not recorded")
	}
	if err := armAtime(f.w, p); err == nil {
		t.Fatal("armAtime armed a file not recorded")
	}
	if readsAreDetectable(f.w, p) {
		t.Fatal("readsAreDetectable probed a file not recorded")
	}
	if after := stampOf(t, p); after != before {
		t.Fatalf("its times changed: %+v -> %+v", before, after)
	}
}
func TestChangeKind(t *testing.T) {
	for _, c := range []struct{ a, b, want string }{
		{"m|a|8|c", "m|a2|8|c", "read"},
		{"m|a|8|c", "m|a|8|c2", "metadata"},
		{"m|a|8|c", "m|a2|8|c2", "metadata"},
		{"m|a|8|c", "m2|a|8|c2", "modified"},
		{"m|a|8|c", "m|a|9|c2", "modified"},
		{"m|a|8|c", "m2|a|8|c", "modified"},
		{"m||8|c", "m||8|c2", "metadata"}, // Windows, noatime: no access time
		{"m||8|", "m2||8|", "modified"},   // no change time either
		{"m|a|8", "m|a|8|c", "modified"},  // not a signature this sensor makes
	} {
		if got := changeKind(c.a, c.b); got != c.want {
			t.Errorf("changeKind(%q, %q) = %q; want %q", c.a, c.b, got, c.want)
		}
	}
}
