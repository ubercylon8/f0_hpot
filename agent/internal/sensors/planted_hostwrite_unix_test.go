// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package sensors

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/hostwrite"
)

// syncBuffer is a log destination safe for the sensor's goroutine.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func plantedLog(t *testing.T) *syncBuffer {
	t.Helper()
	var buf syncBuffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })
	return &buf
}

// A planted file the agent cannot read now (in_use: here, mode 0) is not a
// lasting failure: the sensor shows failed with the writer's text, tries
// again every interval without changing that text or logging it again,
// and runs once the file can be read.
func TestPlantedCredentialRetriesWhileItsFileIsInUse(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file of mode 0")
	}
	f := plantedSetup(t)
	p := filepath.Join(f.dir, "creds.txt")
	content := "svc / x\n"
	if out, err := f.w.Create(p, []byte(content), "sensor:planted_credential"); err != nil || out != hostwrite.Created {
		t.Fatalf("Create = %q, %v", out, err)
	}
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
	logs := plantedLog(t)
	done, _, rec := runPlanted(t, map[string]interface{}{"path": p, "content": content, "interval_seconds": float64(1)})
	waitFor(t, 10*time.Second, "the sensor to show in_use", func() bool {
		s := rec.snapshot()
		return s.State == stateFailed && strings.Contains(s.Error, "in_use")
	})
	first := rec.snapshot().Error
	time.Sleep(2500 * time.Millisecond) // two more tries at least
	select {
	case err := <-done:
		t.Fatalf("the sensor gave up: %v", err)
	default:
	}
	if got := rec.snapshot().Error; got != first {
		t.Fatalf("the state changed between tries: %q -> %q", first, got)
	}
	if n := strings.Count(logs.String(), "in_use"); n != 1 {
		t.Fatalf("logged the refusal %d times; want once: %q", n, logs.String())
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "the sensor to run again", func() bool {
		s := rec.snapshot()
		return s.State == stateRunning && s.Error == ""
	})
}

// tamperTriggers is the triggers that report the file not being what was
// planted.
func tamperTriggers(all []Trigger) []Trigger {
	var out []Trigger
	for _, tr := range all {
		if tr.Detail["refusal"] != nil {
			out = append(out, tr)
		}
	}
	return out
}

// stillRunning fails if Start has returned.
func stillRunning(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("the sensor stopped: %v", err)
	default:
	}
}

// Once planted, the sensor reaches its file only through the writer: a
// second link, or a link or a FIFO put in its place, is neither followed
// nor waited on. It is reported once, as the file being modified (the
// refusal named); the sensor shows failed with the refusal and keeps
// looking at its interval, without reporting it again; when the file is
// put back as it was, the sensor runs and watches again: a read of it is
// reported. One swap does not silence the tripwire.
func TestPlantedCredentialReportsATamperOnceAndWatchesAgainWhenItIsUndone(t *testing.T) {
	for _, tc := range []struct {
		name         string
		tamper, undo func(t *testing.T, p, other string)
	}{
		{"second hard link", func(t *testing.T, p, _ string) {
			must(t, os.Link(p, p+".2"))
		}, func(t *testing.T, p, _ string) {
			must(t, os.Remove(p+".2"))
		}},
		{"symbolic link in its place", func(t *testing.T, p, other string) {
			must(t, os.Symlink(other, p+".tmp"))
			must(t, os.Link(p, p+".saved"))
			must(t, os.Rename(p+".tmp", p)) // never a moment with nothing at p
		}, func(t *testing.T, p, _ string) {
			must(t, os.Rename(p+".saved", p))
		}},
		{"fifo in its place", func(t *testing.T, p, _ string) {
			if err := syscall.Mkfifo(p+".tmp", 0o600); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
			must(t, os.Link(p, p+".saved"))
			must(t, os.Rename(p+".tmp", p))
		}, func(t *testing.T, p, _ string) {
			must(t, os.Rename(p+".saved", p))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := plantedSetup(t)
			p := filepath.Join(f.dir, "creds.txt")
			other := filepath.Join(f.dir, "other.txt")
			oldFile(t, other, "someone else's\n")
			otherBefore := stampOf(t, other)
			readable := readsSeenHere(t, f)
			done, triggers, rec := runPlanted(t, map[string]interface{}{"path": p, "content": "svc / x\n", "interval_seconds": float64(1)})
			waitFor(t, 10*time.Second, "the file to be planted", func() bool { return len(f.manifest(t)) == 1 })
			time.Sleep(300 * time.Millisecond) // into the watch

			tc.tamper(t, p, other)
			waitFor(t, 10*time.Second, "the sensor to show the refusal", func() bool {
				s := rec.snapshot()
				return s.State == stateFailed && strings.Contains(s.Error, "not_regular")
			})
			got := tamperTriggers(triggers())
			if len(got) != 1 {
				t.Fatalf("tamper triggers = %+v; want exactly one", got)
			}
			d := got[0].Detail
			if d["event"] != "bait_file_touched" || d["access"] != "bait_file_modified" || d["refusal"] != "not_regular" || got[0].Severity != "high" {
				t.Fatalf("trigger = %+v", got[0])
			}
			time.Sleep(2200 * time.Millisecond) // two more looks
			stillRunning(t, done)
			if n := len(tamperTriggers(triggers())); n != 1 {
				t.Fatalf("%d tamper triggers after two more looks; want still one", n)
			}

			tc.undo(t, p, other)
			waitFor(t, 10*time.Second, "the sensor to run again", func() bool {
				s := rec.snapshot()
				return s.State == stateRunning && s.Error == ""
			})
			holds(t, p, "svc / x\n")
			if after := stampOf(t, other); after != otherBefore {
				t.Fatalf("the link's target was touched: %+v -> %+v", otherBefore, after)
			}
			holds(t, other, "someone else's\n")
			if !readable {
				return // the watch is back; reads are not visible on this file system
			}
			before := len(triggers())
			deadline := time.Now().Add(10 * time.Second)
			for read := false; !read; {
				if time.Now().After(deadline) {
					t.Fatalf("no read reported after the file was put back; triggers %+v", triggers())
				}
				if _, err := os.ReadFile(p); err != nil {
					t.Fatal(err)
				}
				time.Sleep(300 * time.Millisecond)
				for _, tr := range triggers()[before:] {
					read = read || tr.Detail["access"] == "bait_file_read"
				}
			}
			stillRunning(t, done)
		})
	}
}

// readsSeenHere says whether a read moves a file's access time in f's
// directory, probed on a file of its own (removed after), never on a
// watched one: probing sets its times, a change the sensor would see.
func readsSeenHere(t *testing.T, f *plantedFixture) bool {
	t.Helper()
	probe := plantFile(t, f, "probe.txt", "x")
	seen := readsAreDetectable(f.w, probe)
	if out, err := f.w.Remove(probe); err != nil || out != hostwrite.Removed {
		t.Fatalf("removing the probe: %v %v", out, err)
	}
	return seen
}

// newTriggers is what was reported after the first n triggers.
func newTriggers(all []Trigger, n int) []Trigger {
	if n > len(all) {
		return nil
	}
	return all[n:]
}

// A change to the bytes in place is checked through the writer at once:
// it is one incident, bait_file_modified with the refusal
// (changed_since_written) named, and the sensor shows failed with it. It
// keeps looking and never writes the file back; with the planted bytes
// back it runs and watches again. A read of the intact file is a read and
// nothing more. The same holds when the times are put back after the
// change, so that only the size tells it.
func TestPlantedCredentialAChangeInPlaceIsOneIncidentWithTheRefusal(t *testing.T) {
	const content = "svc / x\n"
	for _, tc := range []struct {
		name     string
		putTimes bool
		wantRead bool
		sameSize bool // other bytes, as many: only the change time tells
	}{
		{"times as the change left them", false, true, false},
		{"times put back after the change", true, false, false},
		{"same size, times put back after the change", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := plantedSetup(t)
			p := filepath.Join(f.dir, "creds.txt")
			readable := readsSeenHere(t, f)
			done, triggers, rec := runPlanted(t, map[string]interface{}{"path": p, "content": content, "interval_seconds": float64(1)})
			waitFor(t, 10*time.Second, "the file to be planted", func() bool { return len(f.manifest(t)) == 1 })
			time.Sleep(1500 * time.Millisecond) // into the watch

			if tc.wantRead && readable {
				n := len(triggers())
				if _, err := os.ReadFile(p); err != nil {
					t.Fatal(err)
				}
				waitFor(t, 10*time.Second, "the read to be reported", func() bool { return len(triggers()) > n })
				time.Sleep(1500 * time.Millisecond) // one more look: nothing else
				got := newTriggers(triggers(), n)
				if len(got) != 1 || got[0].Detail["access"] != "bait_file_read" || got[0].Detail["refusal"] != nil {
					t.Fatalf("a read of the intact file reported %+v; want one bait_file_read without a refusal", got)
				}
				if s := rec.snapshot(); s.State != stateRunning || s.Error != "" {
					t.Fatalf("after a read the sensor is %+v; want running", s)
				}
			}

			n := len(triggers())
			fi, err := os.Stat(p)
			must(t, err)
			atime, err := time.Parse(time.RFC3339Nano, atimeOf(fi))
			must(t, err)
			mtime := fi.ModTime()
			if tc.sameSize {
				must(t, os.WriteFile(p, []byte("svc / y\n"), 0o600)) // the same file, rewritten
			} else {
				h, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
				must(t, err)
				_, err = h.WriteString("old, ask someone\n")
				must(t, err)
				must(t, h.Close())
			}
			if tc.putTimes {
				must(t, os.Chtimes(p, atime, mtime))
			}
			changed, err := os.ReadFile(p)
			must(t, err)
			if tc.putTimes {
				must(t, os.Chtimes(p, atime, mtime)) // the read above moved it
			}

			waitFor(t, 10*time.Second, "the sensor to show changed_since_written", func() bool {
				s := rec.snapshot()
				return s.State == stateFailed && strings.Contains(s.Error, "changed_since_written")
			})
			time.Sleep(2200 * time.Millisecond) // two more looks
			stillRunning(t, done)
			got := newTriggers(triggers(), n)
			if len(got) != 1 {
				t.Fatalf("the change reported %d triggers %+v; want exactly one", len(got), got)
			}
			d := got[0].Detail
			if d["event"] != "bait_file_touched" || d["access"] != "bait_file_modified" || d["refusal"] != "changed_since_written" || got[0].Severity != "high" {
				t.Fatalf("trigger = %+v", got[0])
			}
			holds(t, p, string(changed)) // never written back

			must(t, os.WriteFile(p, []byte(content), 0o600)) // the planted bytes back, same file
			waitFor(t, 10*time.Second, "the sensor to run again", func() bool {
				s := rec.snapshot()
				return s.State == stateRunning && s.Error == ""
			})
			if n := len(newTriggers(triggers(), n)); n != 1 {
				t.Fatalf("%d triggers after the bytes were put back; want still one", n)
			}
			stillRunning(t, done)
		})
	}
}

// A change of the file's metadata alone (its mode, owner, ACL, extended
// attributes: management, backup and antivirus tools do this) with its
// bytes, modification time and size as planted is not a modification: it
// is one bait_file_metadata_changed, at medium, below a modification or a
// read, and the sensor takes a new baseline and keeps running. A read at
// the same time does not make it a read. A moved modification time is a
// modification even with the same bytes.
func TestPlantedCredentialAMetadataChangeIsReportedBelowAModification(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(t *testing.T, p string)
		event  string
		sev    string
	}{
		{"mode", func(t *testing.T, p string) { must(t, os.Chmod(p, 0o640)) }, "bait_file_metadata_changed", "medium"},
		{"mode and a read", func(t *testing.T, p string) {
			must(t, os.Chmod(p, 0o640))
			_, err := os.ReadFile(p)
			must(t, err)
		}, "bait_file_metadata_changed", "medium"},
		{"modification time, same bytes", func(t *testing.T, p string) {
			st, err := os.Stat(p)
			must(t, err)
			must(t, os.Chtimes(p, time.Time{}, st.ModTime().Add(-time.Minute)))
		}, "bait_file_touched", "high"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := plantedSetup(t)
			if c.name == "mode and a read" && !readsSeenHere(t, f) {
				t.Skip("reads do not move the access time here")
			}
			p := filepath.Join(f.dir, "creds.txt")
			done, triggers, rec := runPlanted(t, map[string]interface{}{"path": p, "content": "svc / x\n", "interval_seconds": float64(1)})
			waitFor(t, 10*time.Second, "the file to be planted", func() bool { return len(f.manifest(t)) == 1 })
			time.Sleep(1500 * time.Millisecond)
			n := len(triggers())
			c.change(t, p)
			waitFor(t, 10*time.Second, "the change to be reported", func() bool { return len(triggers()) > n })
			time.Sleep(2500 * time.Millisecond)
			got := newTriggers(triggers(), n)
			if len(got) != 1 || got[0].Detail["event"] != c.event || got[0].Severity != c.sev || got[0].Detail["refusal"] != nil {
				t.Fatalf("%s reported %+v; want one %s at %s without a refusal", c.name, got, c.event, c.sev)
			}
			if c.event == "bait_file_touched" && got[0].Detail["access"] != "bait_file_modified" {
				t.Fatalf("access %v; want bait_file_modified", got[0].Detail["access"])
			}
			if c.event == "bait_file_metadata_changed" && (got[0].Detail["path"] != p || got[0].Detail["before"] == nil || got[0].Detail["after"] == nil) {
				t.Fatalf("detail %+v", got[0].Detail)
			}
			if s := rec.snapshot(); s.State != stateRunning {
				t.Fatalf("the sensor is %+v; want running", s)
			}
			stillRunning(t, done)
		})
	}
}

// A local user who flips the file every millisecond gets at most one
// report per poll interval, and the sensor keeps going.
func TestPlantedCredentialFlippedEveryMillisecondReportsAtMostOncePerInterval(t *testing.T) {
	f := plantedSetup(t)
	p := filepath.Join(f.dir, "creds.txt")
	done, triggers, rec := runPlanted(t, map[string]interface{}{"path": p, "content": "svc / x\n", "interval_seconds": float64(1)})
	waitFor(t, 10*time.Second, "the file to be planted", func() bool { return len(f.manifest(t)) == 1 })
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	for time.Since(start) < 3500*time.Millisecond {
		must(t, os.Link(p, p+".2"))
		time.Sleep(time.Millisecond)
		must(t, os.Remove(p+".2"))
		time.Sleep(time.Millisecond)
	}
	elapsed := time.Since(start)
	stillRunning(t, done)
	if n, most := len(tamperTriggers(triggers())), int(elapsed/time.Second)+1; n > most {
		t.Fatalf("%d tamper reports in %s; want at most %d", n, elapsed, most)
	}
	waitFor(t, 10*time.Second, "the sensor to run again", func() bool { return rec.snapshot().State == stateRunning })
}

// A deleted bait is evidence: reported once, and not planted again by the
// sensor (changing it in the console, or disabling and enabling it,
// plants it again).
func TestPlantedCredentialDeletedIsReportedOnceAndNotPlantedAgain(t *testing.T) {
	f := plantedSetup(t)
	p := filepath.Join(f.dir, "creds.txt")
	cfg := map[string]interface{}{"path": p, "content": "svc / x\n", "interval_seconds": float64(1)}
	done, triggers, rec := runPlanted(t, cfg)
	waitFor(t, 10*time.Second, "the file to be planted", func() bool { return len(f.manifest(t)) == 1 })
	time.Sleep(300 * time.Millisecond)
	must(t, os.Remove(p))
	if err := startErr(t, done); err != nil {
		t.Fatalf("Start = %v; want nil after reporting the deletion", err)
	}
	got := triggers()
	if len(got) != 1 || got[0].Detail["event"] != "bait_file_deleted" {
		t.Fatalf("triggers = %+v; want one bait_file_deleted", got)
	}
	// Nothing watches it now, and the state says so (the console shows the
	// breadcrumb refused), with what to do.
	if s := rec.snapshot(); s.State != stateFailed || !strings.Contains(s.Error, p+" was deleted") || !strings.Contains(s.Error, "change the sensor, or disable and enable it, to plant it again") {
		t.Fatalf("after the deletion the sensor is %+v; want failed, naming the deletion and what to do", s)
	}
	time.Sleep(1500 * time.Millisecond)
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("the file is back: %v", err)
	}
}

// A sensor started again after its bait was deleted (it was changed, or
// disabled and enabled) plants it again, says so in the log, and shows
// running once it is planted.
func TestPlantedCredentialStartedAgainAfterADeletionPlantsItAgainAndSaysSo(t *testing.T) {
	f := plantedSetup(t)
	p := filepath.Join(f.dir, "creds.txt")
	cfg := map[string]interface{}{"path": p, "content": "svc / x\n", "interval_seconds": float64(1)}
	done, _, _ := runPlanted(t, cfg)
	waitFor(t, 10*time.Second, "the file to be planted", func() bool { return len(f.manifest(t)) == 1 })
	time.Sleep(300 * time.Millisecond)
	must(t, os.Remove(p))
	if err := startErr(t, done); err != nil {
		t.Fatal(err)
	}
	logs := plantedLog(t)
	_, triggers, rec := runPlanted(t, cfg)
	waitFor(t, 10*time.Second, "the file to be planted again", func() bool { _, err := os.Lstat(p); return err == nil })
	holds(t, p, "svc / x\n")
	waitFor(t, 10*time.Second, "the sensor to run", func() bool { return rec.snapshot().State == stateRunning })
	if n := strings.Count(logs.String(), p+" had been deleted; planted again"); n != 1 {
		t.Fatalf("%d log lines say it was planted again; want one; log:\n%s", n, logs.String())
	}
	if got := triggers(); len(got) != 0 {
		t.Fatalf("planting it again reported %+v", got)
	}
}

// What the state of a deleted bait tells the operator works: delivered
// unchanged, the sensor is kept and the bait stays down; disabled and
// enabled, it starts again and plants the bait.
func TestADeletedBaitIsPlantedAgainByWhatItsStateSays(t *testing.T) {
	f := plantedSetup(t)
	registerFunc(t, "planted_credential", PlantedCredentialSensor{}.Start)
	p := filepath.Join(f.dir, "creds.txt")
	spec := SensorSpec{ID: "sns_p", Kind: "planted_credential", Enabled: true,
		Config: map[string]interface{}{"path": p, "content": "svc / x\n", "interval_seconds": float64(1)}}
	off := spec
	off.Enabled = false
	applyOK(t, []SensorSpec{spec}, 0, 0, 1)
	waitFor(t, 10*time.Second, "the file to be planted", func() bool { return len(f.manifest(t)) == 1 })
	time.Sleep(300 * time.Millisecond)
	must(t, os.Remove(p))
	waitFor(t, 10*time.Second, "the sensor to stop", func() bool { return stateOf(t, 0).State == stateFailed })
	waitEnded(t, "sns_p")
	if e := stateOf(t, 0).Error; !strings.Contains(e, "change the sensor, or disable and enable it, to plant it again") {
		t.Fatalf("state error %q does not say what to do", e)
	}

	applyOK(t, []SensorSpec{spec}, 1, 0, 0)
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("an unchanged delivery planted the bait again: %v", err)
	}

	applyOK(t, []SensorSpec{off}, 0, 1, 0)
	applyOK(t, []SensorSpec{spec}, 0, 0, 1)
	waitFor(t, 10*time.Second, "the file to be planted again", func() bool { _, err := os.Lstat(p); return err == nil })
	holds(t, p, "svc / x\n")
}

// The same tamper after the file was put back is a new change: reported,
// and shown, again.
func TestPlantedCredentialTheSameTamperAfterARestoreIsReportedAgain(t *testing.T) {
	f := plantedSetup(t)
	p := filepath.Join(f.dir, "creds.txt")
	done, triggers, rec := runPlanted(t, map[string]interface{}{"path": p, "content": "svc / x\n", "interval_seconds": float64(1)})
	waitFor(t, 10*time.Second, "the file to be planted", func() bool { return len(f.manifest(t)) == 1 })
	time.Sleep(300 * time.Millisecond)
	for round := 1; round <= 2; round++ {
		must(t, os.Link(p, p+".2"))
		waitFor(t, 10*time.Second, "the sensor to show the refusal", func() bool {
			s := rec.snapshot()
			return s.State == stateFailed && strings.Contains(s.Error, "not_regular")
		})
		if n := len(tamperTriggers(triggers())); n != round {
			t.Fatalf("round %d: %d tamper triggers; want %d", round, n, round)
		}
		must(t, os.Remove(p+".2"))
		waitFor(t, 10*time.Second, "the sensor to run again", func() bool { return rec.snapshot().State == stateRunning })
	}
	stillRunning(t, done)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
