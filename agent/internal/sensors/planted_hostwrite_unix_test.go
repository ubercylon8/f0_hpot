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

// Once planted, the sensor reaches its file only through the writer: a
// link or a FIFO swapped in at its name is neither followed nor waited on.
// It is reported once, as the file being modified (the refusal named), and
// the sensor ends with the writer's refusal as its error.
func TestPlantedCredentialReportsAFileSwappedInOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		swap func(t *testing.T, p, other string)
	}{
		{"symbolic link", func(t *testing.T, p, other string) {
			if err := os.Symlink(other, p); err != nil {
				t.Fatal(err)
			}
		}},
		{"fifo", func(t *testing.T, p, _ string) {
			if err := syscall.Mkfifo(p, 0o600); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := plantedSetup(t)
			p := filepath.Join(f.dir, "creds.txt")
			other := filepath.Join(f.dir, "other.txt")
			oldFile(t, other, "someone else's\n")
			otherBefore := stampOf(t, other)
			done, triggers, _ := runPlanted(t, map[string]interface{}{"path": p, "content": "svc / x\n", "interval_seconds": float64(1)})
			waitFor(t, 10*time.Second, "the file to be planted", func() bool { return len(f.manifest(t)) == 1 })
			time.Sleep(300 * time.Millisecond) // into the watch
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			tc.swap(t, p, other)
			err := startErr(t, done)
			if err == nil || !strings.Contains(err.Error(), "not_regular") {
				t.Fatalf("Start = %v; want the writer's not_regular refusal", err)
			}
			got := triggers()
			if len(got) != 1 {
				t.Fatalf("triggers = %+v; want exactly one", got)
			}
			d := got[0].Detail
			if d["event"] != "bait_file_touched" || d["access"] != "bait_file_modified" || d["refusal"] != "not_regular" || got[0].Severity != "high" {
				t.Fatalf("trigger = %+v", got[0])
			}
			if after := stampOf(t, other); after != otherBefore {
				t.Fatalf("the link's target was touched: %+v -> %+v", otherBefore, after)
			}
			holds(t, other, "someone else's\n")
		})
	}
}
