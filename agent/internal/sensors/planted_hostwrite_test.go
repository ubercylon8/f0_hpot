// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/hostwrite"
	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

// plantedFixture is a host writer over a temporary state directory, set as
// the sensors', and an existing directory beside it to plant in. The paths
// are resolved, so they are the ones the writer records.
type plantedFixture struct {
	keys, dir string
	w         *hostwrite.Writer
}

func plantedSetup(t *testing.T) *plantedFixture {
	t.Helper()
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &plantedFixture{keys: filepath.Join(tmp, "state", "keys"), dir: filepath.Join(tmp, "plant")}
	for _, d := range []string{f.keys, f.dir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.w = hostwrite.Open(keystore.OpenSized(f.keys, hostwrite.MaxManifestBytes))
	SetHostWriter(f.w)
	t.Cleanup(func() { SetHostWriter(nil) })
	return f
}

func (f *plantedFixture) manifest(t *testing.T) []hostwrite.Entry {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.keys, hostwrite.ManifestName))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var m struct{ Entries []hostwrite.Entry }
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m.Entries
}

// runPlanted starts the sensor with cfg, under a run record as StartAll
// gives it, and returns a channel that gets what Start returned, the
// triggers it reports, and its record.
func runPlanted(t *testing.T, cfg map[string]interface{}) (<-chan error, func() []Trigger, *runRecord) {
	t.Helper()
	rec := newRunRecord("sns_t", "planted_credential")
	ctx, cancel := context.WithCancel(withRecord(context.Background(), rec))
	var mu sync.Mutex
	var triggers []Trigger
	done := make(chan error, 1)
	go func() {
		// Closed after the one value, so both startErr and the cleanup
		// can wait on it.
		defer close(done)
		done <- PlantedCredentialSensor{}.Start(ctx, cfg, func(tr Trigger) {
			mu.Lock()
			triggers = append(triggers, tr)
			mu.Unlock()
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the sensor did not stop")
		}
	})
	return done, func() []Trigger {
		mu.Lock()
		defer mu.Unlock()
		return append([]Trigger(nil), triggers...)
	}, rec
}

// startErr waits for Start to return and gives its error.
func startErr(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the sensor kept running; want it refused")
		return nil
	}
}

// stamp is a file's times, taken without reading it (a read would move
// the access time it records).
type stamp struct{ mtime, atime string }

func stampOf(t *testing.T, p string) stamp {
	t.Helper()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return stamp{mtime: st.ModTime().UTC().Format(time.RFC3339Nano), atime: atimeOf(st)}
}

// holds fails unless p holds data.
func holds(t *testing.T, p, data string) {
	t.Helper()
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != data {
		t.Fatalf("%s holds %q; want %q", p, got, data)
	}
}

// oldFile writes data at p with times two days back: a file someone else
// put there.
func oldFile(t *testing.T, p, data string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(p, old.Add(time.Hour), old); err != nil {
		t.Fatal(err)
	}
}

// A file the agent did not create, with other bytes, is refused: nothing
// is written, armed or watched, and the reason is the sensor's error. Its
// bytes and both times are as they were: it is not armed, and not even
// read (its access time is two days old, so on a relatime mount a read
// would move it; the writer compares sizes first, and these differ).
func TestPlantedCredentialRefusesAFileItDidNotCreate(t *testing.T) {
	f := plantedSetup(t)
	p := filepath.Join(f.dir, "passwords.txt")
	oldFile(t, p, "their own notes\n")
	before := stampOf(t, p)
	done, triggers, _ := runPlanted(t, map[string]interface{}{"path": p, "content": "vpn: admin / x\n", "interval_seconds": float64(1)})
	err := startErr(t, done)
	if err == nil || !strings.Contains(err.Error(), "exists_not_ours") {
		t.Fatalf("Start = %v; want a refusal naming exists_not_ours", err)
	}
	if after := stampOf(t, p); after != before {
		t.Fatalf("the file's times changed: %+v -> %+v", before, after)
	}
	holds(t, p, "their own notes\n")
	if len(triggers()) != 0 || len(f.manifest(t)) != 0 {
		t.Fatalf("triggers %v, manifest %v", triggers(), f.manifest(t))
	}
}

// A sensor planted by an earlier release left its file with exactly the
// content and no manifest: the sensor runs on it, and a read is reported.
// Its bytes and modification time stay as they were.
func TestPlantedCredentialWatchesAnIdenticalFileFromAnEarlierRelease(t *testing.T) {
	f := plantedSetup(t)
	probe := plantFile(t, f, "probe.txt", "probe")
	if !readsAreDetectable(f.w, probe) {
		t.Skip("reads do not move the access time on this file system")
	}
	content := "db-primary: postgres / not-a-real-one\n"
	p := filepath.Join(f.dir, ".env")
	oldFile(t, p, content)
	before := stampOf(t, p)
	done, triggers, _ := runPlanted(t, map[string]interface{}{"path": p, "content": content, "token_id": "tok1", "interval_seconds": float64(1)})

	deadline := time.Now().Add(15 * time.Second)
	var read *Trigger
	for read == nil && time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("the sensor stopped: %v", err)
		default:
		}
		// Read until a read is reported: a read before the sensor took its
		// baseline is part of the baseline, and the next one is not.
		if _, err := os.ReadFile(p); err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		for _, tr := range triggers() {
			if tr.Detail["access"] == "bait_file_read" {
				read = &tr
				break
			}
		}
	}
	if read == nil {
		t.Fatalf("no read reported; triggers %+v", triggers())
	}
	if read.TokenID != "tok1" {
		t.Fatalf("trigger %+v", read)
	}
	if after := stampOf(t, p); after.mtime != before.mtime {
		t.Fatalf("the modification time changed: %+v -> %+v", before, after)
	}
	holds(t, p, content)
	var entry *hostwrite.Entry
	for _, e := range f.manifest(t) {
		if e.Path == p {
			entry = &e
		}
	}
	if entry == nil || entry.Kind != hostwrite.KindPresent {
		t.Fatalf("manifest = %+v; want a present entry for %s", f.manifest(t), p)
	}
	if f.w.Owns(p) {
		t.Fatal("a file found present is owned")
	}
}

// The sensor plants through the writer: 0600, recorded, with the origin
// naming the breadcrumb when the configuration carries one.
func TestPlantedCredentialPlantsThroughTheWriter(t *testing.T) {
	for _, tc := range []struct {
		name   string
		extra  map[string]interface{}
		origin string
	}{
		{"breadcrumb", map[string]interface{}{"breadcrumb_id": "brc_x"}, "breadcrumb:brc_x"},
		{"plain sensor", nil, "sensor:planted_credential"},
		{"empty breadcrumb id", map[string]interface{}{"breadcrumb_id": ""}, "sensor:planted_credential"},
		{"breadcrumb id not a string", map[string]interface{}{"breadcrumb_id": float64(7)}, "sensor:planted_credential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := plantedSetup(t)
			p := filepath.Join(f.dir, "creds.txt")
			cfg := map[string]interface{}{"path": p, "content": "svc / x\n", "interval_seconds": float64(1)}
			for k, v := range tc.extra {
				cfg[k] = v
			}
			done, _, _ := runPlanted(t, cfg)
			deadline := time.Now().Add(10 * time.Second)
			for len(f.manifest(t)) == 0 && time.Now().Before(deadline) {
				select {
				case err := <-done:
					t.Fatalf("the sensor stopped: %v", err)
				case <-time.After(20 * time.Millisecond):
				}
			}
			e := f.manifest(t)
			if len(e) != 1 || e[0].Kind != hostwrite.KindCreated || e[0].Origin != tc.origin || e[0].Path != p {
				t.Fatalf("manifest = %+v; want one created entry from %s", e, tc.origin)
			}
			got, err := os.ReadFile(p)
			if err != nil || string(got) != "svc / x\n" {
				t.Fatalf("file = %q, %v", got, err)
			}
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
				t.Fatalf("mode %v; want 0600", fi.Mode().Perm())
			}
			if !f.w.Owns(p) {
				t.Fatal("the writer does not own the file it planted")
			}
		})
	}
}

// Until main sets a writer (no state directory, a test), the sensor plants
// nothing and says why.
func TestPlantedCredentialWithTheDefaultWriterPlantsNothing(t *testing.T) {
	SetHostWriter(nil)
	p := filepath.Join(t.TempDir(), "creds.txt")
	done, _, _ := runPlanted(t, map[string]interface{}{"path": p, "interval_seconds": float64(1)})
	err := startErr(t, done)
	if err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("Start = %v; want the writer's unavailable refusal", err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("something was planted: %v", err)
	}
}

// A planted file whose place is now refused (here its directory came onto
// the agent's PATH) is set aside by the writer: the sensor fails with
// denied, saying so, and the file is left where it is, untouched.
func TestPlantedCredentialOnASetAsideFileFailsDenied(t *testing.T) {
	f := plantedSetup(t)
	p := filepath.Join(f.dir, "creds.txt")
	if out, err := f.w.Create(p, []byte("svc / x\n"), "sensor:planted_credential"); err != nil || out != hostwrite.Created {
		t.Fatalf("Create = %q, %v", out, err)
	}
	before := stampOf(t, p)
	t.Setenv("PATH", f.dir)
	done, triggers, _ := runPlanted(t, map[string]interface{}{"path": p, "content": "svc / x\n", "interval_seconds": float64(1)})
	err := startErr(t, done) // runStart records it as the sensor's failure
	if err == nil || !strings.Contains(err.Error(), "path refused (denied)") || !strings.Contains(err.Error(), "now a refused location") || !strings.Contains(err.Error(), "left where it is") {
		t.Fatalf("Start = %v; want the set-aside refusal", err)
	}
	if got := triggers(); len(got) != 0 {
		t.Fatalf("triggers %+v", got)
	}
	if after := stampOf(t, p); after != before {
		t.Fatalf("the file's times moved: %+v -> %+v", before, after)
	}
	holds(t, p, "svc / x\n")
}

// Several planted sensors start at once (StartAll starts them all) while
// the heartbeat removes files through the same writer, some in a refused
// place: nothing races (run with -race), and every bait is planted.
func TestPlantedSensorsStartTogetherWhileRemovalsRun(t *testing.T) {
	f := plantedSetup(t)
	refused := filepath.Join(f.dir, "refused")
	t.Setenv("PATH", refused)
	var paths []string
	for i := range 4 {
		p := filepath.Join(f.dir, "creds"+strconv.Itoa(i)+".txt")
		paths = append(paths, p)
		runPlanted(t, map[string]interface{}{"path": p, "content": "svc / x\n", "interval_seconds": float64(1)})
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 40 {
			_, _ = f.w.Remove(filepath.Join(f.dir, "other"+strconv.Itoa(i%3)+".txt"))
			_, _ = f.w.Gone(filepath.Join(refused, "x"+strconv.Itoa(i)+".txt"))
			_ = f.w.Status()
		}
	}()
	wg.Wait()
	waitFor(t, 10*time.Second, "every bait to be planted", func() bool {
		for _, p := range paths {
			if _, err := os.Lstat(p); err != nil {
				return false
			}
		}
		return true
	})
}
