// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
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

// runPlanted starts the sensor with cfg and returns a channel that gets
// what Start returned, and the triggers it reports.
func runPlanted(t *testing.T, cfg map[string]interface{}) (<-chan error, func() []Trigger) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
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
	}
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
	done, triggers := runPlanted(t, map[string]interface{}{"path": p, "content": "vpn: admin / x\n", "interval_seconds": float64(1)})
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
	probe := filepath.Join(f.dir, "probe.txt")
	oldFile(t, probe, "probe")
	if !readsAreDetectable(probe) {
		t.Skip("reads do not move the access time on this file system")
	}
	content := "db-primary: postgres / not-a-real-one\n"
	p := filepath.Join(f.dir, ".env")
	oldFile(t, p, content)
	before := stampOf(t, p)
	done, triggers := runPlanted(t, map[string]interface{}{"path": p, "content": content, "token_id": "tok1", "interval_seconds": float64(1)})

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
	e := f.manifest(t)
	if len(e) != 1 || e[0].Kind != hostwrite.KindPresent || e[0].Path != p {
		t.Fatalf("manifest = %+v; want one present entry", e)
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
			done, _ := runPlanted(t, cfg)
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
	done, _ := runPlanted(t, map[string]interface{}{"path": p, "interval_seconds": float64(1)})
	err := startErr(t, done)
	if err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("Start = %v; want the writer's unavailable refusal", err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("something was planted: %v", err)
	}
}

// sensorWriteCalls are the functions that write, make, move or remove on
// the host. No sensor calls them: a sensor's file is planted through the
// host writer, keys go to the key store. os.Chtimes is not here: the
// planted-credential sensor moves its file's access time to arm it.
var sensorWriteCalls = map[string]bool{
	"os.WriteFile": true, "os.Create": true, "os.CreateTemp": true, "os.OpenFile": true, "os.NewFile": true,
	"os.Mkdir": true, "os.MkdirAll": true, "os.MkdirTemp": true, "os.Rename": true, "os.Remove": true,
	"os.RemoveAll": true, "os.Chown": true, "os.Lchown": true, "os.Chmod": true, "os.Truncate": true,
	"os.Symlink": true, "os.Link": true, "os.OpenRoot": true, "os.OpenInRoot": true, "os.CopyFS": true,
	"io/ioutil.WriteFile": true, "io/ioutil.TempFile": true, "io/ioutil.TempDir": true,
}

// The package's own code is read on every test run, so a direct write
// added to a sensor fails here. (TestSensorsRunNoProcessAndDialNothing
// keeps package syscall to the types that read a file's times.)
func TestSensorsWriteOnlyThroughTheHostWriter(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		local := map[string]string{}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			n := filepath.Base(path)
			if imp.Name != nil {
				n = imp.Name.Name
			}
			local[n] = path
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && sensorWriteCalls[local[x.Name]+"."+sel.Sel.Name] {
				t.Errorf("%s uses %s.%s: a sensor writes only through the host writer", fset.Position(sel.Pos()), local[x.Name], sel.Sel.Name)
			}
			return true
		})
	}
	if checked < 10 {
		t.Fatalf("checked %d files; the package has more", checked)
	}
}
