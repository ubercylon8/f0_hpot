// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package keystore

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestLoadOrCreateCreatesOnceAndReturnsTheSameBytes(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	gen := func() ([]byte, error) { calls++; return []byte("v1"), nil }
	a, created, err := Open(dir).LoadOrCreate("ssh-2222.key", gen)
	if err != nil || !created || string(a) != "v1" {
		t.Fatalf("first: %q %v %v", a, created, err)
	}
	b, created, err := Open(dir).LoadOrCreate("ssh-2222.key", gen) // a second Store: a restart
	if err != nil || created || string(b) != "v1" || calls != 1 {
		t.Fatalf("second: %q %v %v calls=%d", b, created, err, calls)
	}
}

func TestReplaceOverwritesTheStoredValue(t *testing.T) {
	dir := t.TempDir()
	s := Open(dir)
	if _, _, err := s.LoadOrCreate("rdp-3389.pem", func() ([]byte, error) { return []byte("old"), nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.Replace("rdp-3389.pem", []byte("new")); err != nil {
		t.Fatal(err)
	}
	got, created, err := Open(dir).LoadOrCreate("rdp-3389.pem", func() ([]byte, error) {
		t.Fatal("create called for a stored value")
		return nil, nil
	})
	if err != nil || created || string(got) != "new" {
		t.Fatalf("after Replace: %q %v %v", got, created, err)
	}
}

func TestNamesThatLeaveTheDirectoryAreRefused(t *testing.T) {
	dir := t.TempDir()
	s := Open(dir)
	gen := func() ([]byte, error) { return []byte("v"), nil }
	refused := []string{"", "../x", "a/b", `a\b`, ".hidden", "UPPER", strings.Repeat("a", 65), "ssh-2222.key.tmp",
		// A name ends in a letter or digit: Windows drops a trailing dot.
		"ssh-2222.", "rdp-3389-", "x_",
		// A Windows device name, with or without an extension, opens the
		// device instead of a file there.
		"con", "prn", "aux", "nul", "con.key", "nul.pem", "aux.tar.gz"}
	for i := 1; i <= 9; i++ {
		refused = append(refused, fmt.Sprintf("com%d", i), fmt.Sprintf("lpt%d.key", i))
	}
	for _, name := range refused {
		if _, _, err := s.LoadOrCreate(name, gen); err == nil {
			t.Errorf("LoadOrCreate(%q): no error", name)
		}
		if err := s.Replace(name, []byte("v")); err == nil {
			t.Errorf("Replace(%q): no error", name)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("directory not empty: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "x")); !os.IsNotExist(err) {
		t.Fatalf("a value was written outside the directory (stat err: %v)", err)
	}
	// 64 characters is the longest name allowed; a device name is refused
	// only as the whole stem.
	for _, name := range []string{strings.Repeat("a", 64), "rdp-3389.pem", "ssh-2222.key", "a", "com0", "com10", "console.key", "x.con", "nul-1.key"} {
		if _, _, err := s.LoadOrCreate(name, gen); err != nil {
			t.Errorf("LoadOrCreate(%q): %v", name, err)
		}
	}
}

func TestASymlinkOrDirectoryAtTheNameIsRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "ssh-22.key")); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "rdp-3389.pem"), 0o700); err != nil {
		t.Fatal(err)
	}
	s := Open(dir)
	called := false
	gen := func() ([]byte, error) { called = true; return []byte("v"), nil }
	for _, name := range []string{"ssh-22.key", "rdp-3389.pem"} {
		if got, _, err := s.LoadOrCreate(name, gen); err == nil {
			t.Errorf("LoadOrCreate(%q) = %q, want an error", name, got)
		}
	}
	if called {
		t.Fatal("create was called although something sits at the name")
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "not a key" {
		t.Fatalf("symlink target changed: %q %v", data, err)
	}
}

func TestAValueOverMaxValueIsRefused(t *testing.T) {
	dir := t.TempDir()
	big := bytes.Repeat([]byte("k"), MaxValue+1)
	if err := os.WriteFile(filepath.Join(dir, "big.key"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	s := Open(dir)
	if _, _, err := s.LoadOrCreate("big.key", func() ([]byte, error) { return []byte("v"), nil }); err == nil {
		t.Error("a stored value over MaxValue was read")
	}
	if _, _, err := s.LoadOrCreate("new.key", func() ([]byte, error) { return big, nil }); err == nil {
		t.Error("a created value over MaxValue was stored")
	}
	if _, err := os.Lstat(filepath.Join(dir, "new.key")); !os.IsNotExist(err) {
		t.Errorf("new.key exists after a refused create (stat err: %v)", err)
	}
	if err := s.Replace("new.key", big); err == nil {
		t.Error("Replace stored a value over MaxValue")
	}
	if err := Memory().Replace("new.key", big); err == nil {
		t.Error("the memory store took a value over MaxValue")
	}
	exact := bytes.Repeat([]byte("k"), MaxValue)
	if got, _, err := s.LoadOrCreate("exact.key", func() ([]byte, error) { return exact, nil }); err != nil || len(got) != MaxValue {
		t.Fatalf("a value of exactly MaxValue: len %d, %v", len(got), err)
	}
	if got, created, err := Open(dir).LoadOrCreate("exact.key", nil); err != nil || created || len(got) != MaxValue {
		t.Fatalf("reading back a value of exactly MaxValue: len %d, %v, %v", len(got), created, err)
	}
}

func TestConcurrentLoadOrCreateCreatesOnce(t *testing.T) {
	for _, tc := range []struct {
		name  string
		store *Store
	}{{"disk", Open(t.TempDir())}, {"memory", Memory()}} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			calls := 0
			gen := func() ([]byte, error) {
				mu.Lock()
				calls++
				n := calls
				mu.Unlock()
				return []byte{byte('a' + n)}, nil
			}
			const n = 16
			values := make([][]byte, n)
			errs := make([]error, n)
			var wg sync.WaitGroup
			for i := range n {
				wg.Add(1)
				go func() {
					defer wg.Done()
					values[i], _, errs[i] = tc.store.LoadOrCreate("ssh-2222.key", gen)
				}()
			}
			wg.Wait()
			if calls != 1 {
				t.Fatalf("create called %d times", calls)
			}
			for i := range n {
				if errs[i] != nil || !bytes.Equal(values[i], values[0]) {
					t.Fatalf("goroutine %d: %q %v, want %q", i, values[i], errs[i], values[0])
				}
			}
		})
	}
}

func TestMemoryStoreWritesNothing(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	s := Memory()
	calls := 0
	gen := func() ([]byte, error) { calls++; return []byte("v1"), nil }
	a, created, err := s.LoadOrCreate("ssh-2222.key", gen)
	if err != nil || !created || string(a) != "v1" {
		t.Fatalf("first: %q %v %v", a, created, err)
	}
	a[0] = 'X' // the caller's copy is its own
	b, created, err := s.LoadOrCreate("ssh-2222.key", gen)
	if err != nil || created || string(b) != "v1" || calls != 1 {
		t.Fatalf("second: %q %v %v calls=%d", b, created, err, calls)
	}
	if err := s.Replace("ssh-2222.key", []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := s.LoadOrCreate("ssh-2222.key", gen); string(c) != "v2" {
		t.Fatalf("after Replace: %q", c)
	}
	if _, _, err := s.LoadOrCreate("../x", gen); err == nil {
		t.Fatal("the memory store took a name that leaves the directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("the memory store wrote %v", entries)
	}
}

func TestOpenSizedUsesItsOwnLimit(t *testing.T) {
	dir := t.TempDir()
	s := OpenSized(dir, 100)
	if err := s.Replace("small.json", bytes.Repeat([]byte("k"), 100)); err != nil {
		t.Fatalf("100 bytes: %v", err)
	}
	if err := s.Replace("small.json", bytes.Repeat([]byte("k"), 101)); err == nil {
		t.Fatal("101 bytes were stored")
	}
	if got, _, err := s.LoadOrCreate("small.json", nil); err != nil || len(got) != 100 {
		t.Fatalf("reading back: %d bytes, %v", len(got), err)
	}
	if err := os.WriteFile(filepath.Join(dir, "big.json"), bytes.Repeat([]byte("k"), 101), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LoadOrCreate("big.json", func() ([]byte, error) { return []byte("v"), nil }); err == nil {
		t.Fatal("a stored value over the store's limit was read")
	}
	// A larger limit takes more than MaxValue; Open keeps MaxValue.
	large := OpenSized(dir, 2*MaxValue)
	if err := large.Replace("large.json", bytes.Repeat([]byte("k"), MaxValue+1)); err != nil {
		t.Fatalf("over MaxValue in a larger store: %v", err)
	}
	if got, _, err := large.LoadOrCreate("large.json", nil); err != nil || len(got) != MaxValue+1 {
		t.Fatalf("reading back: %d bytes, %v", len(got), err)
	}
	if _, _, err := Open(dir).LoadOrCreate("large.json", nil); err == nil {
		t.Fatal("Open read a value over MaxValue")
	}
	if err := Open(dir).Replace("x.json", bytes.Repeat([]byte("k"), MaxValue+1)); err == nil {
		t.Fatal("Open stored a value over MaxValue")
	}
	if Open(dir).Dir() != dir || Memory().Dir() != "" {
		t.Fatal("Dir")
	}
}
