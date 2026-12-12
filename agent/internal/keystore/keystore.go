// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

// Package keystore keeps small secrets the agent must hold across restarts,
// such as a honeypot's host key or certificate, one file per value in a
// private directory. Values are written 0600 through a temp file and a
// rename, so a crash leaves the old value or the new one, never half of
// one. Whether a stored value parses is the caller's business: one that
// does not is overwritten with Replace.
package keystore

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
)

// MaxValue bounds one stored value, read or written, in a store made by
// Open or Memory.
const MaxValue = 64 << 10

// namePattern admits a plain file name: no separator, beginning and ending
// in a letter or digit (Windows drops a trailing dot), at most 64
// characters.
var namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)

// deviceNames are the Windows device names. A file name whose stem is one
// of them, whatever its extension, opens the device on Windows; they are
// refused everywhere so a name means the same on every platform.
var deviceNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// tmpSuffix marks a value being written. A name may not end in it, so no
// value can be another's temp file.
const tmpSuffix = ".tmp"

// beforeTempOpen, when set, runs between the removal of a stale temp file
// and the exclusive open of a new one. Tests set it to plant a link there.
var beforeTempOpen func(tmp string)

// Store holds values in a directory, or in memory when made by Memory.
type Store struct {
	mu  sync.Mutex
	dir string            // "" for a memory store
	mem map[string][]byte // nil for a directory store
	max int               // the largest value read or written, in bytes
}

// Open returns a store over dir, which must exist and be private to the
// agent (config.KeysDir makes it so), holding values of at most MaxValue
// bytes.
func Open(dir string) *Store { return OpenSized(dir, MaxValue) }

// OpenSized is Open with its own limit on a value's size, read or written.
func OpenSized(dir string, maxValue int) *Store { return &Store{dir: dir, max: maxValue} }

// Memory returns a store that keeps values in memory only: they last until
// the process exits.
func Memory() *Store { return &Store{mem: map[string][]byte{}, max: MaxValue} }

// Dir is the directory the store keeps its values in; "" for a memory
// store.
func (s *Store) Dir() string { return s.dir }

func checkName(name string) error {
	stem, _, _ := strings.Cut(name, ".")
	if !namePattern.MatchString(name) || strings.HasSuffix(name, tmpSuffix) || deviceNames[stem] {
		return fmt.Errorf("keys: invalid name %q", name)
	}
	return nil
}

func (s *Store) checkSize(name string, n int) error {
	if n > s.max {
		return fmt.Errorf("keys: %s: value of %d bytes is over the %d-byte limit", name, n, s.max)
	}
	return nil
}

// LoadOrCreate returns the value stored under name, or, when there is none,
// stores and returns what create makes; created says which. The check and
// the create happen under one lock, so callers starting together create
// once. A stored value that cannot be read is an error, and create is not
// called.
func (s *Store) LoadOrCreate(name string, create func() ([]byte, error)) (data []byte, created bool, err error) {
	if err := checkName(name); err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err = s.load(name)
	if err == nil {
		return data, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	data, err = create()
	if err != nil {
		return nil, false, err
	}
	if err := s.store(name, data); err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// Replace stores data under name, over any value already there.
func (s *Store) Replace(name string, data []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.store(name, data)
}

// load returns a copy of the value under name; fs.ErrNotExist if none.
func (s *Store) load(name string) ([]byte, error) {
	if s.mem != nil {
		v, ok := s.mem[name]
		if !ok {
			return nil, fs.ErrNotExist
		}
		return append([]byte(nil), v...), nil
	}
	p := filepath.Join(s.dir, name)
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("keys: %s is not a regular file (mode %v)", p, fi.Mode())
	}
	// A second hard link may make the key the same inode as a file outside
	// the directory: neither read nor chmodded.
	if n := linkCount(fi); n > 1 {
		return nil, fmt.Errorf("keys: %s has %d hard links", p, n)
	}
	if err := s.checkSize(name, int(min(fi.Size(), int64(s.max)+1))); err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// What was opened must be what was checked, not something swapped in.
	if ofi, err := f.Stat(); err != nil || !os.SameFile(fi, ofi) {
		return nil, fmt.Errorf("keys: %s changed while it was opened", p)
	}
	if perm := fi.Mode().Perm(); runtime.GOOS != "windows" && perm&0o077 != 0 {
		if err := f.Chmod(0o600); err != nil {
			return nil, fmt.Errorf("keys: %s is readable by other accounts (mode %v) and could not be narrowed: %w", p, perm, err)
		}
		log.Printf("keys: %s was readable by other accounts (mode %v); set back to 0600", p, perm)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(s.max)+1))
	if err != nil {
		return nil, err
	}
	if err := s.checkSize(name, len(data)); err != nil {
		return nil, err
	}
	return data, nil
}

// store writes data under name: to <name>.tmp, 0600, then renamed over it.
func (s *Store) store(name string, data []byte) error {
	if err := s.checkSize(name, len(data)); err != nil {
		return err
	}
	if s.mem != nil {
		s.mem[name] = append([]byte(nil), data...)
		return nil
	}
	p := filepath.Join(s.dir, name)
	tmp := p + tmpSuffix
	// A temp file left by an interrupted write is stale: remove it (a link
	// is removed, not followed), then create a new one exclusively, so a
	// link planted in between makes the open fail instead of being
	// followed.
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("keys: removing the stale %s: %w", tmp, err)
	}
	if beforeTempOpen != nil {
		beforeTempOpen(tmp)
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("keys: creating %s: %w", tmp, err)
	}
	_, err = f.Write(data)
	if err == nil {
		// The create mode passed through the umask, which may only narrow
		// it; this makes it exactly 0600 whatever the umask.
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, p)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("keys: writing %s: %w", p, err)
	}
	return nil
}
