// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

// The writer: every file the console can cause the agent to write goes
// through it. It creates a file only where nothing is, records each file it
// creates in a manifest kept in the key store, writes again only over a file
// whose bytes are still what it recorded, and removes only such a file.
//
// The paths come from the console and the directories may belong to anyone
// on the host, so the writer assumes a local user races it: it resolves the
// parent directory, checks the resolved path against the rule again, then
// holds every directory from the volume's root down, each checked to be the
// plain directory it looked at, and does everything else relative to the
// last one (os.Root). A file is created exclusively (O_EXCL: a link at the
// name fails the create rather than being followed), read back only through
// a handle that is the file it looked at, replaced by renaming a new file
// over the name (never by writing into an existing file), and removed by
// moving it aside first and checking that what moved is the file it hashed.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/f0rt1ka/f0-deception-agent/internal/decoyhash"
)

// Status is the writer's state as the heartbeat reports it.
type Status struct {
	State   string `json:"state"` // "ok" | "full" | "unreadable" | "unavailable"
	Entries int    `json:"entries"`
	Error   string `json:"error,omitempty"` // at most 500 bytes
}

// Store keeps the manifest: *keystore.Store, opened with
// keystore.OpenSized(keysDir, MaxManifestBytes). When it also has a Dir()
// (the key directory), that directory and the one above it (the state
// directory) are refused as places to write.
type Store interface {
	LoadOrCreate(name string, create func() ([]byte, error)) ([]byte, bool, error)
	Replace(name string, data []byte) error
}

// Outcome is what Create did.
type Outcome string

const (
	Created        Outcome = "created"         // nothing was at the path; the file was made and recorded
	Unchanged      Outcome = "unchanged"       // the agent's own file already holds these bytes
	Replaced       Outcome = "replaced"        // the agent's own, unchanged file now holds the new bytes
	AlreadyPresent Outcome = "already_present" // a file the agent did not write holds exactly these bytes; nothing was written
)

// RemoveOutcome is what Remove did.
type RemoveOutcome string

const (
	Removed RemoveOutcome = "removed"  // the agent's own, unchanged file was deleted
	Missing RemoveOutcome = "missing"  // the agent's file is no longer there
	Changed RemoveOutcome = "changed"  // the agent's file changed (bytes, links, kind): left as it is
	NotOurs RemoveOutcome = "not_ours" // the agent did not create a file at the path
)

const (
	maxStatusError = 500
	// maxFileBytes bounds a file the writer writes or reads back. A
	// heartbeat answer, which carries the bytes, is at most 8 MiB.
	maxFileBytes = 64 << 20
)

// Package variables that tests replace.
var (
	// extraDenied names directories refused at run time, beside the rule's
	// table: the directory of the agent's executable and, on Windows, the
	// system's own directories where the environment puts them.
	extraDenied = func() []string {
		exe, err := os.Executable()
		if err != nil {
			exe = ""
		}
		return runtimeDenied(runtime.GOOS, os.Getenv, exe)
	}
	// pathDenied names the directories on the agent's PATH, refused at run
	// time on every platform: a file created directly in one is a program
	// or a library that a user or a service (root, SYSTEM) runs by its name.
	// PATH is searched in each directory itself, not below it, so only a
	// file directly in one is refused (a stray / or C:\ on PATH, or a home,
	// does not refuse everything under it). The console cannot know a
	// host's PATH, so the shared rule does not hold them.
	pathDenied = func() []string { return pathDirs(runtime.GOOS, os.Getenv("PATH")) }
	// userHomeDir is the agent process's home, a place parent directories
	// may be made in.
	userHomeDir = os.UserHomeDir
	geteuid     = os.Geteuid
	// agentUID is the owner a directory the agent has just made must have
	// before it is set up.
	agentUID  = os.Geteuid
	chownFile = func(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }
	writeData = func(f *os.File, data []byte) error { _, err := f.Write(data); return err }
	// hook runs at the named points, between a check and the step that
	// relies on it, so a test can race the writer there.
	hook = func(point, dir, base string) {}
)

const (
	pointParentResolved = "parent-resolved" // the parent is resolved and checked; nothing is open
	pointAfterLstat     = "after-lstat"     // the name was looked at; it is about to be opened and read
	pointBeforeCreate   = "before-create"   // the entry is recorded; the exclusive create is next
	pointBeforeRename   = "before-rename"   // a replacement is written and recorded; the rename is next
	pointBeforeRemove   = "before-remove"   // the file was hashed; it is about to be moved aside
	pointCreateRefused  = "create-refused"  // the exclusive create failed; the name is about to be looked at
	pointAsideMoved     = "aside-moved"     // a file being removed is moved aside; it is about to be checked and deleted
	pointAfterMkdir     = "after-mkdir"     // a missing parent directory was made; it is about to be opened and set up
	pointOpenDir        = "open-dir"        // a directory is about to be opened by the walk that follows no link (dir)
	pointResolveDir     = "resolve-dir"     // a directory is about to be resolved through its links (dir)
)

// runtimeDenied is extraDenied for an operating system, an environment and
// an executable path. The Windows variables are read as the system set
// them: the table names C:\Windows and C:\Program Files*, but a host may
// keep them elsewhere, and %ProgramData% too.
func runtimeDenied(goos string, getenv func(string) string, exe string) []string {
	var out []string
	add := func(p string) {
		if p != "" && !contains(out, p) {
			out = append(out, p)
		}
	}
	if goos != "windows" {
		if exe != "" {
			add(filepath.Dir(exe))
		}
		return out
	}
	trim := func(s string) string {
		s = strings.TrimRight(s, `\/`)
		if len(s) == 2 && s[1] == ':' {
			return s + `\`
		}
		return s
	}
	if i := strings.LastIndexAny(exe, `\/`); i >= 0 {
		add(trim(exe[:i]))
	}
	for _, v := range []string{"SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		add(trim(getenv(v)))
	}
	if pd := trim(getenv("ProgramData")); pd != "" {
		for _, sub := range []string{`f0-deception`, `ssh`, `Microsoft\Windows\Start Menu\Programs\StartUp`} {
			add(strings.TrimRight(pd, `\`) + `\` + sub)
		}
	}
	return out
}

// pathDirs is the absolute directories of a PATH value on goos, each once:
// an empty or relative entry (one the system would look up from the
// current directory, which the agent never writes by) is left out, as is a
// network share on Windows (the rule refuses those paths anyway). On
// Windows an entry may be quoted, and a trailing separator is dropped but
// for a drive's root; elsewhere the entry is kept as written and, when it
// differs, in its cleaned form too. The writer resolves each through its
// links as it does the other run-time denials.
func pathDirs(goos, value string) []string {
	var out []string
	add := func(p string) {
		if p != "" && !contains(out, p) {
			out = append(out, p)
		}
	}
	if goos == "windows" {
		for _, e := range strings.Split(value, ";") {
			e = strings.TrimSpace(strings.Trim(e, `"`))
			if len(e) < 3 || !(e[0] >= 'A' && e[0] <= 'Z' || e[0] >= 'a' && e[0] <= 'z') || e[1] != ':' || (e[2] != '\\' && e[2] != '/') {
				continue
			}
			if t := strings.TrimRight(e, `\/`); len(t) > 2 {
				e = t
			} else {
				e = e[:2] + `\`
			}
			add(e)
			// Windows resolves . and .. in an entry by name, before it
			// looks anything up, so the directory it searches is the
			// cleaned one.
			add(cleanWindows(e))
		}
		return out
	}
	for _, e := range strings.Split(value, ":") {
		if !strings.HasPrefix(e, "/") {
			continue
		}
		t := strings.TrimRight(e, "/")
		if t == "" {
			t = "/"
		}
		add(t)
		add(path.Clean(e))
	}
	return out
}

// cleanWindows is the drive-absolute Windows path p (X:\ or X:/ first)
// with / as \, repeated separators as one, and . and .. resolved by name
// (.. at the root stays at the root): what the system makes of a PATH
// entry. It is written out here, not filepath.Clean, because pathDirs is
// asked about Windows on every host.
func cleanWindows(p string) string {
	var parts []string
	for _, c := range strings.FieldsFunc(p[2:], func(r rune) bool { return r == '\\' || r == '/' }) {
		switch c {
		case ".":
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, c)
		}
	}
	return p[:2] + `\` + strings.Join(parts, `\`)
}

// deniedBy says whether path is prefix or below it: every platform folds
// case, and on Windows any drive matches, as for the table's prefixes.
func deniedBy(platform, path, prefix string) bool { return within(platform, path, prefix, true) }

var errNoManifest = errors.New("no manifest")

// errNotTheFile: what was opened is not what was looked at (swapped
// between the two), or it has more than one link.
var errNotTheFile = errors.New("not the file that was looked at")

// Writer creates, replaces and removes the files the console asks for. It
// is safe for concurrent use; the agent opens one and shares it, since two
// writers over one store would each overwrite the other's manifest.
type Writer struct {
	mu        sync.Mutex
	store     Store
	entries   []Entry
	platform  string
	agentHome string   // resolved
	ownDirs   []string // the key directory and the state directory
	state     string   // "ok", "unreadable" or "unavailable"
	err       string
	note      string // said in the status while ok: the entries set aside at the start
	// status is what Status answers: set under mu after every change, and
	// read without mu, so a heartbeat never waits on a write stuck in the
	// file system.
	status atomic.Pointer[Status]
}

// publish sets the status from the writer's state. Called with mu held.
func (w *Writer) publish() {
	st := Status{State: w.state, Entries: len(w.entries), Error: w.err}
	if st.State == "ok" && st.Error == "" {
		st.Error = w.note
	}
	if st.State == "ok" && len(w.entries) >= MaxEntries {
		st.State = "full"
	}
	w.status.Store(&st)
}

// Unavailable is a writer that refuses every write and removal: the agent
// has no state directory to keep a manifest in.
func Unavailable(reason string) *Writer {
	w := &Writer{platform: PlatformOf(runtime.GOOS), state: "unavailable", err: bound(reason)}
	w.publish()
	return w
}

// Open reads the manifest from store and returns a writer, never nil. An
// absent manifest is an empty one. One that cannot be read makes the writer
// refuse every write and removal (manifest_unreadable) until the operator
// moves it aside: it is never rewritten. Entries whose file is gone are
// dropped.
func Open(store Store) *Writer {
	if store == nil {
		return Unavailable("no key store")
	}
	w := &Writer{store: store, platform: PlatformOf(runtime.GOOS), state: "ok"}
	defer w.publish()
	if home, err := userHomeDir(); err == nil && filepath.IsAbs(home) {
		if r, err := filepath.EvalSymlinks(home); err == nil {
			home = r
		}
		w.agentHome = filepath.Clean(home)
	}
	where := ManifestName
	if d, ok := store.(interface{ Dir() string }); ok && d.Dir() != "" {
		keys, err := filepath.Abs(d.Dir())
		if err != nil {
			keys = filepath.Clean(d.Dir())
		}
		w.ownDirs = []string{keys, filepath.Dir(keys)}
		where = filepath.Join(keys, ManifestName)
	}
	data, _, err := store.LoadOrCreate(ManifestName, func() ([]byte, error) { return nil, errNoManifest })
	if err == nil {
		w.entries, err = parseManifest(data, w.platform)
	} else if errors.Is(err, errNoManifest) {
		err = nil
	}
	if err != nil {
		w.entries = nil
		w.state = "unreadable"
		w.err = bound(fmt.Sprintf("the manifest %s cannot be read (%v); every deployment, planted file and removal is refused until it is moved aside", where, err))
		log.Printf("host writes: %s", w.err)
		return w
	}
	// An entry whose path the rule now refuses as denied (the lists grow
	// between releases; PATH and the agent's own directories can differ
	// between runs) is set aside: kept and counted, never dropped, and
	// never acted on (check refuses it, before anything reaches the path).
	aside := 0
	for _, e := range w.entries {
		if _, err := w.check(e.Path); err != nil {
			aside++
			log.Printf("host writes: %v", err)
		}
	}
	if aside > 0 {
		w.note = fmt.Sprintf("%d recorded file(s) in places now refused are set aside: left where they are and no longer acted on (see the agent's log)", aside)
	}
	cleaned := w.removeLeftovers()
	if w.dropGone() || cleaned {
		if err := w.save(); err != nil {
			log.Printf("host writes: dropping the entries of files that are gone: %v", err)
		}
	}
	return w
}

// removeLeftovers removes what a crash left of a replacement or a removal:
// the file at each recorded leftover name, when it is still a regular file
// with one link holding exactly the bytes the agent put there. Anything
// else at that name is left in place. Every leftover record is cleared.
func (w *Writer) removeLeftovers() bool {
	changed := false
	for i := range w.entries {
		e := &w.entries[i]
		if e.Leftover == "" {
			continue
		}
		if _, err := w.check(e.Path); err != nil {
			continue // set aside: its leftover is neither looked at nor forgotten
		}
		if err := w.removeLeftover(*e); err != nil {
			log.Printf("host writes: %s, left by an earlier run, is left in place: %v", e.Leftover, err)
		}
		e.Leftover, e.LeftoverSHA256 = "", ""
		changed = true
	}
	return changed
}

var errNotLeftover = errors.New("it is not what the agent left there")

func (w *Writer) removeLeftover(e Entry) error {
	if _, err := w.check(e.Path); err != nil {
		return err
	}
	root, _, err := openDirNoFollow(filepath.Dir(e.Path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	name := filepath.Base(e.Leftover)
	fi, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errNotLeftover
	}
	sum, err := hashVerified(root, name, fi)
	if errors.Is(err, errNotTheFile) || (err == nil && sum != e.LeftoverSHA256) {
		return errNotLeftover
	}
	if err != nil {
		return err
	}
	removed, err := removeVerified(root, name, fi, name+"."+randomHex()+".tmp")
	if err == nil && !removed {
		return errNotLeftover
	}
	return err
}

// Status is the writer's state: "full" while MaxEntries files are recorded.
// It does not wait for a write or a removal in progress: it answers the
// state as it was after the last one.
func (w *Writer) Status() Status {
	if st := w.status.Load(); st != nil {
		return *st
	}
	return Status{State: "unavailable", Error: "the writer was not opened"}
}

// Owns says whether the file at path is one the agent created and has
// recorded (a file found present is not).
func (w *Writer) Owns(path string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state != "ok" {
		return false
	}
	if _, err := w.check(path); err != nil {
		return false
	}
	t, err := w.lookup(path)
	if err != nil {
		return false
	}
	if _, err := w.check(t.key); err != nil {
		return false
	}
	i := w.find(t.key)
	if i < 0 && t.parent != "" {
		root, _, err := openDirNoFollow(t.parent)
		if err != nil {
			return false
		}
		defer root.Close()
		if fi, err := root.Lstat(t.base); err == nil {
			i = w.findFolded(root, t, fi)
		}
	}
	return i >= 0 && w.entries[i].Kind == KindCreated
}

// Create writes data at path, only where nothing is or over the agent's own
// unchanged file; a file the agent did not write is used only when its
// bytes are exactly data (already_present), and is never written. origin
// names what asked ("deployment:<id>", "sensor:planted_credential",
// "breadcrumb:<id>"). A refusal is a *Refusal.
func (w *Writer) Create(path string, data []byte, origin string) (Outcome, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer w.publish()
	if r := w.refuseState(); r != nil {
		return "", r
	}
	if !validOrigin(origin) {
		return "", errors.New("host writes: the origin is empty, too long or not text")
	}
	if len(data) > maxFileBytes {
		return "", fmt.Errorf("host writes: %d bytes, over the %d-byte limit", len(data), maxFileBytes)
	}
	t, err := w.resolve(path)
	if err != nil {
		return "", err
	}
	hook(pointParentResolved, t.parent, t.base)
	root, parent, err := openDirNoFollow(t.parent)
	if err != nil {
		return "", err
	}
	defer root.Close()
	i := w.find(t.key)
	fi, err := root.Lstat(t.base)
	if errors.Is(err, fs.ErrNotExist) {
		return w.createNew(root, parent, t, i, data, origin)
	}
	if err != nil {
		if busy(err) {
			if i >= 0 && w.entries[i].Kind == KindCreated {
				return "", w.inUse(t, "read")
			}
			return "", w.notOursUnreadable(t)
		}
		return "", err
	}
	if i < 0 {
		i = w.findFolded(root, t, fi)
	}
	if i >= 0 && w.entries[i].Kind == KindCreated {
		return w.rewrite(root, parent, t, i, fi, data, origin)
	}
	return w.usePresent(root, t, i, fi, data, origin)
}

// createNew records the file, then creates it exclusively. Recording
// first means a crash leaves an entry whose file is missing (dropped at the
// next start) or holds part of the bytes (changed_since_written: never
// written over or removed), never a file the agent wrote and does not know.
func (w *Writer) createNew(root *os.Root, parent os.FileInfo, t target, i int, data []byte, origin string) (Outcome, error) {
	if i < 0 {
		if err := w.roomForOne(); err != nil {
			return "", err
		}
	}
	// An entry for this path whose file is gone is stale: it is replaced.
	undo, err := w.put(i, Entry{Path: t.key, SHA256: decoyhash.Of(data), Created: time.Now().UTC(), Origin: origin, Kind: KindCreated})
	if err != nil {
		return "", err
	}
	hook(pointBeforeCreate, t.parent, t.base)
	if err := writeNew(root, t.base, parent, data); err != nil {
		undo()
		// The exclusive create failed because something was planted at the
		// name in the race. "Exists" says so whatever is at the name now
		// (the planted thing may be gone again); Windows may say "is a
		// directory" or "access denied" instead, so then the name is
		// looked at.
		var ce *createError
		if errors.As(err, &ce) {
			hook(pointCreateRefused, t.parent, t.base)
			if errors.Is(err, fs.ErrExist) {
				return "", w.notOurs(t)
			}
			if _, lerr := root.Lstat(t.base); lerr == nil || !errors.Is(lerr, fs.ErrNotExist) {
				return "", w.notOurs(t)
			}
		}
		return "", err
	}
	return Created, nil
}

// rewrite handles a path the agent created and recorded.
func (w *Writer) rewrite(root *os.Root, parent os.FileInfo, t target, i int, fi os.FileInfo, data []byte, origin string) (Outcome, error) {
	e := w.entries[i]
	if !fi.Mode().IsRegular() {
		return "", w.notRegular(t)
	}
	hook(pointAfterLstat, t.parent, t.base)
	sum, err := hashVerified(root, t.base, fi)
	if errors.Is(err, errNotTheFile) {
		return "", w.notRegular(t)
	}
	if isInUse(err) {
		return "", w.inUse(t, "read")
	}
	if err != nil {
		return "", err
	}
	if sum != e.SHA256 {
		return "", &Refusal{Reason: "changed_since_written", Detail: t.requested + " was written by this agent and has changed since; it is left as it is: delete it on the host to have it written again"}
	}
	next := decoyhash.Of(data)
	if next == e.SHA256 {
		return Unchanged, nil
	}
	// The temporary file is recorded before it is made, so a crash before
	// the rename leaves a file the next start knows to remove. It is named
	// from the recorded path (the same directory as t.base, perhaps
	// spelt another way).
	pending := e
	pending.Leftover = e.Path + "." + randomHex() + ".tmp"
	pending.LeftoverSHA256 = next
	tmp := filepath.Base(pending.Leftover)
	undo, err := w.put(i, pending)
	if err != nil {
		return "", err
	}
	if err := writeNew(root, tmp, parent, data); err != nil {
		undo()
		if busy(err) {
			return "", w.inUse(t, "replaced") // the directory may not be written
		}
		return "", err
	}
	hook(pointBeforeRename, t.parent, t.base)
	if err := root.Rename(tmp, t.base); err != nil {
		_ = root.Remove(tmp)
		undo()
		if busy(err) {
			return "", w.inUse(t, "replaced")
		}
		return "", err
	}
	// The file is replaced: the entry says so whether or not the manifest
	// can be saved now. Unsaved, the next start finds the old hash and
	// leaves the file alone (changed_since_written).
	w.entries[i] = Entry{Path: e.Path, SHA256: next, Created: time.Now().UTC(), Origin: origin, Kind: KindCreated}
	if err := w.save(); err != nil {
		log.Printf("host writes: recording the replacement of %s: %v", e.Path, err)
	}
	return Replaced, nil
}

// usePresent handles a file the agent did not create: not recorded, or
// recorded as present. It is used when it is a regular file with one link
// holding exactly data; usePresent writes nothing to it, its times and owner
// included. Once recorded, the sensor that watches it may set its times
// through SetTimes (arming its access time; its modification time is kept),
// never its bytes, mode or owner.
func (w *Writer) usePresent(root *os.Root, t target, i int, fi os.FileInfo, data []byte, origin string) (Outcome, error) {
	if !fi.Mode().IsRegular() || fi.Size() != int64(len(data)) {
		return "", w.notOurs(t)
	}
	hook(pointAfterLstat, t.parent, t.base)
	same, err := equalVerified(root, t.base, fi, data)
	if errors.Is(err, errNotTheFile) || (err == nil && !same) {
		return "", w.notOurs(t)
	}
	if isInUse(err) {
		return "", w.notOursUnreadable(t)
	}
	if err != nil {
		return "", err
	}
	if i >= 0 {
		return AlreadyPresent, nil
	}
	if err := w.roomForOne(); err != nil {
		return "", err
	}
	if _, err := w.put(-1, Entry{Path: t.key, SHA256: decoyhash.Of(data), Created: time.Now().UTC(), Origin: origin, Kind: KindPresent}); err != nil {
		return "", err
	}
	return AlreadyPresent, nil
}

// Remove deletes the file at path when the agent created it and it is
// unchanged: a regular file with one link whose bytes are the ones
// recorded. A file found present is left in place, with a *Refusal
// exists_not_ours saying so.
func (w *Writer) Remove(path string) (RemoveOutcome, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	defer w.publish()
	if r := w.refuseState(); r != nil {
		return "", r
	}
	if _, err := w.check(path); err != nil {
		return "", err
	}
	t, err := w.lookup(path)
	if err != nil {
		return "", err
	}
	if _, err := w.check(t.key); err != nil {
		return "", err
	}
	var root *os.Root
	var fi os.FileInfo
	lerr := fs.ErrNotExist // the parent is gone, so is the file
	if t.parent != "" {
		root, _, err = openDirNoFollow(t.parent)
		if err != nil {
			return "", err
		}
		defer root.Close()
		fi, lerr = root.Lstat(t.base)
	}
	i := w.find(t.key)
	if i < 0 && lerr == nil {
		i = w.findFolded(root, t, fi)
	}
	if i < 0 {
		return NotOurs, nil
	}
	if w.entries[i].Kind == KindPresent {
		return NotOurs, &Refusal{Reason: "exists_not_ours", Detail: t.requested + " was present before the agent was asked to write it; left in place"}
	}
	if errors.Is(lerr, fs.ErrNotExist) {
		w.drop(i)
		return Missing, nil
	}
	if lerr != nil {
		if busy(lerr) {
			return "", w.inUse(t, "read")
		}
		return "", lerr
	}
	if !fi.Mode().IsRegular() {
		return Changed, nil
	}
	hook(pointAfterLstat, t.parent, t.base)
	sum, err := hashVerified(root, t.base, fi)
	if errors.Is(err, errNotTheFile) {
		return Changed, nil
	}
	if isInUse(err) {
		return "", w.inUse(t, "read")
	}
	if err != nil {
		return "", err
	}
	if sum != w.entries[i].SHA256 {
		return Changed, nil
	}
	// The aside name is recorded before the file is moved there, so a
	// crash before the delete leaves a file the next start knows to remove.
	pending := w.entries[i]
	pending.Leftover = pending.Path + "." + randomHex() + ".tmp"
	pending.LeftoverSHA256 = pending.SHA256
	undo, err := w.put(i, pending)
	if err != nil {
		return "", err
	}
	hook(pointBeforeRemove, t.parent, t.base)
	removed, err := removeVerified(root, t.base, fi, filepath.Base(pending.Leftover))
	if !removed {
		undo()
	}
	if isInUse(err) {
		return "", w.inUse(t, "removed")
	}
	if err != nil {
		return "", err
	}
	if !removed {
		return Changed, nil
	}
	w.drop(i)
	return Removed, nil
}

// target is a path the writer acts on.
type target struct {
	requested string // the path asked for, in its normal form: the one a message names
	parent    string // the parent directory, links resolved; "" when it does not exist (lookup only)
	base      string // the file's name
	key       string // the path recorded: the resolved parent and the name, in normal form
}

// resolve checks path, makes its missing parent directories (inside a home
// only), resolves the parent and checks the resolved path again.
func (w *Writer) resolve(path string) (target, error) {
	p, err := w.check(path)
	if err != nil {
		return target{}, err
	}
	dir, base := filepath.Dir(p), filepath.Base(p)
	ancestor, missing := dir, []string(nil)
	for {
		_, err := os.Lstat(ancestor)
		if err == nil {
			break
		}
		up := filepath.Dir(ancestor)
		if !errors.Is(err, fs.ErrNotExist) || up == ancestor {
			if part, ok := notPlainOnTheWay(ancestor); ok {
				return target{}, &Refusal{Reason: "denied", Detail: dir + " cannot be resolved: " + part + " is not a plain directory (a junction or another reparse point the agent does not follow, or a file)"}
			}
			return target{}, err
		}
		missing = append([]string{filepath.Base(ancestor)}, missing...)
		ancestor = up
	}
	resolved, err := resolveDir(ancestor)
	if err != nil {
		return target{}, err
	}
	// The whole path as it will be once the directories are made: checked
	// before any is made, so none is made in a denied place.
	full := filepath.Join(append(append([]string{resolved}, missing...), base)...)
	if _, err := w.check(full); err != nil {
		return target{}, resolvesTo(full)
	}
	if len(missing) > 0 {
		if err := w.makeParents(resolved, missing, dir); err != nil {
			return target{}, err
		}
	}
	parent, err := resolveDir(dir)
	if err != nil {
		return target{}, err
	}
	key, err := w.check(filepath.Join(parent, base))
	if err != nil {
		return target{}, resolvesTo(filepath.Join(parent, base))
	}
	return target{requested: p, parent: parent, base: base, key: key}, nil
}

// lookup finds the recorded form of path for a removal or Owns: it makes
// nothing, and a path the rule now denies (a deny list that grew in an
// upgrade, say) is still looked up, since only a file the agent recorded is
// ever removed.
func (w *Writer) lookup(path string) (target, error) {
	p, err := normalForm(w.platform, path)
	if err != nil {
		return target{}, err
	}
	dir, base := filepath.Dir(p), filepath.Base(p)
	parent, err := resolveDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return target{requested: p, base: base, key: p}, nil
	}
	if err != nil {
		return target{}, err
	}
	key, err := normalForm(w.platform, filepath.Join(parent, base))
	if err != nil {
		return target{}, resolvesTo(filepath.Join(parent, base))
	}
	return target{requested: p, parent: parent, base: base, key: key}, nil
}

// check is the rule and the agent's own directories: the normal form of p,
// or a *Refusal. A path refused as denied that the manifest records is set
// aside: the refusal says so, and every operation that reaches a recorded
// file checks first, so nothing reaches it.
func (w *Writer) check(p string) (string, error) {
	n, err := w.checkRule(p)
	if err == nil {
		return n, nil
	}
	var r *Refusal
	if errors.As(err, &r) && r.Reason == "denied" {
		if k, kerr := normalForm(w.platform, p); kerr == nil && w.find(k) >= 0 {
			return "", &Refusal{Reason: "denied", Detail: k + " is now a refused location (" + r.Detail + "); the file this agent wrote there is left where it is and is no longer read, changed or removed"}
		}
	}
	return "", err
}

// checkRule is check without the set-aside entries.
func (w *Writer) checkRule(p string) (string, error) {
	n, err := CheckPath(w.platform, p)
	if err != nil {
		return "", err
	}
	for _, d := range append(extraDenied(), w.ownDirs...) {
		if d == "" {
			continue
		}
		forms := []string{d}
		if r, err := filepath.EvalSymlinks(d); err == nil && r != d {
			forms = append(forms, r)
		}
		for _, form := range forms {
			if deniedBy(w.platform, n, form) {
				return "", &Refusal{Reason: "denied", Detail: "under " + d + ", one of the agent's own or the system's directories on this host"}
			}
		}
	}
	for _, d := range pathDenied() {
		forms := []string{d}
		if r, err := filepath.EvalSymlinks(d); err == nil && r != d {
			forms = append(forms, r)
		}
		for _, form := range forms {
			if directlyIn(w.platform, n, form) {
				return "", &Refusal{Reason: "denied", Detail: "directly in " + d + ", a directory on the agent's PATH: a program or library put there runs when a user or a service calls it by name"}
			}
		}
	}
	return n, nil
}

// resolveDir is filepath.EvalSymlinks of an existing directory. Where it
// fails because a part of the path is something it does not follow (on
// Windows a junction or another reparse point that stands for another
// name, which EvalSymlinks refuses with ERROR_PATH_NOT_FOUND), or a file,
// the answer is the typed refusal; a path that is really missing keeps its
// error (fs.ErrNotExist), which callers read as "not there".
func resolveDir(dir string) (string, error) {
	hook(pointResolveDir, dir, "")
	r, err := filepath.EvalSymlinks(dir)
	if err == nil {
		return r, nil
	}
	if part, ok := notPlainOnTheWay(dir); ok {
		return "", &Refusal{Reason: "denied", Detail: dir + " cannot be resolved: " + part + " is not a plain directory (a junction or another reparse point the agent does not follow, or a file)"}
	}
	return "", err
}

// notPlainOnTheWay walks dir from its volume's root, each component looked
// at from the handle of the one above it, and names the first that exists
// and is neither a plain directory nor a symbolic link (a symbolic link is
// EvalSymlinks' to follow). A component that is missing ends the walk:
// false.
func notPlainOnTheWay(dir string) (string, bool) {
	vol := filepath.VolumeName(dir)
	r, err := os.OpenRoot(vol + string(filepath.Separator))
	if err != nil {
		return "", false
	}
	defer func() { r.Close() }()
	so := vol
	for _, c := range strings.FieldsFunc(dir[len(vol):], func(c rune) bool { return c < 0x80 && os.IsPathSeparator(uint8(c)) }) {
		so += string(filepath.Separator) + c
		fi, err := r.Lstat(c)
		if err != nil || fi.Mode()&fs.ModeSymlink != 0 {
			return "", false
		}
		if !plainDirectory(fi) {
			return so, true
		}
		sub, err := r.OpenRoot(c)
		if err != nil {
			return "", false
		}
		si, err := sub.Stat(".")
		if err != nil || !os.SameFile(fi, si) || !heldDirectoryIsPlain(sub) {
			sub.Close()
			return so, true
		}
		r.Close()
		r = sub
	}
	return "", false
}

func resolvesTo(p string) error {
	return &Refusal{Reason: "denied", Detail: "resolves to " + p}
}

// normalForm is CheckPath's normal form of p, also for a path that is
// well-formed but denied.
func normalForm(platform, p string) (string, error) {
	n, err := CheckPath(platform, p)
	if err == nil {
		return n, nil
	}
	var r *Refusal
	if !errors.As(err, &r) || r.Reason != "denied" || (platform != "unix" && platform != "darwin" && platform != "windows") {
		return "", err
	}
	windows := platform == "windows"
	drive, parts := splitVolume(p, windows)
	if parts == nil {
		return "", err
	}
	sep := "/"
	if windows {
		sep = `\`
	}
	return drive + sep + strings.Join(parts, sep), nil
}

// makeParents makes the missing directories below ancestor (resolved),
// 0700, each given the home's owner when the agent runs as root. Only
// inside a home directory: anywhere else the operator makes them.
func (w *Writer) makeParents(ancestor string, missing []string, dir string) error {
	home, ok := homeOf(w.platform, ancestor, w.agentHome)
	if !ok {
		return &Refusal{Reason: "parent_outside_home", Detail: dir + " does not exist, and the agent makes a missing directory only inside a home directory: make it on the host, or choose a path in a home"}
	}
	hroot, homeInfo, err := openDirNoFollow(home)
	if err != nil {
		return err
	}
	hroot.Close()
	// The directories are made in the ancestor, held by the same walk, so a
	// link or junction anywhere above them is refused, not followed.
	root, _, err := openDirNoFollow(ancestor)
	if err != nil {
		return err
	}
	defer root.Close()
	return makeDirs(root, ancestor, missing, homeInfo)
}

// missingDir is openDirNoFollow's refusal when a part of the directory is
// not there: still the *Refusal, and fs.ErrNotExist to errors.Is.
type missingDir struct{ *Refusal }

func (m missingDir) Unwrap() []error { return []error{m.Refusal, fs.ErrNotExist} }

// openDirNoFollow opens dir by walking down from its volume's root, one
// component at a time: each must be a plain directory (not a link, not a
// junction), the handle opened must be the directory that was looked at,
// and, on Windows, the reparse tag read from that handle must not stand for
// another name (reparseTagIsLink). A link swapped into any component after the parent was resolved is
// refused, never followed. It returns the open directory and its Stat.
func openDirNoFollow(dir string) (*os.Root, os.FileInfo, error) {
	hook(pointOpenDir, dir, "")
	changed := &Refusal{Reason: "denied", Detail: dir + " changed while it was opened, or a part of it is not a plain directory (a link, a junction or another reparse point the agent does not follow)"}
	vol := filepath.VolumeName(dir)
	r, err := os.OpenRoot(vol + string(filepath.Separator))
	if err != nil {
		return nil, nil, err
	}
	info, err := r.Stat(".")
	if err != nil {
		r.Close()
		return nil, nil, err
	}
	for _, c := range strings.FieldsFunc(dir[len(vol):], func(c rune) bool { return c < 0x80 && os.IsPathSeparator(uint8(c)) }) {
		fi, err := r.Lstat(c)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.Close()
			return nil, nil, err
		}
		if err != nil {
			r.Close()
			return nil, nil, missingDir{changed}
		}
		if !plainDirectory(fi) {
			r.Close()
			return nil, nil, changed
		}
		sub, err := r.OpenRoot(c)
		r.Close()
		if err != nil {
			return nil, nil, changed
		}
		si, err := sub.Stat(".")
		if err != nil || !os.SameFile(fi, si) || !heldDirectoryIsPlain(sub) {
			sub.Close()
			return nil, nil, changed
		}
		r, info = sub, si
	}
	return r, info, nil
}

// writeNew creates name exclusively in root, 0600, owned as its directory
// when root, writes data and syncs it. On any failure after the create the
// file is emptied and removed (if it is still the one made).
func writeNew(root *os.Root, name string, dir os.FileInfo, data []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return &createError{err}
	}
	made, err := f.Stat()
	if err == nil {
		// The create mode passed through the umask; this makes it exactly
		// 0600.
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = setOwner(f, dir)
	}
	if err == nil {
		err = writeData(f, data)
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		_ = f.Truncate(0)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil && made != nil {
		if now, lerr := root.Lstat(name); lerr == nil && os.SameFile(now, made) {
			_ = root.Remove(name)
		}
	}
	return err
}

// openVerified opens name for reading: it must be the regular file fi
// describes, with one link; errNotTheFile otherwise.
func openVerified(root *os.Root, name string, fi os.FileInfo) (*os.File, error) {
	f, err := root.OpenFile(name, openReadFlags, 0)
	if err != nil {
		// Swapped since it was looked at (gone, or a link that leads out
		// of the directory): not the file. The type is compared too: a
		// file system that hands a removed file's inode number straight
		// to the link that replaced it (ext4 does) makes SameFile true
		// for the two.
		if now, lerr := root.Lstat(name); lerr != nil || !now.Mode().IsRegular() || !os.SameFile(now, fi) {
			return nil, errNotTheFile
		}
		if busy(err) {
			return nil, &inUseError{err}
		}
		return nil, err
	}
	ofi, err := f.Stat()
	if err != nil || !ofi.Mode().IsRegular() || !os.SameFile(fi, ofi) {
		f.Close()
		return nil, errNotTheFile
	}
	if n, err := linkCount(f, ofi); err != nil || n != 1 {
		f.Close()
		return nil, errNotTheFile
	}
	// A reparse point at the name itself is never the file, whatever its
	// tag (Windows; nothing is one elsewhere).
	if rp, err := isReparsePoint(f); err != nil || rp {
		f.Close()
		return nil, errNotTheFile
	}
	return f, nil
}

// hashVerified is the decoyhash of the file at name, read through a
// verified handle; a file over maxFileBytes hashes to "" (matches nothing).
func hashVerified(root *os.Root, name string, fi os.FileInfo) (string, error) {
	f, err := openVerified(root, name, fi)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return hashOpen(f)
}

// hashOpen is the hash of what f holds from where it is, "" when it is
// over maxFileBytes.
func hashOpen(f *os.File) (string, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxFileBytes+1))
	if busy(err) {
		return "", &inUseError{err} // a locked byte range
	}
	if err != nil {
		return "", err
	}
	if n > maxFileBytes {
		return "", nil
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// equalVerified says whether the file at name holds exactly data, reading
// at most len(data)+1 bytes through a verified handle.
func equalVerified(root *os.Root, name string, fi os.FileInfo, data []byte) (bool, error) {
	f, err := openVerified(root, name, fi)
	if err != nil {
		return false, err
	}
	defer f.Close()
	got, err := io.ReadAll(io.LimitReader(f, int64(len(data))+1))
	if busy(err) {
		return false, &inUseError{err}
	}
	if err != nil {
		return false, err
	}
	return string(got) == string(data), nil
}

// removeVerified deletes name only if it is still the file fi describes:
// it moves the name aside to a random name, checks that what moved is that
// file, and deletes it; anything else is put back. false: something else
// was there.
func removeVerified(root *os.Root, name string, fi os.FileInfo, aside string) (bool, error) {
	if err := root.Rename(name, aside); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if busy(err) {
			return false, &inUseError{err}
		}
		return false, err
	}
	hook(pointAsideMoved, "", aside)
	moved, err := root.Lstat(aside)
	if err == nil && moved.Mode().IsRegular() && os.SameFile(moved, fi) {
		if err := root.Remove(aside); err != nil {
			putBack(root, aside, name)
			if busy(err) {
				return false, &inUseError{err}
			}
			return false, err
		}
		return true, nil
	}
	putBack(root, aside, name)
	return false, nil
}

// putBack returns what removeVerified moved aside to its name without
// replacing anything that has appeared there since: a hard link, which
// fails if the name exists; for a directory, which cannot be linked, a
// rename when the name is still free.
func putBack(root *os.Root, aside, name string) {
	if err := root.Link(aside, name); err == nil {
		_ = root.Remove(aside)
		return
	}
	if _, err := root.Lstat(name); errors.Is(err, fs.ErrNotExist) {
		if err := root.Rename(aside, name); err == nil {
			return
		}
	}
	log.Printf("host writes: something replaced %s while it was being removed; it was left as %s", name, aside)
}

func randomHex() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (w *Writer) refuseState() *Refusal {
	switch w.state {
	case "unavailable":
		return &Refusal{Reason: "unavailable", Detail: "host writes are unavailable: " + w.err}
	case "unreadable":
		return &Refusal{Reason: "manifest_unreadable", Detail: w.err}
	}
	return nil
}

func (w *Writer) notOurs(t target) error {
	return &Refusal{Reason: "exists_not_ours", Detail: "a file is at " + t.requested + " that this agent did not create; it is used only while its bytes are exactly what was asked for, and is never overwritten or removed by the agent: delete it on the host or choose another path"}
}

func (w *Writer) notRegular(t target) error {
	return &Refusal{Reason: "not_regular", Detail: t.requested + " was written by this agent but is no longer a regular file with one link; it is left as it is"}
}

// inUse (reason in_use): the agent's own file is there but cannot be
// read, replaced or removed now. The writer does not wait or try again; the next request
// does.
func (w *Writer) inUse(t target, what string) error {
	return &Refusal{Reason: "in_use", Detail: t.requested + " was written by this agent but could not be " + what + " now (another program has it open or locked, or access to it is denied, as for a read-only file); it is left as it is and stays recorded: ask again once it is free"}
}

// notOursUnreadable: a file the agent did not create that it cannot read,
// so it cannot be shown to hold exactly the bytes asked for.
func (w *Writer) notOursUnreadable(t target) error {
	r := w.notOurs(t).(*Refusal)
	r.Detail += " (it could not be read: another program has it open or locked, or access to it is denied)"
	return r
}

// createError is the failure of an exclusive create itself, as opposed to
// a failure while the new file is written.
type createError struct{ err error }

func (e *createError) Error() string { return e.err.Error() }
func (e *createError) Unwrap() error { return e.err }

// inUseError is a failure to open, read, move or delete a file that is the
// one looked at, because another program holds it or access is denied
// (busy).
type inUseError struct{ err error }

func (e *inUseError) Error() string { return e.err.Error() }
func (e *inUseError) Unwrap() error { return e.err }

func isInUse(err error) bool {
	var u *inUseError
	return errors.As(err, &u)
}

func (w *Writer) find(key string) int {
	return slices.IndexFunc(w.entries, func(e Entry) bool { return e.Path == key })
}

// findFolded is the entry for the file the walk found at t (fi, from
// root.Lstat(t.base) on the directory held), recorded under another case
// of the same name in the same directory: where the file system folds case
// (macOS, Windows), and nowhere else. The candidates are chosen by name,
// then each is looked up through root, never by its recorded path (which
// would follow a link put in a parent since): it is the entry only when its
// name in the held directory is the file fi describes.
func (w *Writer) findFolded(root *os.Root, t target, fi os.FileInfo) int {
	for _, i := range foldedCandidates(w.platform, w.entries, t.key) {
		other, err := root.Lstat(baseOf(w.platform, w.entries[i].Path))
		if err == nil && os.SameFile(other, fi) {
			return i
		}
	}
	return -1
}

// foldedCandidates are the entries whose path is key under the path rule's
// folding, on a platform whose file systems fold case; none elsewhere.
func foldedCandidates(platform string, entries []Entry, key string) []int {
	if platform != "darwin" && platform != "windows" {
		return nil
	}
	want := fold(key)
	var out []int
	for i, e := range entries {
		if fold(e.Path) == want {
			out = append(out, i)
		}
	}
	return out
}

// baseOf is the last component of a recorded path of platform.
func baseOf(platform, p string) string {
	sep := "/"
	if platform == "windows" {
		sep = `\`
	}
	return p[strings.LastIndex(p, sep)+1:]
}

// roomForOne refuses a new entry at the cap, after dropping entries whose
// file is gone. Nothing is evicted.
func (w *Writer) roomForOne() error {
	if len(w.entries) < MaxEntries {
		return nil
	}
	if w.dropGone() {
		if err := w.save(); err != nil {
			log.Printf("host writes: dropping the entries of files that are gone: %v", err)
		}
	}
	if len(w.entries) < MaxEntries {
		return nil
	}
	return &Refusal{Reason: "manifest_full", Detail: fmt.Sprintf("%d files written by this agent are recorded; retire or delete some", MaxEntries)}
}

// dropGone drops the entries whose file no longer exists; true if any.
func (w *Writer) dropGone() bool {
	n := len(w.entries)
	w.entries = slices.DeleteFunc(w.entries, func(e Entry) bool {
		if _, err := w.check(e.Path); err != nil {
			return false // set aside: never dropped, the record is the only trace
		}
		return gone(e.Path)
	})
	return len(w.entries) != n
}

// gone says whether nothing is at the recorded path p, through the walk
// that follows no link. A link or a junction on the way keeps the entry:
// the file is not looked for through it.
func gone(p string) bool {
	root, _, err := openDirNoFollow(filepath.Dir(p))
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	defer root.Close()
	_, err = root.Lstat(filepath.Base(p))
	return errors.Is(err, fs.ErrNotExist)
}

// put records e at index i (appended when i < 0) and saves the manifest;
// on failure nothing changes. undo restores the entries as they were.
func (w *Writer) put(i int, e Entry) (undo func(), err error) {
	before := slices.Clone(w.entries)
	if i < 0 {
		w.entries = append(w.entries, e)
	} else {
		w.entries[i] = e
	}
	if err := w.save(); err != nil {
		w.entries = before
		return nil, fmt.Errorf("host writes: recording %s: %w", e.Path, err)
	}
	return func() {
		w.entries = before
		if err := w.save(); err != nil {
			log.Printf("host writes: taking back the entry of %s: %v", e.Path, err)
		}
	}, nil
}

// drop forgets entry i. If the manifest cannot be saved the entry stays on
// disk, for a file that is gone: the next start drops it.
func (w *Writer) drop(i int) {
	path := w.entries[i].Path
	w.entries = slices.Delete(w.entries, i, i+1)
	if err := w.save(); err != nil {
		log.Printf("host writes: dropping the entry of %s: %v", path, err)
	}
}

func (w *Writer) save() error {
	data, err := encodeManifest(w.entries)
	if err != nil {
		return err
	}
	return w.store.Replace(ManifestName, data)
}

// bound cuts s to at most maxStatusError bytes, between two runes.
func bound(s string) string {
	if len(s) <= maxStatusError {
		return s
	}
	cut := maxStatusError
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
