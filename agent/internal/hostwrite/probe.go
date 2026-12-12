// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"time"
)

// SetTimes sets the access and modification times of the file at path,
// which must be recorded (created by the agent, or found present). The file
// is reached the way a removal reaches it (the directory walk that follows
// no link, then an open checked to be the regular, single-link file that
// was looked at, which does not block on a FIFO), its bytes are checked
// against the record, and the times are set on that open handle, never by
// name. A path not recorded is refused exists_not_ours; changed bytes,
// changed_since_written; no longer a regular file with one link (a link or
// a FIFO swapped in, say), not_regular; a file the agent may not read or
// change, in_use. A file that is gone answers an error for which
// os.IsNotExist is true.
func (w *Writer) SetTimes(path string, atime, mtime time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	f, t, e, done, err := w.openRecorded(path)
	if err != nil {
		return err
	}
	defer done()
	sum, err := hashOpen(f)
	if busy(err) {
		return w.inUse(t, "read")
	}
	if err != nil {
		return err
	}
	if sum != e.SHA256 {
		return &Refusal{Reason: "changed_since_written", Detail: t.requested + " has changed since it was recorded; its times are left as they are"}
	}
	if err := setTimes(f, atime, mtime); err != nil {
		if busy(err) {
			return w.inUse(t, "given new times")
		}
		return err
	}
	return nil
}

// Stat describes the file at path, which must be recorded, as an open
// handle sees it (reached and checked as SetTimes reaches it): its times,
// size and mode, in the FileInfo os.Stat would give for it (Sys() included,
// so the access time can be read). It reads none of the file's bytes, so it
// does not move the access time itself. Refusals and a gone file as for
// SetTimes; a changed file is described all the same. Its change time,
// which only the system sets, is given by ChangeTime.
func (w *Writer) Stat(path string) (fs.FileInfo, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f, t, _, done, err := w.openRecorded(path)
	if err != nil {
		return nil, err
	}
	defer done()
	fi, err := f.Stat()
	if busy(err) {
		return nil, w.inUse(t, "read")
	}
	if err != nil {
		return nil, err
	}
	return withChangeTime(f, fi), nil
}

// ReadProbe reads one byte of the file at path, which must be recorded,
// through a handle reached and checked as SetTimes reaches it: what a
// sensor does to learn whether a read moves the file's access time.
// Refusals and a gone file as for Stat.
func (w *Writer) ReadProbe(path string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	f, t, _, done, err := w.openRecorded(path)
	if err != nil {
		return err
	}
	defer done()
	var b [1]byte
	if _, err := f.Read(b[:]); err != nil && !errors.Is(err, io.EOF) {
		if busy(err) {
			return w.inUse(t, "read")
		}
		return err
	}
	return nil
}

// openRecorded opens the recorded file at path for reading. done closes
// it. Called with mu held.
func (w *Writer) openRecorded(path string) (*os.File, target, Entry, func(), error) {
	fail := func(err error) (*os.File, target, Entry, func(), error) {
		return nil, target{}, Entry{}, nil, err
	}
	if r := w.refuseState(); r != nil {
		return fail(r)
	}
	if _, err := w.check(path); err != nil {
		return fail(err)
	}
	t, err := w.lookup(path)
	if err != nil {
		return fail(err)
	}
	if _, err := w.check(t.key); err != nil {
		return fail(err)
	}
	gone := &fs.PathError{Op: "lstat", Path: t.requested, Err: fs.ErrNotExist}
	if t.parent == "" {
		return fail(gone)
	}
	root, _, err := openDirNoFollow(t.parent)
	if errors.Is(err, fs.ErrNotExist) {
		return fail(gone)
	}
	if err != nil {
		return fail(err)
	}
	fi, err := root.Lstat(t.base)
	if errors.Is(err, fs.ErrNotExist) {
		root.Close()
		return fail(gone)
	}
	i := w.find(t.key)
	if err != nil {
		root.Close()
		if busy(err) && i >= 0 {
			return fail(w.inUse(t, "read"))
		}
		if busy(err) {
			return fail(w.notOursUnreadable(t))
		}
		return fail(err)
	}
	if i < 0 {
		i = w.findFolded(root, t, fi)
	}
	if i < 0 {
		root.Close()
		return fail(w.notOurs(t))
	}
	if !fi.Mode().IsRegular() {
		root.Close()
		return fail(notRecordedFile(t))
	}
	hook(pointAfterLstat, t.parent, t.base)
	f, err := openVerified(root, t.base, fi)
	if errors.Is(err, errNotTheFile) {
		root.Close()
		return fail(notRecordedFile(t))
	}
	if err != nil {
		root.Close()
		if isInUse(err) {
			return fail(w.inUse(t, "read"))
		}
		return fail(err)
	}
	return f, t, w.entries[i], func() { f.Close(); root.Close() }, nil
}

// notRecordedFile: what is at a recorded path is no longer the regular file
// with one link that was recorded.
func notRecordedFile(t target) error {
	return &Refusal{Reason: "not_regular", Detail: t.requested + " is no longer the regular file with one link that was recorded; it is left as it is"}
}

// Gone says whether nothing at all is at path: no file, directory, link or
// anything else, or no parent directory. It answers only for a path the
// writer may act on (the path rule, and the agent's own and the system's
// directories, as given and once resolved), with one Lstat through the
// directory walk that follows no link. A removal answered not_ours for a
// path the agent no longer records can so be told apart from one whose
// file was removed already (its answer lost in a crash, say): nothing is
// there. Otherwise the error is a *Refusal, never the system's own text:
// the path's refusal, denied (a file, a link or a junction on the way) or
// in_use (the system will not let the agent look); never true then.
func (w *Writer) Gone(path string) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.check(path); err != nil {
		return false, err
	}
	t, err := w.lookup(path)
	if err != nil {
		return false, cannotLook(path, err)
	}
	if t.parent == "" {
		return true, nil
	}
	if _, err := w.check(t.key); err != nil {
		return false, resolvesTo(t.key)
	}
	root, _, err := openDirNoFollow(t.parent)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, cannotLook(t.requested, err)
	}
	defer root.Close()
	_, err = root.Lstat(t.base)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, cannotLook(t.requested, err)
	}
	return false, nil
}

// cannotLook is err as a *Refusal for p.
func cannotLook(p string, err error) error {
	var r *Refusal
	if errors.As(err, &r) {
		return r
	}
	if busy(err) {
		return &Refusal{Reason: "in_use", Detail: p + " cannot be looked at: the system does not let the agent"}
	}
	return &Refusal{Reason: "denied", Detail: p + " cannot be looked at (a file, a link or a junction on the way, or the system refuses)"}
}
