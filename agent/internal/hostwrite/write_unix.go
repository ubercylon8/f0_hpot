// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hostwrite

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// openReadFlags opens a file to read it back. O_NONBLOCK: a FIFO swapped in
// at the name between the look and the open must not block the writer (the
// open returns at once, and the identity check refuses it); O_NOCTTY: a
// terminal device swapped in does not become the agent's.
const openReadFlags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOCTTY

// ownerOf is the owner and group of the file fi describes.
func ownerOf(fi os.FileInfo) (uid, gid int, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// linkCount is the number of hard links to the open file f (fi is its
// Stat).
func linkCount(_ *os.File, fi os.FileInfo) (uint64, error) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink), nil
	}
	return 0, errors.New("the file system does not say how many links the file has")
}

// setOwner gives f the owner and group of dir when the agent runs as root,
// so a file or directory it makes in a user's directory is that user's, as
// if they had made it. Otherwise the file is the agent's account's.
func setOwner(f *os.File, dir os.FileInfo) error {
	if geteuid() != 0 {
		return nil
	}
	uid, gid, ok := ownerOf(dir)
	if !ok {
		return nil
	}
	return chownFile(f, uid, gid)
}

// plainDirectory says whether fi, from an Lstat, is a directory and not a
// link to one.
func plainDirectory(fi fs.FileInfo) bool { return fi.Mode().Type() == fs.ModeDir }

// heldDirectoryIsPlain: no reparse points off Windows.
func heldDirectoryIsPlain(*os.Root) bool { return true }

// isReparsePoint: no reparse points off Windows.
func isReparsePoint(*os.File) (bool, error) { return false, nil }

// busy says whether err is a refusal by the system to open, read, move or
// delete a file now: permission (a mode, or a directory the agent may not
// write), or a file in use.
func busy(err error) bool {
	return err != nil && (errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EBUSY) || errors.Is(err, syscall.ETXTBSY))
}
