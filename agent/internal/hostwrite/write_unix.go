// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hostwrite

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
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

// makeDirs makes the missing directories one inside the other, in the
// directory root holds (ancestor is its path, for messages). Each is made
// and then opened relative to the handle of its parent, never by a path
// from the top: mkdirat, then openat with O_NOFOLLOW|O_DIRECTORY. A
// directory the agent made is set to exactly 0700 (whatever the umask) and
// given the home's owner when root, through that handle, and only once the
// handle shows the agent's own empty directory. Anyone who can write the
// parent can still rename another directory into the name between the
// mkdirat and the openat: one with something in it, or not the agent's,
// is refused (denied) and left as it is; an empty one of the agent's own
// is what the agent made, as far as anyone can tell.
func makeDirs(root *os.Root, ancestor string, missing []string, home os.FileInfo) error {
	cur, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { cur.Close() }()
	path := ancestor
	for _, name := range missing {
		fd := int(cur.Fd())
		err := unix.Mkdirat(fd, name, 0o700)
		made := err == nil
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return &fs.PathError{Op: "mkdir", Path: filepath.Join(path, name), Err: err}
		}
		if made {
			hook(pointAfterMkdir, path, name)
		}
		// Made meanwhile by someone else (EEXIST): opened the same way and
		// not set up; the final checks see what it is.
		nfd, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
		runtime.KeepAlive(cur)
		path = filepath.Join(path, name)
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return &Refusal{Reason: "denied", Detail: path + " was replaced by a link or a file while the agent made it"}
		}
		if err != nil {
			return &fs.PathError{Op: "open", Path: path, Err: err}
		}
		next := os.NewFile(uintptr(nfd), path)
		cur.Close()
		cur = next
		if made {
			if err := setUpMade(cur, path, home); err != nil {
				return err
			}
		}
	}
	return nil
}

// setUpMade sets up the directory the agent has just made, held open as d,
// once d shows it is the agent's own and empty.
func setUpMade(d *os.File, path string, home os.FileInfo) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(d.Fd()), &st); err != nil {
		return &fs.PathError{Op: "fstat", Path: path, Err: err}
	}
	notMade := &Refusal{Reason: "denied", Detail: path + " is not the directory the agent made: another was put in its place, and it is left as it is"}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != agentUID() {
		return notMade
	}
	names, err := d.Readdirnames(1)
	if len(names) > 0 {
		return notMade
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if err := d.Chmod(0o700); err != nil {
		return err
	}
	return setOwner(d, home)
}
