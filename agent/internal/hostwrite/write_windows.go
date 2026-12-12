// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hostwrite

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const openReadFlags = os.O_RDONLY

// ownerOf: no owner is changed on Windows (a new file inherits its
// directory's access list), so none is read.
func ownerOf(os.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }

// linkCount asks the open file's handle: Lstat does not report hard links
// on Windows.
func linkCount(f *os.File, _ os.FileInfo) (uint64, error) {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return 0, err
	}
	return uint64(info.NumberOfLinks), nil
}

// setOwner changes nothing on Windows: the file inherits its directory's
// access list, which is what makes it the user's.
func setOwner(*os.File, os.FileInfo) error { return nil }

// plainDirectory says whether fi, from an Lstat, may be a directory on the
// walk: Go reports a reparse point whose tag stands for another name (a
// junction, a symbolic link) as not a directory, and a directory with any
// other tag (a cloud-file placeholder folder) as a directory that is also
// ModeIrregular. The tag itself is then read from the handle
// (heldDirectoryIsPlain).
func plainDirectory(fi fs.FileInfo) bool {
	return fi.IsDir() && fi.Mode().Type()&^fs.ModeIrregular == fs.ModeDir
}

// fileAttributeTagInfo is FILE_ATTRIBUTE_TAG_INFO.
type fileAttributeTagInfo struct {
	FileAttributes uint32
	ReparseTag     uint32
}

// attributesOf reads the attributes and reparse tag of an open handle.
func attributesOf(h windows.Handle) (fileAttributeTagInfo, error) {
	var ti fileAttributeTagInfo
	err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&ti)), uint32(unsafe.Sizeof(ti)))
	return ti, err
}

// heldDirectoryIsPlain reads the reparse tag of the directory r holds,
// through a handle on that directory (not by its name): it must be a
// directory, and a reparse point only with a tag that does not stand for
// another name.
func heldDirectoryIsPlain(r *os.Root) bool {
	f, err := r.Open(".")
	if err != nil {
		return false
	}
	defer f.Close()
	ti, err := attributesOf(windows.Handle(f.Fd()))
	if err != nil || ti.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return false
	}
	return ti.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 || !reparseTagIsLink(ti.ReparseTag)
}

// isReparsePoint says whether the open file is a reparse point of any
// kind: at the final path the writer refuses every one.
func isReparsePoint(f *os.File) (bool, error) {
	ti, err := attributesOf(windows.Handle(f.Fd()))
	if err != nil {
		return false, err
	}
	return ti.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

// busy says whether err is a refusal by the system to open, read, move or
// delete a file now: ERROR_ACCESS_DENIED (a read-only file, an access
// list, a file being deleted), ERROR_SHARING_VIOLATION (another program
// holds it open without sharing that access) or ERROR_LOCK_VIOLATION (a
// locked byte range).
func busy(err error) bool {
	return err != nil && (errors.Is(err, fs.ErrPermission) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION))
}

// makeDirs makes the missing directories one inside the other, in the
// directory root holds (ancestor is its path, for the hook). On Windows the
// agent sets no mode and no owner on a directory it makes (it inherits
// the parent's ACL), so a directory put in its place in the race is given
// nothing; the final checks see what it is.
func makeDirs(root *os.Root, ancestor string, missing []string, _ os.FileInfo) error {
	rel := "."
	for _, name := range missing {
		err := root.Mkdir(filepath.Join(rel, name), 0o700)
		if err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err == nil {
			hook(pointAfterMkdir, filepath.Join(ancestor, rel), name)
		}
		rel = filepath.Join(rel, name)
	}
	return nil
}
