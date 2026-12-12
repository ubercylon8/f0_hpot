// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hostwrite

import (
	"os"
	"syscall"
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
