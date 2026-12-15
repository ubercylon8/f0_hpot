// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"io/fs"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/windows"
)

var procReOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

// setTimes sets f's access and modification times. f is open to read only;
// ReOpenFile opens the same file object again, by handle and not by name,
// with the one right SetFileTime needs (FILE_WRITE_ATTRIBUTES), sharing
// everything so it disturbs no one.
func setTimes(f *os.File, atime, mtime time.Time) error {
	if err := procReOpenFile.Find(); err != nil {
		return err
	}
	r, _, callErr := procReOpenFile.Call(f.Fd(), windows.FILE_WRITE_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, 0)
	runtime.KeepAlive(f)
	h := windows.Handle(r)
	if h == windows.InvalidHandle {
		return &fs.PathError{Op: "reopen", Path: f.Name(), Err: callErr}
	}
	defer windows.CloseHandle(h)
	a, m := windows.NsecToFiletime(atime.UnixNano()), windows.NsecToFiletime(mtime.UnixNano())
	if err := windows.SetFileTime(h, nil, &a, &m); err != nil {
		return &fs.PathError{Op: "setfiletime", Path: f.Name(), Err: err}
	}
	return nil
}
