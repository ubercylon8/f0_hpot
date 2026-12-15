// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"io/fs"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileBasicInfo is FILE_BASIC_INFO: four FILETIME-like LARGE_INTEGERs
// (100 ns since 1601) and the attributes, padded to 8 bytes.
type fileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
	FileAttributes                                          uint32
	_                                                       uint32
}

// changeInfo is a FileInfo with the file's ChangeTime, which Windows keeps
// apart from its write time and which only the file system sets: a rewrite
// whose times were put back still moves it.
type changeInfo struct {
	fs.FileInfo
	change time.Time
}

func (c changeInfo) ChangeTime() time.Time { return c.change }

// withChangeTime is fi with the change time of f, read from its handle
// (GetFileInformationByHandleEx, FileBasicInfo): no name is opened. Where
// it cannot be read, fi is given as it is.
func withChangeTime(f *os.File, fi fs.FileInfo) fs.FileInfo {
	var b fileBasicInfo
	err := windows.GetFileInformationByHandleEx(windows.Handle(f.Fd()), windows.FileBasicInfo, (*byte)(unsafe.Pointer(&b)), uint32(unsafe.Sizeof(b)))
	runtime.KeepAlive(f)
	if err != nil {
		return fi
	}
	ft := windows.Filetime{LowDateTime: uint32(b.ChangeTime), HighDateTime: uint32(b.ChangeTime >> 32)}
	return changeInfo{FileInfo: fi, change: time.Unix(0, ft.Nanoseconds())}
}

// ChangeTime is the change time Stat read for fi's file.
func ChangeTime(fi fs.FileInfo) (time.Time, bool) {
	if c, ok := fi.(changeInfo); ok {
		return c.change, true
	}
	return time.Time{}, false
}

// plainInfo is fi as the os package made it: SameFile knows only its own
// FileInfo, not one that carries a change time.
func plainInfo(fi fs.FileInfo) fs.FileInfo {
	if c, ok := fi.(changeInfo); ok {
		return c.FileInfo
	}
	return fi
}
