// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build darwin || freebsd || netbsd

package hostwrite

import (
	"io/fs"
	"os"
	"syscall"
	"time"
)

// ChangeTime is the time fi's file last changed in its bytes or its
// metadata (st_ctimespec): no one but the kernel sets it, so a rewrite
// whose times were put back still moves it.
func ChangeTime(fi fs.FileInfo) (time.Time, bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Ctimespec.Sec, st.Ctimespec.Nsec), true
	}
	return time.Time{}, false
}

func withChangeTime(_ *os.File, fi fs.FileInfo) fs.FileInfo { return fi }

// plainInfo is fi itself: only Windows wraps what Stat returns.
func plainInfo(fi fs.FileInfo) fs.FileInfo { return fi }
