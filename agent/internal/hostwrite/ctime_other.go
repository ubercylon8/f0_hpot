// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !windows && !darwin && !freebsd && !netbsd && !openbsd

package hostwrite

import (
	"io/fs"
	"os"
	"time"
)

// ChangeTime is not read on this system: the signature that uses it then
// goes without.
func ChangeTime(fs.FileInfo) (time.Time, bool) { return time.Time{}, false }

func withChangeTime(_ *os.File, fi fs.FileInfo) fs.FileInfo { return fi }

// plainInfo is fi itself: only Windows wraps what Stat returns.
func plainInfo(fi fs.FileInfo) fs.FileInfo { return fi }
