// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package keystore

import (
	"os"
	"syscall"
)

// linkCount is the number of hard links to the file fi describes, or 1 if
// the platform does not say.
func linkCount(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}
