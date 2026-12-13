// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

// enrollOpenFlags are defence in depth against a swap between the Lstat
// and the open, which readEnrollFileBytes's Lstat check already backs: a
// link swapped in is not followed, and a FIFO does not block the open.
const enrollOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// checkEnrollFileAccess applies enrollFileAccess to the opened file.
func checkEnrollFileAccess(fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("its owner cannot be read")
	}
	return enrollFileAccess(st.Uid, uint32(os.Geteuid()), fi.Mode().Perm())
}
