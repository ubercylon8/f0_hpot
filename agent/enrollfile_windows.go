// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import "os"

const enrollOpenFlags = 0

// checkEnrollFileAccess allows any owner and mode on Windows: there the
// file's ACL decides who may read it, and checking the ACL is out of scope
// (the MSI's installer, running as an administrator, names the file and
// its operator is to keep it private). Every other rule of the enrol file
// holds as on Unix.
func checkEnrollFileAccess(os.FileInfo) error { return nil }
