// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package keystore

import "os"

// linkCount is 1 on Windows: Lstat does not report hard links there, and
// the key directory's access list is what protects it.
func linkCount(os.FileInfo) uint64 { return 1 }
