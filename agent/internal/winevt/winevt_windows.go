// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package winevt

import "context"

// Open returns the event log source of this platform.
//
// Placeholder until the wevtapi.dll binding lands: it keeps the Windows
// build compiling and fails like the other platforms do. The binding
// replaces this file.
func Open() Subscribe {
	return func(context.Context, Options, func([]byte)) error { return ErrUnsupported }
}
