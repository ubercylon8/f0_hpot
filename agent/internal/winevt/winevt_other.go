// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package winevt

import "context"

// Open returns the event log source of this platform: here, one that has
// no event log and fails with ErrUnsupported.
func Open() Subscribe {
	return func(context.Context, Options, func([]byte)) error { return ErrUnsupported }
}
