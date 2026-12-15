// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

import (
	"fmt"
	"testing"
)

// Which reparse tags on a parent directory are a link (refused) and which
// are the directory itself (accepted). Runs on every platform.
func TestReparseTagIsLink(t *testing.T) {
	cases := map[uint32]bool{
		0:          false, // no reparse point
		0xA0000003: true,  // IO_REPARSE_TAG_MOUNT_POINT: a junction
		0xA000000C: true,  // IO_REPARSE_TAG_SYMLINK
		0x80000013: false, // IO_REPARSE_TAG_DEDUP
		0xA0001234: true,  // an unknown tag with the name-surrogate bit
		0x20000000: true,  // the bit alone
		0x80001234: false, // an unknown tag without it
		0x8000001B: false, // IO_REPARSE_TAG_APPEXECLINK has no surrogate bit; refused at the final path as any reparse point is
	}
	// IO_REPARSE_TAG_CLOUD and IO_REPARSE_TAG_CLOUD_1 … _F: OneDrive's
	// placeholder folders.
	for i := uint32(0); i <= 0xF; i++ {
		cases[0x9000001A|i<<12] = false
	}
	if _, ok := cases[0x9000F01A]; !ok {
		t.Fatal("the last cloud tag is not in the table")
	}
	for tag, want := range cases {
		if got := reparseTagIsLink(tag); got != want {
			t.Errorf("reparseTagIsLink(%s) = %v, want %v", fmt.Sprintf("%#08x", tag), got, want)
		}
	}
}
