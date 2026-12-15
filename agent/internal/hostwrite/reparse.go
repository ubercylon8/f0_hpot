// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package hostwrite

// reparseTagNameSurrogate is the bit Windows sets in a reparse tag that
// stands for another name (IsReparseTagNameSurrogate in the Windows SDK):
// a junction, a symbolic link, and any other tag of that kind.
const reparseTagNameSurrogate = 0x20000000

// reparseTagIsLink says whether a directory carrying this reparse tag is a
// link to somewhere else, which the writer refuses in a parent directory.
// A tag without the bit (the cloud-file tags OneDrive's placeholder
// folders carry, deduplication, and the like) is the directory itself, and
// tag 0 is no reparse point at all. Windows draws the line; this is only
// its bit test, here so every platform's tests hold it to a table. A
// reparse point at the final path itself is refused whatever its tag.
func reparseTagIsLink(tag uint32) bool { return tag&reparseTagNameSurrogate != 0 }
