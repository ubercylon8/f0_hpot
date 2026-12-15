// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package winevt

import (
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

func TestAppendUTF8(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   []uint16
		want string
	}{
		{"ascii", utf16.Encode([]rune("<Event/>")), "<Event/>"},
		{"trailing NULs trimmed", append(utf16.Encode([]rune("ab")), 0, 0, 0), "ab"},
		// A NUL inside the text (a client-chosen name) is passed on: the
		// sensor turns it into "?"; cutting there would drop the event.
		{"inner NUL kept", append(utf16.Encode([]rune("<a>x")), 0, 'y', '<', '/', 'a', '>', 0), "<a>x\x00y</a>"},
		{"only NULs", []uint16{0, 0}, ""},
		{"two and three bytes", utf16.Encode([]rune("é€")), "é€"},
		{"pair", utf16.Encode([]rune("a\U0001F600b")), "a\U0001F600b"},
		{"lone high", []uint16{'a', 0xD83D, 'b'}, "a�b"},
		{"lone high last", []uint16{'a', 0xD83D}, "a�"},
		{"lone low", []uint16{'a', 0xDE00, 'b'}, "a�b"},
		{"high high low", []uint16{0xD83D, 0xD83D, 0xDE00}, "�\U0001F600"},
		{"high then NUL", []uint16{0xD83D, 0, 'x'}, "\uFFFD\x00x"},
		{"control characters pass", []uint16{1, 0x1b, 'x'}, "\x01\x1bx"},
		{"empty", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := appendUTF8([]byte("p:"), tc.in)
			if string(got) != "p:"+tc.want {
				t.Errorf("got %q, want %q", got, "p:"+tc.want)
			}
			if !utf8.Valid(got) {
				t.Errorf("not UTF-8: %q", got)
			}
		})
	}
	// Every UTF-16 code unit gives at least one byte: the cap on the
	// buffer the binding renders into rests on it.
	for c := 1; c <= 0xFFFF; c++ {
		if n := len(appendUTF8(nil, []uint16{uint16(c)})); n < 1 {
			t.Fatalf("%#x: %d bytes", c, n)
		}
	}
}

func TestTrimProlog(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"<Event/>", "<Event/>"},
		{"\xef\xbb\xbf<Event/>", "<Event/>"},
		{"\xef\xbb\xbf  \r\n<Event/>", "<Event/>"},
		{"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Event/>", "<Event/>"},
		{"\xef\xbb\xbf<?xml version='1.0'?><Event/>", "<Event/>"},
		{"<?xml-stylesheet href='a'?><Event/>", "<?xml-stylesheet href='a'?><Event/>"},
		{"<?xml version='1.0'", "<?xml version='1.0'"},
		{"", ""},
	} {
		if got := string(trimProlog([]byte(tc.in))); got != tc.want {
			t.Errorf("trimProlog(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
