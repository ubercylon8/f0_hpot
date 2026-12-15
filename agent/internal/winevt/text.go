// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package winevt

import (
	"unicode/utf16"
	"unicode/utf8"
)

// The text the Windows binding hands on, kept here (no build tag) so that
// it is tested on every platform.

// appendUTF8 appends s, UTF-16, to dst as UTF-8: every code unit of it
// but the NULs that end it (the API's terminator), so a NUL inside the
// text is passed on rather than cutting the event short. An unpaired
// surrogate becomes U+FFFD. (windows.UTF16ToString would stop at the
// first NUL, and write an unpaired surrogate as WTF-8, three bytes that
// are not UTF-8.)
func appendUTF8(dst []byte, s []uint16) []byte {
	for len(s) > 0 && s[len(s)-1] == 0 {
		s = s[:len(s)-1]
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c < utf8.RuneSelf:
			dst = append(dst, byte(c))
		case utf16.IsSurrogate(rune(c)):
			r := utf8.RuneError
			if i+1 < len(s) {
				if d := utf16.DecodeRune(rune(c), rune(s[i+1])); d != utf8.RuneError {
					r = d
					i++
				}
			}
			dst = utf8.AppendRune(dst, r)
		default:
			dst = utf8.AppendRune(dst, rune(c))
		}
	}
	return dst
}

// trimProlog removes what may come before an event's root element: a
// byte order mark, white space and an XML declaration. Windows renders an
// event without a declaration; one would name UTF-16, which the reader
// cannot decode.
func trimProlog(b []byte) []byte {
	const bom = "\xef\xbb\xbf"
	if len(b) >= len(bom) && string(b[:len(bom)]) == bom {
		b = b[len(bom):]
	}
	b = trimSpace(b)
	if len(b) > 5 && string(b[:5]) == "<?xml" && (b[5] == '?' || isSpace(b[5])) {
		for i := 5; i+1 < len(b); i++ {
			if b[i] == '?' && b[i+1] == '>' {
				return trimSpace(b[i+2:])
			}
		}
	}
	return b
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && isSpace(b[0]) {
		b = b[1:]
	}
	return b
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }
