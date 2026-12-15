// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

// The few DER elements SPNEGO needs (X.690 8.1): a one-byte tag, a length,
// the content. Lengths up to 0xffff cover every token these sensors send
// or accept; anything longer is refused rather than guessed at.

// derTLV renders one DER element: a length under 0x80 in short form, up to
// 0xff as 81 nn, up to 0xffff as 82 hi lo. It returns nil for content over
// 0xffff bytes rather than write a length that does not match it; Resolve
// bounds every name a token carries, so nothing here builds one.
func derTLV(tag byte, content []byte) []byte {
	n := len(content)
	var out []byte
	switch {
	case n > 0xffff:
		return nil
	case n < 0x80:
		out = make([]byte, 0, 2+n)
		out = append(out, tag, byte(n))
	case n <= 0xff:
		out = make([]byte, 0, 3+n)
		out = append(out, tag, 0x81, byte(n))
	default:
		out = make([]byte, 0, 4+n)
		out = append(out, tag, 0x82, byte(n>>8), byte(n))
	}
	return append(out, content...)
}

// derRead reads one element from the front of b. Lengths are accepted in
// short form, as 81 nn and as 82 hi lo; the indefinite form (80) and longer
// length fields are refused. ok is false when b is too short for the header
// or the length runs past the end of b.
func derRead(b []byte) (tag byte, content, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag = b[0]
	n, hdr := int(b[1]), 2
	switch {
	case b[1] < 0x80:
	case b[1] == 0x81:
		if len(b) < 3 {
			return 0, nil, nil, false
		}
		n, hdr = int(b[2]), 3
	case b[1] == 0x82:
		if len(b) < 4 {
			return 0, nil, nil, false
		}
		n, hdr = int(b[2])<<8|int(b[3]), 4
	default:
		return 0, nil, nil, false
	}
	if n > len(b)-hdr {
		return 0, nil, nil, false
	}
	return tag, b[hdr : hdr+n], b[hdr+n:], true
}
