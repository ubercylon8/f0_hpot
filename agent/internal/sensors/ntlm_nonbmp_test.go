// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/hex"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// The client chooses the user and domain names, and either may hold a
// character outside the BMP (two UTF-16 units). The line the API verifies
// a breadcrumb's password against must carry the names as the client sent
// them: a character lost there (U+FFFD, or dropped) makes a right password
// fail to verify. This is a real NTLMv2 response, computed here from a
// known phrase, through the parser and HashcatLine, and verified again
// from the line's own fields as the API's verifier reads them.
func TestANameOutsideTheBMPReachesTheLineWhole(t *testing.T) {
	user := "\U00010428lice"  // DESERET SMALL LETTER LONG I, then ASCII
	domain := "C\U0001D49CRP" // MATHEMATICAL SCRIPT CAPITAL A inside
	phrase := strings.Repeat("x", 12)
	chal := [8]byte{0x6b, 0x1f, 0x52, 0x0e, 0x93, 0xc4, 0x27, 0xa8}
	blob := []byte{0x01, 0x01, 0, 0, 0, 0, 0, 0}
	blob = append(blob, 0x00, 0x80, 0x3e, 0xd5, 0xde, 0xb1, 0x9d, 0x01) // timestamp
	blob = append(blob, 0x21, 0x43, 0x65, 0x87, 0xa9, 0xcb, 0xed, 0x0f) // client challenge
	blob = append(blob, 0, 0, 0, 0, 0, 0, 0, 0)                         // reserved, MsvAvEOL

	proof := ntProof(phrase, user, domain, chal[:], blob)
	msg := ntlmAuthenticateMessage(domain, user, "WS01", make([]byte, 24), append(append([]byte(nil), proof...), blob...))
	auth, err := ParseAuthenticate(msg)
	if err != nil {
		t.Fatal(err)
	}
	if auth.Username != user || auth.Domain != domain {
		t.Fatalf("parsed user %q domain %q; want %q %q", auth.Username, auth.Domain, user, domain)
	}
	auth.Challenge = chal
	line := HashcatLine(auth)
	want := user + "::" + domain + ":" + hex.EncodeToString(chal[:]) + ":" + hex.EncodeToString(proof) + ":" + hex.EncodeToString(blob)
	if line != want {
		t.Fatalf("line\n %q\nwant\n %q", line, want)
	}
	// Verified from the line alone, as the API does.
	f := strings.Split(line, ":")
	c, _ := hex.DecodeString(f[3])
	b, _ := hex.DecodeString(f[5])
	if got := hex.EncodeToString(ntProof(phrase, f[0], f[2], c, b)); got != f[4] {
		t.Fatalf("the line does not verify with its phrase: %s, want %s", got, f[4])
	}
	t.Logf("line: %s", line)
}

// The decoy names the agent sends are encoded whole too.
func TestUTF16EncodeKeepsSurrogatePairs(t *testing.T) {
	s := "W\U0001D49CRK"
	if got := utf16ToString(utf16Encode(s)); got != s {
		t.Fatalf("round trip %q -> %q", s, got)
	}
	if n := len(utf16Encode(s)); n != 2*5 {
		t.Fatalf("%d bytes; want 10 (a surrogate pair is two units)", n)
	}
}

// ntProof is NTProofStr (MS-NLMP 3.3.2): HMAC-MD5 under NTOWFv2 of the
// challenge and blob; NTOWFv2 upper-cases the user name (here as Samba
// does: ASCII letters only) and not the domain.
func ntProof(phrase, user, domain string, chal, blob []byte) []byte {
	h := md4.New()
	h.Write(utf16le(phrase))
	upper := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, user)
	m := hmac.New(md5.New, h.Sum(nil))
	m.Write(utf16le(upper + domain))
	p := hmac.New(md5.New, m.Sum(nil))
	p.Write(chal)
	p.Write(blob)
	return p.Sum(nil)
}

func utf16le(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}
