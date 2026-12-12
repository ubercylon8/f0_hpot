// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestSPNEGOServerInitIsThirtyBytes(t *testing.T) {
	want := []byte{0x60, 0x1c, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, 0xa0, 0x12, 0x30, 0x10, 0xa0, 0x0e, 0x30, 0x0c,
		0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	if got := spnegoServerInit(); !bytes.Equal(got, want) {
		t.Fatalf("% x", got)
	}
}

func TestSPNEGOSelectAndAcceptBytes(t *testing.T) {
	wantSelect := []byte{0xa1, 0x15, 0x30, 0x13, 0xa0, 0x03, 0x0a, 0x01, 0x01, 0xa1, 0x0c,
		0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	if got := spnegoSelectNTLM(); !bytes.Equal(got, wantSelect) {
		t.Errorf("spnegoSelectNTLM() = % x", got)
	}
	wantAccept := []byte{0xa1, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x0a, 0x01, 0x00}
	if got := spnegoAccept(); !bytes.Equal(got, wantAccept) {
		t.Errorf("spnegoAccept() = % x", got)
	}
}

// derOne reads one element of the wanted tag and fails the test otherwise.
func derOne(t *testing.T, b []byte, tag byte) (content, rest []byte) {
	t.Helper()
	got, content, rest, ok := derRead(b)
	if !ok {
		t.Fatalf("derRead could not read an element from % x", b)
	}
	if got != tag {
		t.Fatalf("tag 0x%02x, want 0x%02x", got, tag)
	}
	return content, rest
}

// The challenge was wrapped with one-byte lengths, so any NTLM message over
// 127 bytes, which is every real one, produced a token no client can parse.
func TestSPNEGOChallengeUsesLongFormLengths(t *testing.T) {
	id := Resolve(map[string]interface{}{"agent_hostname": "fs-win-02", "domain": "CORP"}, "smb")
	msg, _, err := BuildChallenge(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg) <= 127 {
		t.Fatalf("premise: the challenge is %d bytes, not over 127", len(msg))
	}
	out := spnegoChallenge(msg)
	if out[0] != 0xa1 || (out[1] != 0x81 && out[1] != 0x82) {
		t.Fatalf("token starts % x, want a1 81 or a1 82", out[:2])
	}

	resp, rest := derOne(t, out, 0xa1)
	if len(rest) != 0 {
		t.Fatalf("%d bytes after the NegTokenResp", len(rest))
	}
	seq, rest := derOne(t, resp, 0x30)
	if len(rest) != 0 {
		t.Fatalf("%d bytes after the sequence", len(rest))
	}
	negState, seq := derOne(t, seq, 0xa0)
	if !bytes.Equal(negState, []byte{0x0a, 0x01, 0x01}) {
		t.Errorf("negState = % x, want accept-incomplete (0a 01 01)", negState)
	}
	mech, seq := derOne(t, seq, 0xa1)
	if !bytes.Equal(mech, ntlmOID) {
		t.Errorf("supportedMech = % x, want the NTLMSSP OID", mech)
	}
	tok, seq := derOne(t, seq, 0xa2)
	if len(seq) != 0 {
		t.Fatalf("%d bytes after the response token", len(seq))
	}
	octets, rest := derOne(t, tok, 0x04)
	if len(rest) != 0 {
		t.Fatalf("%d bytes after the octet string", len(rest))
	}
	if !bytes.Equal(octets, msg) {
		t.Error("the octet string is not the challenge message")
	}
	if !bytes.Equal(findNTLMBlob(out), msg) {
		t.Error("findNTLMBlob does not return the challenge message")
	}
}

func TestDERReadReadsEachLengthForm(t *testing.T) {
	for _, n := range []int{0, 1, 0x7f, 0x80, 0xff, 0x100, 0x1234} {
		content := bytes.Repeat([]byte{0x5a}, n)
		enc := append(derTLV(0x04, content), 0xee)
		tag, got, rest, ok := derRead(enc)
		if !ok || tag != 0x04 || !bytes.Equal(got, content) || !bytes.Equal(rest, []byte{0xee}) {
			t.Errorf("n=%d: derRead = 0x%02x, %d bytes, rest % x, %v", n, tag, len(got), rest, ok)
		}
	}
}

func TestDERReadRefusesLengthsPastTheInput(t *testing.T) {
	for _, in := range [][]byte{
		{0x30},
		{0x30, 0x05, 0x00},
		{0x30, 0x82, 0xff, 0xff},
		{0x30, 0x84, 0, 0, 0, 1, 0},
		{0x30, 0x80},
		nil,
	} {
		if _, _, _, ok := derRead(in); ok {
			t.Errorf("derRead(% x) accepted it", in)
		}
	}
}

func TestSPNEGOWrapped(t *testing.T) {
	for _, c := range []struct {
		blob []byte
		want bool
	}{
		{spnegoServerInit(), true},
		{spnegoAccept(), true},
		{ntlmNegotiateMessage(), false},
		{nil, false},
		{[]byte{}, false},
	} {
		if got := spnegoWrapped(c.blob); got != c.want {
			t.Errorf("spnegoWrapped(% x) = %v, want %v", c.blob, got, c.want)
		}
	}
}

// The SMB1 Session Setup reply wrote its security blob length as one byte,
// so a challenge token over 255 bytes went out with the wrong length.
func TestSMB1ChallengeReplyCarriesTheWholeSPNEGOToken(t *testing.T) {
	id := Resolve(map[string]interface{}{
		"agent_hostname": "fs-win-02",
		"domain":         "research-and-development-example",
	}, "smb")
	probe, _, err := BuildChallenge(id)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(spnegoChallenge(probe)); n <= 255 {
		t.Fatalf("premise: the token is %d bytes, not over 255", n)
	}

	ext := smb1NegotiateRequest(smb1Flags2Unicode | smb1Flags2Status32 | smb1Flags2ExtSecurity | smb1Flags2LongNames)
	setup := smb1SessionSetupExtended(spnegoNegTokenInit(ntlmNegotiateMessage()))
	conn := newScriptConn(concat(netbiosFrame(ext), netbiosFrame(setup)))
	handleSMBConn(conn, "tok", id, smbConfig{}, discardTriggers)

	out := conn.Written()
	var frames [][]byte
	for len(out) >= 4 {
		n := int(out[1])<<16 | int(out[2])<<8 | int(out[3])
		if 4+n > len(out) {
			t.Fatalf("a frame of %d bytes runs past the %d written", n, len(out)-4)
		}
		frames = append(frames, out[4:4+n])
		out = out[4+n:]
	}
	if len(frames) != 2 {
		t.Fatalf("got %d frames, want the negotiate and the session setup replies", len(frames))
	}

	negResp := frames[0]
	if blob := negResp[len(negResp)-len(spnegoServerInit()):]; !bytes.Equal(blob, spnegoServerInit()) {
		t.Errorf("the negotiate response does not end with the server's NegTokenInit: % x", blob)
	}

	reply := frames[1]
	if status := binary.LittleEndian.Uint32(reply[5:9]); status != statusMoreProcessing {
		t.Fatalf("status 0x%08x, want MORE_PROCESSING_REQUIRED", status)
	}
	// 32-byte header, WordCount 4, then AndX(4) Action(2) SecurityBlobLength(2).
	if reply[32] != 4 {
		t.Fatalf("WordCount %d, want 4", reply[32])
	}
	blobLen := int(binary.LittleEndian.Uint16(reply[39:41]))
	byteCount := int(binary.LittleEndian.Uint16(reply[41:43]))
	data := reply[43:]
	if byteCount != len(data) {
		t.Fatalf("ByteCount %d, but %d data bytes follow", byteCount, len(data))
	}
	if blobLen > len(data) {
		t.Fatalf("SecurityBlobLength %d is more than the %d data bytes", blobLen, len(data))
	}
	blob := data[:blobLen]
	_, _, rest, ok := derRead(blob)
	if !ok || len(rest) != 0 {
		t.Fatalf("the security blob is not exactly one DER element (ok=%v, %d bytes left)", ok, len(rest))
	}
	if want := len(spnegoChallenge(probe)); blobLen != want {
		t.Fatalf("the security blob is %d bytes, want the whole %d-byte token", blobLen, want)
	}
	if !isChallengeMessage(findNTLMBlob(blob)) {
		t.Error("the security blob does not carry an NTLM CHALLENGE")
	}
}

// isChallengeMessage reports whether msg is an NTLM CHALLENGE (type 2).
func isChallengeMessage(msg []byte) bool {
	return len(msg) >= 12 && bytes.Equal(msg[:8], ntlmMagic) && binary.LittleEndian.Uint32(msg[8:12]) == ntlmTypeChallenge
}

// derTLV holds lengths up to 0xffff; past that it refuses, without a
// panic, rather than write a length that does not match its content.
func TestDERTLVRefusesContentOver0xffff(t *testing.T) {
	if got := derTLV(0x04, make([]byte, 0x10000)); got != nil {
		t.Fatalf("got %d bytes for 0x10000 bytes of content", len(got))
	}
	enc := derTLV(0x04, make([]byte, 0xffff))
	if _, content, rest, ok := derRead(enc); !ok || len(content) != 0xffff || len(rest) != 0 {
		t.Fatalf("0xffff bytes did not round-trip: ok=%v, %d content, %d rest", ok, len(content), len(rest))
	}
}

// A token whose content does not fit derTLV is nil, not a wrapper around
// nothing: a field that failed must not become an empty element.
func TestSPNEGOTokensAreNilWhenAFieldIs(t *testing.T) {
	if got := negTokenResp(negStateField(negStateAcceptIncomplete), nil); got != nil {
		t.Errorf("negTokenResp with a nil field = % x", got)
	}
	for _, n := range []int{0x10000, 0xfff0} {
		if got := spnegoChallenge(make([]byte, n)); got != nil {
			t.Errorf("spnegoChallenge of %d bytes = %d bytes, want nil", n, len(got))
		}
	}
	msg := append(append([]byte(nil), ntlmMagic...), make([]byte, 0x1000)...)
	if got := findNTLMBlob(spnegoChallenge(msg)); !bytes.Equal(got, msg) {
		t.Error("a 4 KiB challenge did not round-trip")
	}
}

func TestSPNEGOContinueIsNilWhenTheTokenIs(t *testing.T) {
	if got := spnegoContinue(make([]byte, 0x10000)); got != nil {
		t.Errorf("spnegoContinue of 0x10000 bytes = %d bytes, want nil", len(got))
	}
	msg := append(append([]byte(nil), ntlmMagic...), 0x02, 0, 0, 0)
	if got := findNTLMBlob(spnegoContinue(msg)); !bytes.Equal(got, msg) {
		t.Error("spnegoContinue does not carry the message")
	}
}
