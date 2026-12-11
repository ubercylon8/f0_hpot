// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"
)

// fixSMBIDs makes smbNewID count from 0x0000100000000001 for the test.
func fixSMBIDs(t *testing.T) {
	t.Helper()
	saved := smbNewID
	var mu sync.Mutex
	next := uint64(0x0000100000000001)
	smbNewID = func() uint64 {
		mu.Lock()
		defer mu.Unlock()
		id := next
		next++
		return id
	}
	t.Cleanup(func() { smbNewID = saved })
}

// smb2Req is an SMB2 request (MS-SMB2 2.2.1.2): a sync header asking for
// one credit, then body.
func smb2Req(command uint16, messageID, sessionID uint64, treeID uint32, body []byte) []byte {
	h := smb2Header(command)
	binary.LittleEndian.PutUint16(h[14:16], 1) // CreditRequest
	binary.LittleEndian.PutUint64(h[24:32], messageID)
	binary.LittleEndian.PutUint32(h[36:40], treeID)
	binary.LittleEndian.PutUint64(h[40:48], sessionID)
	return append(h, body...)
}

// smb2Header is a 64-byte SMB2 sync header (MS-SMB2 2.2.1.2) for a
// client request: ProtocolId, StructureSize 64, then Command at 12.
func smb2Header(command uint16) []byte {
	h := make([]byte, 64)
	copy(h[0:4], "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:6], 64)
	binary.LittleEndian.PutUint16(h[12:14], command)
	return h
}

// smb2NegotiateRequest is an SMB2 NEGOTIATE request (MS-SMB2 2.2.3)
// offering dialect 2.0.2 only.
func smb2NegotiateRequest() []byte {
	body := make([]byte, 36)
	binary.LittleEndian.PutUint16(body[0:2], 36) // StructureSize
	binary.LittleEndian.PutUint16(body[2:4], 1)  // DialectCount
	binary.LittleEndian.PutUint16(body[4:6], 1)  // SecurityMode: signing enabled
	msg := append(smb2Header(0x0000), body...)
	return append(msg, 0x02, 0x02) // Dialects: 0x0202
}

// smb2SessionSetupRequest is an SMB2 SESSION_SETUP request (MS-SMB2
// 2.2.5) carrying blob as its security buffer, placed where conformant
// clients put it: at offset 88, right after the 24 fixed bytes.
func smb2SessionSetupRequest(blob []byte) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:2], 25) // StructureSize
	body[3] = 1                                  // SecurityMode: signing enabled
	binary.LittleEndian.PutUint16(body[12:14], 88)
	binary.LittleEndian.PutUint16(body[14:16], uint16(len(blob)))
	msg := append(smb2Header(0x0001), body...)
	return append(msg, blob...)
}

// ntlmNegotiateMessage is a minimal NTLM NEGOTIATE (MS-NLMP 2.2.1.1):
// signature, type 1, flags, empty domain and workstation fields.
func ntlmNegotiateMessage() []byte {
	msg := append([]byte(nil), ntlmMagic...)
	msg = binary.LittleEndian.AppendUint32(msg, ntlmTypeNegotiate)
	msg = binary.LittleEndian.AppendUint32(msg, ntlmNegotiateUnicode|ntlmNegotiateNTLM|ntlmNegotiateAlwaysSign)
	return append(msg, make([]byte, 16)...)
}

// netbiosFrame wraps an SMB message in a NetBIOS session header.
func netbiosFrame(msg []byte) []byte {
	n := len(msg)
	return append([]byte{0x00, byte(n >> 16), byte(n >> 8), byte(n)}, msg...)
}

func TestSMB2SecurityBufferFollowsTheSpecification(t *testing.T) {
	blob := ntlmNegotiateMessage()
	msg := smb2SessionSetupRequest(blob)
	if got := binary.LittleEndian.Uint16(msg[76:78]); got != 88 {
		t.Fatalf("test premise: offset at byte 76 is %d, want 88", got)
	}

	got, ok := smb2SecurityBuffer(msg)
	if !ok || !bytes.Equal(got, blob) {
		t.Fatalf("smb2SecurityBuffer = % x, %v; want the NEGOTIATE blob", got, ok)
	}

	first, err := truncateToFirstMessage(msg)
	if err != nil || !bytes.Equal(first, msg) {
		t.Fatalf("truncateToFirstMessage cut a whole message to %d of %d bytes (err %v)", len(first), len(msg), err)
	}
	// A second message read in the same burst is cut off at the end of the
	// first one's security buffer.
	two := append(append([]byte(nil), msg...), smb2NegotiateRequest()...)
	first, err = truncateToFirstMessage(two)
	if err != nil || !bytes.Equal(first, msg) {
		t.Fatalf("truncateToFirstMessage kept %d bytes of two messages, want %d (err %v)", len(first), len(msg), err)
	}

	pastEnd := append([]byte(nil), msg...)
	binary.LittleEndian.PutUint16(pastEnd[78:80], uint16(len(blob)+1))
	if b, ok := smb2SecurityBuffer(pastEnd); ok {
		t.Fatalf("offset+length past the end accepted: % x", b)
	}

	inHeader := append([]byte(nil), msg...)
	binary.LittleEndian.PutUint16(inHeader[76:78], 63)
	if b, ok := smb2SecurityBuffer(inHeader); ok {
		t.Fatalf("offset inside the header accepted: % x", b)
	}

	if b, ok := smb2SecurityBuffer(msg[:79]); ok {
		t.Fatalf("message too short for the length field accepted: % x", b)
	}
}

func TestSMB2NegotiateIsTruncatedByItsOwnStructure(t *testing.T) {
	neg := smb2NegotiateRequest()
	two := append(append([]byte(nil), neg...), smb2SessionSetupRequest(ntlmNegotiateMessage())...)
	first, err := truncateToFirstMessage(two)
	if err != nil || !bytes.Equal(first, neg) {
		t.Fatalf("truncateToFirstMessage kept %d bytes, want the %d-byte NEGOTIATE (err %v)", len(first), len(neg), err)
	}
}

func TestSMB2SessionSetupFromAConformantClientGetsAChallenge(t *testing.T) {
	id := Resolve(map[string]interface{}{"agent_hostname": "testhost"}, "smb")
	script := append(netbiosFrame(smb2NegotiateRequest()),
		netbiosFrame(smb2SessionSetupRequest(ntlmNegotiateMessage()))...)
	conn := newScriptConn(script)
	var log triggerLog
	handleSMBConn(conn, "tok", id, smbConfig{}, log.report)

	challenge := append(append([]byte(nil), ntlmMagic...), 0x02, 0x00, 0x00, 0x00)
	if !bytes.Contains(conn.Written(), challenge) {
		t.Fatalf("no NTLM CHALLENGE in the reply (% x)", conn.Written())
	}
	triggers := log.all()
	if len(triggers) != 1 || triggers[0].Detail["protocol"] != "SMB2" {
		t.Fatalf("want one SMB2 negotiate trigger, got %+v", triggers)
	}
}
