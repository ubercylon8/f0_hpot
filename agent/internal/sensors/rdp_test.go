// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// rdpTPKT frames an X.224 payload in a TPKT header whose length field is
// the given value, whatever the payload's real length.
func rdpTPKT(length uint16, body []byte) []byte {
	out := []byte{0x03, 0x00, 0x00, 0x00}
	binary.BigEndian.PutUint16(out[2:4], length)
	return append(out, body...)
}

// rdpConnectionRequest is an X.224 Connection Request carrying an mstsc
// routing cookie and a negotiation request, framed in TPKT. It has the
// layout handleRDPConn parses today, which is also what
// agent/scripts/rdp_credssp_test.py sends: the PDU type first (no length
// indicator byte) and the requested protocol as the fourth byte of the
// negotiation request.
func rdpConnectionRequest(protocol byte) []byte {
	x224 := []byte{0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	x224 = append(x224, "Cookie: mstshash=alice\r\n"...)
	x224 = append(x224, 0x01, 0x00, 0x08, protocol, 0x00, 0x00, 0x00, 0x00)
	return rdpTPKT(uint16(4+len(x224)), x224)
}

func runRDP(t *testing.T, input []byte) (*scriptConn, []Trigger) {
	t.Helper()
	saved := rdpTLSPause
	rdpTLSPause = 0
	t.Cleanup(func() { rdpTLSPause = saved })

	id := Resolve(map[string]interface{}{"agent_hostname": "testhost"}, "rdp")
	conn := newScriptConn(input)
	var log triggerLog
	handleRDPConn(conn, "tok", id, nil, log.report)
	return conn, log.all()
}

// A client that sends a TPKT header and then nothing used to crash the
// whole agent: the read loop read nothing and x224[0] indexed an empty
// slice.
func TestRDPHeaderWithNothingAfterItDoesNotPanic(t *testing.T) {
	conn, triggers := runRDP(t, []byte{0x03, 0x00, 0x00, 0x0b})
	if len(triggers) != 0 {
		t.Fatalf("a bare TPKT header was reported: %+v", triggers)
	}
	if w := conn.Written(); len(w) != 0 {
		t.Fatalf("a bare TPKT header got a reply: % x", w)
	}
}

func TestRDPShortAndOversizedTPKTLengthsAreRefused(t *testing.T) {
	for _, length := range []uint16{0, 4, 10, 0xffff} {
		conn, triggers := runRDP(t, rdpTPKT(length, []byte{0xe0, 0x00, 0x00}))
		if len(triggers) != 0 {
			t.Errorf("TPKT length %d: reported %+v", length, triggers)
		}
		if w := conn.Written(); len(w) != 0 {
			t.Errorf("TPKT length %d: got a reply % x", length, w)
		}
	}
}

// A header that announces more bytes than arrive is refused too, rather
// than reported from a partial payload.
func TestRDPTruncatedConnectionRequestIsRefused(t *testing.T) {
	full := rdpConnectionRequest(0x00)
	_, triggers := runRDP(t, full[:len(full)-3])
	if len(triggers) != 0 {
		t.Fatalf("a truncated request was reported: %+v", triggers)
	}
}

// The refusals above mean something only if a well-formed request is
// still reported.
func TestRDPConnectionRequestIsReported(t *testing.T) {
	conn, triggers := runRDP(t, rdpConnectionRequest(0x00))
	if len(triggers) != 1 {
		t.Fatalf("want one trigger, got %d", len(triggers))
	}
	if ev := triggers[0].Detail["event"]; ev != "connection_request" {
		t.Fatalf("event = %v, want connection_request", ev)
	}
	if w := conn.Written(); len(w) < 11 || w[0] != 0x03 || bytes.IndexByte(w[4:6], 0xd0) < 0 {
		t.Fatalf("no connection confirm written: % x", w)
	}
}
