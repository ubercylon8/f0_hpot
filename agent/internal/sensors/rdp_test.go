// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

// rdpTPKT frames an X.224 payload in a TPKT header whose length field is
// the given value, whatever the payload's real length.
func rdpTPKT(length uint16, body []byte) []byte {
	out := []byte{0x03, 0x00, 0x00, 0x00}
	binary.BigEndian.PutUint16(out[2:4], length)
	return append(out, body...)
}

// rdpCRWithVariablePart is an X.224 Connection Request in TPKT with the
// given variable part (MS-RDPBCGR 2.2.1.1): LI, the CR code, DST-REF,
// SRC-REF and class zero.
func rdpCRWithVariablePart(variable []byte) []byte {
	x224 := []byte{byte(6 + len(variable)), 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00}
	x224 = append(x224, variable...)
	return rdpTPKT(uint16(4+len(x224)), x224)
}

// rdpNegReq is an RDP_NEG_REQ with the given flags and protocols.
func rdpNegReq(flags byte, protocols uint32) []byte {
	return binary.LittleEndian.AppendUint32([]byte{0x01, flags, 0x08, 0x00}, protocols)
}

// rdpCRBytes is a Connection Request in the standard layout: a
// "Cookie: mstshash=" line when cookie is not empty, then an RDP_NEG_REQ
// asking for protocols when withNegReq is set.
func rdpCRBytes(cookie string, protocols uint32, withNegReq bool) []byte {
	var variable []byte
	if cookie != "" {
		variable = append(variable, "Cookie: mstshash="+cookie+"\r\n"...)
	}
	if withNegReq {
		variable = append(variable, rdpNegReq(0, protocols)...)
	}
	return rdpCRWithVariablePart(variable)
}

func runRDP(t *testing.T, input []byte) (*scriptConn, []Trigger) {
	t.Helper()
	return runRDPWithCert(t, input, nil)
}

func runRDPWithCert(t *testing.T, input []byte, cert *tls.Certificate) (*scriptConn, []Trigger) {
	t.Helper()
	saved := rdpTLSPause
	rdpTLSPause = 0
	t.Cleanup(func() { rdpTLSPause = saved })

	id := Resolve(map[string]interface{}{"agent_hostname": "testhost"}, "rdp")
	conn := newScriptConn(input)
	var log triggerLog
	handleRDPConn(conn, "tok", id, cert, log.report)
	return conn, log.all()
}

func rdpTestCert(t *testing.T) *tls.Certificate {
	t.Helper()
	id := Resolve(map[string]interface{}{"agent_hostname": "testhost"}, "rdp")
	cert, err := rdpCertificate(keystore.Memory(), "rdp-3389.pem", id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return cert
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
	full := rdpCRBytes("alice", 0, true)
	_, triggers := runRDP(t, full[:len(full)-3])
	if len(triggers) != 0 {
		t.Fatalf("a truncated request was reported: %+v", triggers)
	}
}

// The refusals above mean something only if a well-formed request is
// still reported.
func TestRDPConnectionRequestIsReported(t *testing.T) {
	conn, triggers := runRDP(t, rdpCRBytes("alice", 0, true))
	if len(triggers) != 1 {
		t.Fatalf("want one trigger, got %d", len(triggers))
	}
	if ev := triggers[0].Detail["event"]; ev != "connection_request" {
		t.Fatalf("event = %v, want connection_request", ev)
	}
	if u := triggers[0].Detail["cookie_user"]; u != "alice" {
		t.Fatalf("cookie_user = %v, want alice", u)
	}
	if w := conn.Written(); len(w) < 11 || w[0] != 0x03 || w[5] != 0xd0 {
		t.Fatalf("no connection confirm written: % x", w)
	}
}

func TestRDPParsesTheStandardLayout(t *testing.T) {
	pdu := rdpCRBytes("alice", rdpProtocolSSL|rdpProtocolHybrid, true)
	if pdu[4] != byte(len(pdu)-5) || pdu[5] != 0xe0 {
		t.Fatalf("the builder is not the standard layout: % x", pdu[:11])
	}
	req, ok := parseRDPConnectionRequest(pdu)
	if !ok || req.CookieUser != "alice" || !req.HasNegReq || req.Protocols != 3 {
		t.Fatalf("%+v %v", req, ok)
	}
}

// The request xfreerdp3 sent to a local listener with /u:alice: the
// builder above produces it byte for byte.
func TestRDPBuilderMatchesWhatXfreerdp3Sends(t *testing.T) {
	captured := []byte{
		0x03, 0x00, 0x00, 0x2b, 0x26, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	captured = append(captured, "Cookie: mstshash=alice\r\n"...)
	captured = append(captured, 0x01, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00)
	built := rdpCRBytes("alice", rdpProtocolSSL|rdpProtocolHybrid|rdpProtocolHybridEx, true)
	if !bytes.Equal(built, captured) {
		t.Fatalf("built   % x\ncaptured % x", built, captured)
	}
}

func TestRDPTheOldLayoutIsNoLongerAccepted(t *testing.T) {
	// The type where the LI belongs, and the protocol in the flags byte.
	old := []byte{0x03, 0x00, 0x00, 0x2b, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	old = append(old, "Cookie: mstshash=alice\r\n"...)
	old = append(old, 0x01, 0x00, 0x08, 0x02, 0x00, 0x00, 0x00, 0x00)
	if len(old) != 0x2b {
		t.Fatalf("fixture is %d bytes", len(old))
	}
	if req, ok := parseRDPConnectionRequest(old); ok {
		t.Fatalf("the old layout parsed: %+v", req)
	}
	conn, triggers := runRDP(t, old)
	if len(triggers) != 0 {
		t.Fatalf("the old layout was reported: %+v", triggers)
	}
	if w := conn.Written(); len(w) != 0 {
		t.Fatalf("the old layout got a reply: % x", w)
	}
}

func TestRDPAnswersByWhatTheClientOffers(t *testing.T) {
	cert := rdpTestCert(t)
	cases := []struct {
		name      string
		pdu       []byte
		cert      *tls.Certificate
		prefix    []byte
		exact     bool
		selected  string
		severity  string
		requested []string
	}{
		{
			name:      "TLS and CredSSP",
			pdu:       rdpCRBytes("alice", 0x3, true),
			cert:      cert,
			prefix:    []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00},
			selected:  "credssp",
			severity:  "medium",
			requested: []string{"tls", "credssp"},
		},
		{
			name:      "TLS, CredSSP and CredSSP-EX",
			pdu:       rdpCRBytes("alice", 0xb, true),
			cert:      cert,
			prefix:    []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00},
			selected:  "credssp",
			severity:  "medium",
			requested: []string{"tls", "credssp", "credssp_ex"},
		},
		{
			name:      "TLS only",
			pdu:       rdpCRBytes("alice", 0x1, true),
			cert:      cert,
			prefix:    []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00},
			selected:  "tls",
			severity:  "medium",
			requested: []string{"tls"},
		},
		{
			name:      "TLS and CredSSP without a certificate",
			pdu:       rdpCRBytes("alice", 0x3, true),
			prefix:    []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x03, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00},
			selected:  "none",
			severity:  "high",
			requested: []string{"tls", "credssp"},
		},
		{
			name:      "standard RDP security",
			pdu:       rdpCRBytes("alice", 0x0, true),
			cert:      cert,
			prefix:    []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x03, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00},
			exact:     true,
			selected:  "none",
			severity:  "high",
			requested: []string{},
		},
		{
			name:      "no RDP_NEG_REQ",
			pdu:       rdpCRBytes("alice", 0, false),
			cert:      cert,
			prefix:    []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00},
			exact:     true,
			selected:  "none",
			severity:  "high",
			requested: []string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, triggers := runRDPWithCert(t, tc.pdu, tc.cert)
			w := conn.Written()
			if tc.exact && !bytes.Equal(w, tc.prefix) {
				t.Fatalf("written % x\nwant    % x", w, tc.prefix)
			}
			if !bytes.HasPrefix(w, tc.prefix) {
				t.Fatalf("written % x\nwant a prefix % x", w, tc.prefix)
			}
			if len(triggers) != 1 {
				t.Fatalf("want one trigger, got %d: %+v", len(triggers), triggers)
			}
			tr := triggers[0]
			if tr.Severity != tc.severity {
				t.Errorf("severity = %q, want %q", tr.Severity, tc.severity)
			}
			if s := tr.Detail["selected"]; s != tc.selected {
				t.Errorf("selected = %v, want %q", s, tc.selected)
			}
			got, ok := tr.Detail["requested_protocols"].([]string)
			if !ok || strings.Join(got, ",") != strings.Join(tc.requested, ",") || got == nil {
				t.Errorf("requested_protocols = %#v, want %#v", tr.Detail["requested_protocols"], tc.requested)
			}
			for _, gone := range []string{"cookie_hint", "requested_security"} {
				if _, ok := tr.Detail[gone]; ok {
					t.Errorf("detail still carries %q", gone)
				}
			}
		})
	}
}

func TestRDPTheConfirmEchoesTheClientsSourceReference(t *testing.T) {
	for _, withNegReq := range []bool{true, false} {
		pdu := rdpCRBytes("alice", 0x0, withNegReq)
		pdu[8], pdu[9] = 0xab, 0xcd
		conn, _ := runRDP(t, pdu)
		w := conn.Written()
		if len(w) < 11 || w[6] != 0xab || w[7] != 0xcd {
			t.Fatalf("NEG_REQ %v: the confirm does not echo SRC-REF ab cd: % x", withNegReq, w)
		}
	}
}

func TestRDPCookieUserIsCappedAndPrintable(t *testing.T) {
	req, ok := parseRDPConnectionRequest(rdpCRBytes(strings.Repeat("a", 200), 0x2, true))
	if !ok || req.CookieUser != strings.Repeat("a", rdpMaxCookieUser) || req.Protocols != 2 {
		t.Fatalf("200-byte name: %q (%d bytes) %v", req.CookieUser, len(req.CookieUser), ok)
	}

	req, ok = parseRDPConnectionRequest(rdpCRBytes("al\x01ice", 0x2, true))
	if !ok || req.CookieUser != "al?ice" {
		t.Fatalf("control byte: %q %v", req.CookieUser, ok)
	}

	routing := append([]byte("Cookie: msts=3640205228.15629.0000\r\n"), rdpNegReq(0, 0x2)...)
	req, ok = parseRDPConnectionRequest(rdpCRWithVariablePart(routing))
	if !ok || req.CookieUser != "" || !req.RoutingToken || !req.HasNegReq || req.Protocols != 2 {
		t.Fatalf("routing token: %+v %v", req, ok)
	}
	_, triggers := runRDP(t, rdpCRWithVariablePart(routing))
	if len(triggers) != 1 || triggers[0].Detail["routing_cookie"] != true {
		t.Fatalf("routing token not reported: %+v", triggers)
	}
	if _, ok := triggers[0].Detail["cookie_user"]; ok {
		t.Fatalf("a routing token reported a cookie_user: %+v", triggers[0].Detail)
	}

	noCRLF := rdpCRWithVariablePart([]byte("Cookie: mstshash=alice"))
	if req, ok := parseRDPConnectionRequest(noCRLF); ok {
		t.Fatalf("a cookie without CRLF parsed: %+v", req)
	}
	conn, triggers := runRDP(t, noCRLF)
	if len(triggers) != 0 || len(conn.Written()) != 0 {
		t.Fatalf("a cookie without CRLF was answered: %+v % x", triggers, conn.Written())
	}
}

func TestRDPLengthIndicatorMustFitTheTPKT(t *testing.T) {
	pdu := rdpCRBytes("alice", 0x2, true)

	short := append([]byte(nil), pdu...)
	short[4] = 5
	if _, ok := parseRDPConnectionRequest(short); ok {
		t.Error("LI 5 parsed")
	}

	long := append([]byte(nil), pdu...)
	long[4] = byte(len(long) - 4)
	if _, ok := parseRDPConnectionRequest(long); ok {
		t.Error("LI = len-4 parsed")
	}

	// Four bytes past the LI's range: the TPKT covers them, the parser
	// ignores them.
	trailing := append(append([]byte(nil), pdu...), 0xff, 0xff, 0xff, 0xff)
	binary.BigEndian.PutUint16(trailing[2:4], uint16(len(trailing)))
	if int(trailing[4]) != len(trailing)-9 {
		t.Fatalf("LI %d, want %d", trailing[4], len(trailing)-9)
	}
	req, ok := parseRDPConnectionRequest(trailing)
	if !ok || req.CookieUser != "alice" || !req.HasNegReq || req.Protocols != 2 {
		t.Fatalf("LI = len-9: %+v %v", req, ok)
	}

	// A negotiation request past the LI's range is not read.
	outside := rdpCRBytes("alice", 0, false)
	outside = append(outside, rdpNegReq(0, 0x2)...)
	binary.BigEndian.PutUint16(outside[2:4], uint16(len(outside)))
	req, ok = parseRDPConnectionRequest(outside)
	if !ok || req.HasNegReq || req.Protocols != 0 {
		t.Fatalf("a NEG_REQ outside the LI was read: %+v %v", req, ok)
	}
}

func TestRDPTPKTLengthMustBeTheWholePDU(t *testing.T) {
	pdu := rdpCRBytes("alice", 0x2, true)
	for _, delta := range []int{+1, -1} {
		bad := append([]byte(nil), pdu...)
		binary.BigEndian.PutUint16(bad[2:4], uint16(len(bad)+delta))
		if req, ok := parseRDPConnectionRequest(bad); ok {
			t.Errorf("TPKT length len%+d parsed: %+v", delta, req)
		}
	}
}

// Only the high nibble of the code byte names the PDU; the low nibble is
// the credit allocation (CDT).
func TestRDPOnlyTheCodeBytesHighNibbleCounts(t *testing.T) {
	pdu := rdpCRBytes("alice", 0x2, true)
	pdu[5] = 0xe7
	req, ok := parseRDPConnectionRequest(pdu)
	if !ok || req.CookieUser != "alice" || req.Protocols != 2 {
		t.Fatalf("code e7: %+v %v", req, ok)
	}
}

func TestRDPANegotiationRequestNeedsItsTypeAndLength(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   int
		val  byte
	}{
		{"type 0x02", 0, 0x02},
		{"length 08 01", 3, 0x01},
	} {
		neg := rdpNegReq(0, 0x2)
		neg[tc.at] = tc.val
		req, ok := parseRDPConnectionRequest(rdpCRWithVariablePart(append([]byte("Cookie: mstshash=alice\r\n"), neg...)))
		if !ok || req.HasNegReq || req.Protocols != 0 {
			t.Errorf("%s: taken as a negotiation request: %+v %v", tc.name, req, ok)
		}
	}
}

func TestRDPCorrelationInfoAfterTheRequestIsIgnored(t *testing.T) {
	correlation := make([]byte, 36)
	correlation[0], correlation[2] = 0x06, 36
	for i := 4; i < 20; i++ {
		correlation[i] = byte(i)
	}
	variable := append([]byte("Cookie: mstshash=alice\r\n"), rdpNegReq(0x08, 0x3)...)
	variable = append(variable, correlation...)
	req, ok := parseRDPConnectionRequest(rdpCRWithVariablePart(variable))
	if !ok || req.CookieUser != "alice" || !req.HasNegReq || req.Protocols != 3 {
		t.Fatalf("%+v %v", req, ok)
	}
}
