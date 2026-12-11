// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

// tsRequestReplies splits what the handler wrote into TSRequests.
func tsRequestReplies(t *testing.T, w []byte) []tsRequest {
	t.Helper()
	var out []tsRequest
	r := bytes.NewReader(w)
	for r.Len() > 0 {
		raw, err := readTSRequest(r)
		if err != nil {
			t.Fatalf("reply %d does not frame: %v (% x)", len(out), err, w)
		}
		req, ok := parseTSRequest(raw)
		if !ok {
			t.Fatalf("reply %d does not parse: % x", len(out), raw)
		}
		out = append(out, req)
	}
	return out
}

// tsRequestWithPubKeyAuth is buildTSRequestToken with a pubKeyAuth field,
// as a client's AUTHENTICATE round carries one.
func tsRequestWithPubKeyAuth(version int, token []byte) []byte {
	_, body, _, _ := derRead(buildTSRequestToken(version, token))
	body = append(body, derTLV(0xa3, derTLV(0x04, bytes.Repeat([]byte{0x5a}, 32)))...)
	return derTLV(0x30, body)
}

func runCredSSP(t *testing.T, input []byte) (*scriptConn, []Trigger) {
	t.Helper()
	conn := newScriptConn(input)
	var log triggerLog
	handleRDPCredSSP(conn, "tok", rdpTestIdentity("fs-win-02"), log.report)
	return conn, log.all()
}

func TestTSRequestRoundTrip(t *testing.T) {
	tok := []byte("NTLMSSP\x00token")
	req, ok := parseTSRequest(buildTSRequestToken(6, tok))
	if !ok || req.Version != 6 || !bytes.Equal(req.NegoToken, tok) || req.HasPubKeyAuth {
		t.Fatalf("%+v %v", req, ok)
	}

	long := bytes.Repeat([]byte{0x4e}, 300)
	b := buildTSRequestToken(6, long)
	if b[0] != 0x30 || b[1] != 0x82 {
		t.Fatalf("a 300-byte token is not framed with 0x82: % x", b[:4])
	}
	req, ok = parseTSRequest(b)
	if !ok || !bytes.Equal(req.NegoToken, long) {
		t.Fatalf("300-byte token: %v", ok)
	}
	got, err := readTSRequest(bytes.NewReader(append(b, 0xff)))
	if err != nil || !bytes.Equal(got, b) {
		t.Fatalf("readTSRequest: %v", err)
	}
}

func TestTSRequestWithABareNTLMToken(t *testing.T) {
	neg := append([]byte(nil), ntlmMagic...)
	neg = binary.LittleEndian.AppendUint32(neg, ntlmTypeNegotiate)
	neg = append(neg, make([]byte, 40-len(neg))...)
	b := append([]byte{0x30, 0x37, 0xa0, 0x03, 0x02, 0x01, 0x06, 0xa1, 0x30, 0x30, 0x2e, 0x30, 0x2c, 0xa0, 0x2a, 0x04, 0x28}, neg...)
	req, ok := parseTSRequest(b)
	if !ok || req.Version != 6 || !bytes.Equal(req.NegoToken, neg) {
		t.Fatalf("%+v %v", req, ok)
	}
}

func TestCredSSPAnswersInTheClientsWrapping(t *testing.T) {
	conn, _ := runCredSSP(t, buildTSRequestToken(6, ntlmNegotiateMessage()))
	replies := tsRequestReplies(t, conn.Written())
	if len(replies) != 1 || !bytes.HasPrefix(replies[0].NegoToken, append(append([]byte(nil), ntlmMagic...), 2, 0, 0, 0)) {
		t.Fatalf("a bare NEGOTIATE: %+v", replies)
	}

	conn, _ = runCredSSP(t, buildTSRequestToken(6, spnegoNegTokenInit(ntlmNegotiateMessage())))
	replies = tsRequestReplies(t, conn.Written())
	if len(replies) != 1 {
		t.Fatalf("an SPNEGO NEGOTIATE: %d replies", len(replies))
	}
	tok := replies[0].NegoToken
	if len(tok) == 0 || tok[0] != 0xa1 || !bytes.Contains(tok, ntlmOID) || !isChallengeMessage(findNTLMBlob(tok)) {
		t.Fatalf("an SPNEGO NEGOTIATE got % x", tok)
	}

	notNTLM := spnegoNegTokenInit([]byte{0x60, 0x03, 0x06, 0x01, 0x00})
	conn, _ = runCredSSP(t, buildTSRequestToken(6, notNTLM))
	replies = tsRequestReplies(t, conn.Written())
	if len(replies) != 1 || !bytes.Equal(replies[0].NegoToken, spnegoSelectNTLM()) {
		t.Fatalf("an SPNEGO init without NTLM: %+v", replies)
	}

	for _, tc := range []struct{ client, want int }{{2, 2}, {9, 6}, {0, 2}, {4, 4}} {
		conn, _ = runCredSSP(t, buildTSRequestToken(tc.client, ntlmNegotiateMessage()))
		replies = tsRequestReplies(t, conn.Written())
		if len(replies) != 1 || replies[0].Version != tc.want {
			t.Errorf("client version %d: replies %+v, want version %d", tc.client, replies, tc.want)
		}
	}
}

// credSSPConversation is a client's two TSRequests: NEGOTIATE, then
// AUTHENTICATE with a pubKeyAuth, both in the given wrapping.
func credSSPConversation(version int, spnego bool) []byte {
	neg, auth := ntlmNegotiateMessage(), ntlmv2Authenticate()
	if spnego {
		neg, auth = spnegoNegTokenInit(neg), spnegoNegTokenResp(auth)
	}
	return append(buildTSRequestToken(version, neg), tsRequestWithPubKeyAuth(version, auth)...)
}

// checkCapture asserts one credssp_credentials trigger for CORP\alice over
// the challenge the handler's first reply carried, and returns what the
// handler wrote after that reply.
func checkCapture(t *testing.T, w []byte, triggers []Trigger) []byte {
	t.Helper()
	first, err := readTSRequest(bytes.NewReader(w))
	if err != nil {
		t.Fatalf("no first reply: % x", w)
	}
	req, _ := parseTSRequest(first)
	chal := findNTLMBlob(req.NegoToken)
	if len(chal) < 32 {
		t.Fatalf("the first reply carries no challenge: % x", req.NegoToken)
	}
	if len(triggers) != 1 {
		t.Fatalf("want one trigger, got %+v", triggers)
	}
	d := triggers[0].Detail
	if d["event"] != "credssp_credentials" || d["username"] != "alice" || d["domain"] != "CORP" {
		t.Fatalf("detail %+v", d)
	}
	// HashcatLine puts the bare user name first (hashcat keys NTLMv2 on it).
	want := "alice::CORP:" + hexLower(chal[24:32]) + ":"
	if line, _ := d["hashcat"].(string); !strings.HasPrefix(line, want) {
		t.Fatalf("hashcat %q, want a prefix %q", line, want)
	}
	return w[len(first):]
}

func TestCredSSPCapturesAndAnswersLogonFailure(t *testing.T) {
	for _, spnego := range []bool{false, true} {
		conn, triggers := runCredSSP(t, credSSPConversation(6, spnego))
		after := checkCapture(t, conn.Written(), triggers)
		want := []byte{0x30, 0x0d, 0xa0, 0x03, 0x02, 0x01, 0x06, 0xa4, 0x06, 0x02, 0x04, 0xc0, 0x00, 0x00, 0x6d}
		if !bytes.Equal(after, want) {
			t.Fatalf("SPNEGO %v: after the capture % x, want % x", spnego, after, want)
		}

		conn, triggers = runCredSSP(t, credSSPConversation(2, spnego))
		if after := checkCapture(t, conn.Written(), triggers); len(after) != 0 {
			t.Fatalf("SPNEGO %v, version 2: wrote % x after the capture", spnego, after)
		}
	}
}

// trickleConn returns one byte per Read, as a TSRequest split over many
// TLS records arrives.
type trickleConn struct{ *scriptConn }

func (c trickleConn) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return c.scriptConn.Read(p)
}

func TestCredSSPReadsATSRequestSplitAcrossReads(t *testing.T) {
	sc := newScriptConn(credSSPConversation(6, true))
	var log triggerLog
	handleRDPCredSSP(trickleConn{sc}, "tok", rdpTestIdentity("fs-win-02"), log.report)
	checkCapture(t, sc.Written(), log.all())
}

func TestCredSSPRefusesAnOversizedTSRequest(t *testing.T) {
	input := append([]byte{0x30, 0x82, 0xff, 0xff}, bytes.Repeat([]byte{0x41}, 100)...)
	conn, triggers := runCredSSP(t, input)
	if len(triggers) != 0 || len(conn.Written()) != 0 {
		t.Fatalf("an oversized TSRequest: %+v % x", triggers, conn.Written())
	}
	if len(conn.in) != 100 {
		t.Fatalf("the handler read %d bytes of the body", 100-len(conn.in))
	}
}

func TestRDPFixtureFromXfreerdp(t *testing.T) {
	cr, err := os.ReadFile(rdpFixtureCR)
	if err != nil {
		t.Fatal(err)
	}
	req, ok := parseRDPConnectionRequest(cr)
	if !ok || req.CookieUser != "alice" || req.Protocols&rdpProtocolHybrid == 0 {
		t.Fatalf("%+v %v", req, ok)
	}
	credssp, err := os.ReadFile(rdpFixtureCredSSP)
	if err != nil {
		t.Fatal(err)
	}
	_, triggers := runCredSSP(t, credssp)
	if len(triggers) != 1 || triggers[0].Detail["event"] != "credssp_credentials" || triggers[0].Detail["username"] != "alice" {
		t.Fatalf("%+v", triggers)
	}
}
