// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"encoding/binary"
	"os"
	"regexp"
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
	if !ok || req.Version != 6 || !bytes.Equal(req.NegoToken, tok) {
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
	// The fixture was recorded under the host name rdpFixtureHost.
	if h := triggers[0].Detail["host"]; h != rdpFixtureHost {
		t.Errorf("host = %v, want %q", h, rdpFixtureHost)
	}
	// NetNTLMv2 (hashcat mode 5600): user::domain:challenge:NTProofStr:blob.
	line, _ := triggers[0].Detail["hashcat"].(string)
	if !hashcat5600.MatchString(line) || !strings.HasPrefix(line, "alice::") {
		t.Errorf("hashcat = %q, not a mode 5600 line for alice", line)
	}
}

var hashcat5600 = regexp.MustCompile(`^[^:]+::[^:]*:[0-9a-f]{16}:[0-9a-f]{32}:[0-9a-f]{56,}$`)

// tsRequestFields is a TSRequest of a version and n fields after it:
// unknown context tags [7].
func tsRequestFields(n int) []byte {
	body := tsRequestVersion(6)
	for i := 0; i < n; i++ {
		body = append(body, derTLV(0xa7, derTLV(0x02, []byte{byte(i)}))...)
	}
	return derTLV(0x30, body)
}

func TestTSRequestFieldCap(t *testing.T) {
	if _, ok := parseTSRequest(tsRequestFields(tsRequestMaxFields - 1)); !ok {
		t.Errorf("%d fields refused", tsRequestMaxFields)
	}
	if _, ok := parseTSRequest(tsRequestFields(tsRequestMaxFields)); ok {
		t.Errorf("%d fields accepted", tsRequestMaxFields+1)
	}
}

func TestTSRequestVersionIsAnIntegerOfAtMostFourBytes(t *testing.T) {
	version := func(content []byte) []byte {
		return derTLV(0x30, derTLV(0xa0, derTLV(0x02, content)))
	}
	if req, ok := parseTSRequest(version([]byte{0x00, 0x00, 0x00, 0x06})); !ok || req.Version != 6 {
		t.Errorf("a four-byte version: %+v %v", req, ok)
	}
	if req, ok := parseTSRequest(version([]byte{0xff})); !ok || req.Version != -1 {
		t.Errorf("version ff: %+v %v", req, ok)
	}
	for _, content := range [][]byte{{0x00, 0x00, 0x00, 0x00, 0x06}, {}} {
		if req, ok := parseTSRequest(version(content)); ok {
			t.Errorf("version % x accepted: %+v", content, req)
		}
	}
	if _, ok := parseTSRequest(derTLV(0x30, derTLV(0xa0, derTLV(0x04, []byte{6})))); ok {
		t.Error("a version that is not an INTEGER accepted")
	}
}

// Once the sensor has selected NTLMSSP, the reply carrying the challenge
// holds negState and responseToken only (RFC 4178 4.2.2); a first reply
// carrying it also names the mechanism.
func TestCredSSPOmitsSupportedMechAfterSelectingNTLM(t *testing.T) {
	notNTLM := spnegoNegTokenInit([]byte{0x60, 0x03, 0x06, 0x01, 0x00})
	input := append(buildTSRequestToken(6, notNTLM), buildTSRequestToken(6, spnegoNegTokenResp(ntlmNegotiateMessage()))...)
	conn, _ := runCredSSP(t, input)
	replies := tsRequestReplies(t, conn.Written())
	if len(replies) != 2 || !bytes.Equal(replies[0].NegoToken, spnegoSelectNTLM()) {
		t.Fatalf("replies %+v", replies)
	}
	if got := negTokenRespTags(t, replies[1].NegoToken); !bytes.Equal(got, []byte{0xa0, 0xa2}) {
		t.Fatalf("the challenge reply's fields are % x, want a0 a2", got)
	}
	if !isChallengeMessage(findNTLMBlob(replies[1].NegoToken)) {
		t.Fatal("no challenge in the second reply")
	}

	// A first reply that carries the challenge names the mechanism; a
	// second NEGOTIATE after it gets a challenge without it.
	input = append(buildTSRequestToken(6, spnegoNegTokenInit(ntlmNegotiateMessage())),
		buildTSRequestToken(6, spnegoNegTokenResp(ntlmNegotiateMessage()))...)
	conn, _ = runCredSSP(t, input)
	replies = tsRequestReplies(t, conn.Written())
	if len(replies) != 2 {
		t.Fatalf("replies %+v", replies)
	}
	if got := negTokenRespTags(t, replies[0].NegoToken); !bytes.Equal(got, []byte{0xa0, 0xa1, 0xa2}) {
		t.Fatalf("a first reply's fields are % x, want a0 a1 a2", got)
	}
	if got := negTokenRespTags(t, replies[1].NegoToken); !bytes.Equal(got, []byte{0xa0, 0xa2}) {
		t.Fatalf("the reply to a second NEGOTIATE has fields % x, want a0 a2", got)
	}
}

// negTokenRespTags lists the field tags of a1 { 30 { fields } }.
func negTokenRespTags(t *testing.T, tok []byte) []byte {
	t.Helper()
	inner, _ := derOne(t, tok, 0xa1)
	body, _ := derOne(t, inner, 0x30)
	var tags []byte
	for len(body) > 0 {
		tag, _, rest, ok := derRead(body)
		if !ok {
			t.Fatalf("NegTokenResp % x", tok)
		}
		tags, body = append(tags, tag), rest
	}
	return tags
}

// The names a client sends are reported capped and without control
// characters, as cookie_user is; the hashcat line keeps them whole.
func TestCredSSPReportsNamesCappedAndClean(t *testing.T) {
	long := strings.Repeat("é", 40) // 80 bytes of UTF-8
	auth := ntlmAuthenticateMessage("CO\x01RP", long, "WS\x1b01", make([]byte, 24), []byte(strings.Repeat("v2-response-filler-", 3)))
	input := append(buildTSRequestToken(6, ntlmNegotiateMessage()), buildTSRequestToken(6, auth)...)
	_, triggers := runCredSSP(t, input)
	if len(triggers) != 1 {
		t.Fatalf("%+v", triggers)
	}
	d := triggers[0].Detail
	if d["domain"] != "CO?RP" || d["host"] != "WS?01" {
		t.Errorf("domain %q host %q", d["domain"], d["host"])
	}
	if u, _ := d["username"].(string); u != strings.Repeat("é", maxReportName/2) {
		t.Errorf("username %q (%d bytes), want %d bytes of whole characters", u, len(u), maxReportName)
	}
	if reportName("a\u0085b\x7fc") != "a?b?c" {
		t.Errorf("C1 and DEL: %q", reportName("a\u0085b\x7fc"))
	}
	// Format characters: a right-to-left override, a zero-width space, a
	// byte order mark.
	if got := reportName("adm\u202enim\u200bx\ufeffy"); got != "adm?nim?x?y" {
		t.Errorf("format characters: %q", got)
	}
	if got := reportName("José"); got != "José" {
		t.Errorf("a letter outside ASCII: %q", got)
	}
}

// An AUTHENTICATE that comes before any challenge of the sensor's answers
// none: the attempt is reported, user and domain, but without a cracking
// line (its "challenge" would be zeros), as the SMB sensor does.
func TestCredSSPReportsNoLineWithoutAChallengeOfItsOwn(t *testing.T) {
	for _, spnego := range []bool{false, true} {
		tok := ntlmv2Authenticate()
		if spnego {
			tok = spnegoNegTokenResp(tok)
		}
		_, got := runCredSSP(t, tsRequestWithPubKeyAuth(6, tok))
		if len(got) != 1 {
			t.Fatalf("spnego %v: %d triggers; want the attempt reported once", spnego, len(got))
		}
		if _, has := got[0].Detail["hashcat"]; has || got[0].Detail["username"] == nil {
			t.Fatalf("spnego %v: detail %+v; want the user and no hashcat line", spnego, got[0].Detail)
		}
	}
	// With a challenge of its own first, the line is there.
	_, got := runCredSSP(t, credSSPConversation(6, false))
	if len(got) != 1 || got[0].Detail["hashcat"] == nil {
		t.Fatalf("after a challenge: %+v", got)
	}
}
