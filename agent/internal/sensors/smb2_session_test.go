// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSMBRealClientAuthenticates runs smbclient against the sensor on
// loopback, with a share configured and a throwaway user and password: the
// client must send its AUTHENTICATE and, admitted as a guest, go on to
// TREE_CONNECT. What the client does after that is Task 8's business.
//
// smbclient puts the system's host name in its AUTHENTICATE; run it in a
// namespace with a neutral one when its output is to be kept:
//
//	unshare -rnu sh -c 'hostname ws01 && ip link set lo up && go test ./internal/sensors -run TestSMBRealClientAuthenticates -v'
func TestSMBRealClientAuthenticates(t *testing.T) {
	bin, err := exec.LookPath("smbclient")
	if err != nil {
		t.Skip("smbclient is not installed")
	}
	id := Resolve(map[string]interface{}{"agent_hostname": "testhost"}, "smb")
	cfg := smbConfig{Share: "Finance", FS: ParseDecoyFiles(map[string]interface{}{
		"files": []interface{}{map[string]interface{}{"name": "notes.txt", "text": "quarterly figures\n"}},
	})}
	logs := captureLogSafe(t)

	var triggers triggerLog
	ln := listenLoopback(t)
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	handle := func(conn net.Conn, tokenID string, report Reporter) {
		handleSMBConn(conn, tokenID, id, cfg, report)
	}
	go func() {
		defer close(served)
		_ = serveListenerFor(ctx, "smb", ln, "tok", smbShareConnTotal, handle, triggers.report)
	}()
	t.Cleanup(func() { cancel(); <-served })

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	cctx, ccancel := context.WithTimeout(ctx, 30*time.Second)
	defer ccancel()
	cmd := exec.CommandContext(cctx, bin, "//127.0.0.1/Finance", "-p", port, "-U", "alice%x",
		"-s", "/dev/null", "-d", "5", "-c", "ls")
	cmd.Env = clientEnv(t)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	_ = cmd.Run() // the listing is Task 8's: the exit status says nothing here

	// The summary line is written when the handler sees the client go.
	var summary string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && summary == ""; time.Sleep(50 * time.Millisecond) {
		summary = logs.line("commands: ")
	}
	if testing.Verbose() {
		t.Logf("client output:\n%s", lastLines(output.String(), 60))
		t.Logf("summary: %s", summary)
	}

	var creds []Trigger
	for _, tr := range triggers.all() {
		if tr.Detail["event"] == "ntlm_credentials" {
			creds = append(creds, tr)
		}
	}
	if len(creds) == 0 || creds[0].Detail["username"] != "alice" {
		t.Fatalf("credentials: %+v\nclient output:\n%s", creds, lastLines(output.String(), 40))
	}
	if testing.Verbose() {
		t.Logf("hashcat: %v (host %v, domain %q)", creds[0].Detail["hashcat"], creds[0].Detail["host"], creds[0].Detail["domain"])
	}
	if line, _ := creds[0].Detail["hashcat"].(string); !strings.HasPrefix(line, "alice::") {
		t.Errorf("hashcat = %q", line)
	}
	if !strings.Contains(summary, "TREE_CONNECT") {
		t.Fatalf("the session was not admitted: summary %q\nclient output:\n%s", summary, lastLines(output.String(), 40))
	}
}

// logCapture keeps the package's log output for a test.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logCapture) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// line returns the first logged line holding substr, or "".
func (l *logCapture) line(substr string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range strings.Split(l.buf.String(), "\n") {
		if strings.Contains(line, substr) {
			return line
		}
	}
	return ""
}

func captureLogSafe(t *testing.T) *logCapture {
	t.Helper()
	c := &logCapture{}
	prev := log.Writer()
	log.SetOutput(c)
	t.Cleanup(func() { log.SetOutput(prev) })
	return c
}

// smb2NegotiateReq is an SMB2 NEGOTIATE request (MS-SMB2 2.2.3) offering
// dialects.
func smb2NegotiateReq(messageID uint64, dialects ...uint16) []byte {
	body := make([]byte, 36)
	binary.LittleEndian.PutUint16(body[0:2], 36)
	binary.LittleEndian.PutUint16(body[2:4], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(body[4:6], 1) // SecurityMode: signing enabled
	for _, d := range dialects {
		body = binary.LittleEndian.AppendUint16(body, d)
	}
	return smb2Req(0x0000, messageID, 0, 0, body)
}

// smb2SessionSetupReq is an SMB2 SESSION_SETUP request carrying blob at
// offset 88.
func smb2SessionSetupReq(messageID, sessionID uint64, blob []byte) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:2], 25)
	body[3] = 1
	binary.LittleEndian.PutUint16(body[12:14], 88)
	binary.LittleEndian.PutUint16(body[14:16], uint16(len(blob)))
	return smb2Req(0x0001, messageID, sessionID, 0, append(body, blob...))
}

// netbiosReplies splits what a handler wrote into its NetBIOS frames.
func netbiosReplies(t *testing.T, out []byte) [][]byte {
	t.Helper()
	var frames [][]byte
	for len(out) > 0 {
		if len(out) < 4 {
			t.Fatalf("%d bytes left over after the frames", len(out))
		}
		n := int(out[1])<<16 | int(out[2])<<8 | int(out[3])
		if 4+n > len(out) {
			t.Fatalf("a frame of %d bytes runs past the %d written", n, len(out)-4)
		}
		frames = append(frames, out[4:4+n])
		out = out[4+n:]
	}
	return frames
}

// runSMB plays frames against handleSMBConn and returns the reply frames.
func runSMB(t *testing.T, cfg smbConfig, report Reporter, frames ...[]byte) [][]byte {
	t.Helper()
	var in []byte
	for _, f := range frames {
		in = append(in, netbiosFrame(f)...)
	}
	conn := newScriptConn(in)
	id := Resolve(map[string]interface{}{"agent_hostname": "testhost", "agent_id": "agt_test"}, "smb")
	handleSMBConn(conn, "tok", id, cfg, report)
	return netbiosReplies(t, conn.Written())
}

func le16At(b []byte, off int) uint16 { return binary.LittleEndian.Uint16(b[off:]) }
func le32At(b []byte, off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
func le64At(b []byte, off int) uint64 { return binary.LittleEndian.Uint64(b[off:]) }

// sessionSetupBuffer is the security buffer of a SESSION_SETUP response.
func sessionSetupBuffer(t *testing.T, r []byte) []byte {
	t.Helper()
	if len(r) < 72 {
		t.Fatalf("a %d-byte SESSION_SETUP response", len(r))
	}
	off, n := int(le16At(r, 68)), int(le16At(r, 70))
	if n == 0 {
		return nil
	}
	if off < 72 || off+n > len(r) {
		t.Fatalf("security buffer %d+%d in a %d-byte response", off, n, len(r))
	}
	return r[off : off+n]
}

func shareConfig() smbConfig {
	return smbConfig{Share: "Finance", FS: ParseDecoyFiles(nil)}
}

func TestSMB2NegotiateSelects21AndPutsTheSecurityBufferAt128(t *testing.T) {
	req := smb2NegotiateReq(0, 0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
	binary.LittleEndian.PutUint16(req[14:16], 31)
	rs := runSMB(t, smbConfig{}, discardTriggers, req)
	if len(rs) != 1 {
		t.Fatalf("%d replies, want 1", len(rs))
	}
	r := rs[0]
	id := Resolve(map[string]interface{}{"agent_hostname": "testhost", "agent_id": "agt_test"}, "smb")
	if len(r) != 158 {
		t.Fatalf("reply of %d bytes, want 158", len(r))
	}
	for _, c := range []struct {
		name      string
		got, want uint64
	}{
		{"StructureSize", uint64(le16At(r, 4)), 64},
		{"Status", uint64(le32At(r, 8)), 0},
		{"Command", uint64(le16At(r, 12)), 0},
		{"CreditResponse", uint64(le16At(r, 14)), 31},
		{"Flags", uint64(le32At(r, 16)), 1},
		{"MessageId", le64At(r, 24), 0},
		{"body StructureSize", uint64(le16At(r, 64)), 65},
		{"SecurityMode", uint64(le16At(r, 66)), 1},
		{"DialectRevision", uint64(le16At(r, 68)), 0x0210},
		{"Capabilities", uint64(le32At(r, 88)), 0},
		{"MaxTransactSize", uint64(le32At(r, 92)), 65536},
		{"MaxReadSize", uint64(le32At(r, 96)), 65536},
		{"MaxWriteSize", uint64(le32At(r, 100)), 65536},
		{"ServerStartTime", le64At(r, 112), 0},
		{"SecurityBufferOffset", uint64(le16At(r, 120)), 128},
		{"SecurityBufferLength", uint64(le16At(r, 122)), 30},
	} {
		if c.got != c.want {
			t.Errorf("%s = %#x, want %#x", c.name, c.got, c.want)
		}
	}
	if !bytes.Equal(r[72:88], id.GUID[:]) {
		t.Errorf("ServerGuid = % x, want the identity's", r[72:88])
	}
	if !bytes.Equal(r[128:158], spnegoServerInit()) {
		t.Errorf("security buffer = % x", r[128:158])
	}
}

func TestSMB2NegotiateDialectChoice(t *testing.T) {
	t.Run("2.0.2 only", func(t *testing.T) {
		rs := runSMB(t, smbConfig{}, discardTriggers, smb2NegotiateReq(0, 0x0202))
		if len(rs) != 1 || le32At(rs[0], 8) != 0 || le16At(rs[0], 68) != 0x0202 {
			t.Fatalf("replies % x", rs)
		}
	})
	t.Run("SMB3 only", func(t *testing.T) {
		rs := runSMB(t, shareConfig(), discardTriggers,
			smb2NegotiateReq(0, 0x0300, 0x0311), smb2NegotiateReq(1, 0x0202))
		if len(rs) != 1 {
			t.Fatalf("%d replies, want 1 and then the end of the connection", len(rs))
		}
		if st := le32At(rs[0], 8); st != 0xC00000BB {
			t.Fatalf("status %#x, want 0xC00000BB", st)
		}
	})
	t.Run("65 dialects", func(t *testing.T) {
		many := make([]uint16, 65)
		for i := range many {
			many[i] = 0x0202
		}
		rs := runSMB(t, shareConfig(), discardTriggers, smb2NegotiateReq(0, many...), smb2NegotiateReq(1, 0x0202))
		if len(rs) != 0 {
			t.Fatalf("%d replies, want none", len(rs))
		}
	})
	for _, c := range []struct{ request, want uint16 }{{0, 1}, {500, 32}, {1, 1}, {32, 32}} {
		req := smb2NegotiateReq(0, 0x0210)
		binary.LittleEndian.PutUint16(req[14:16], c.request)
		rs := runSMB(t, smbConfig{}, discardTriggers, req)
		if len(rs) != 1 || le16At(rs[0], 14) != c.want {
			t.Errorf("CreditRequest %d: replies % x, want CreditResponse %d", c.request, rs, c.want)
		}
	}
}

// smb1NegotiateDialects is an SMB1 NEGOTIATE offering the dialect strings.
func smb1NegotiateDialects(dialects ...string) []byte {
	var data []byte
	for _, d := range dialects {
		data = append(data, 0x02)
		data = append(data, d...)
		data = append(data, 0)
	}
	msg := append(smb1Header(smb1CmdNegotiate,
		smb1Flags2Unicode|smb1Flags2Status32|smb1Flags2ExtSecurity|smb1Flags2LongNames), 0)
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(data)))
	return append(msg, data...)
}

func TestSMB1NegotiateOfferingSMB2IsAnsweredInSMB2(t *testing.T) {
	for _, c := range []struct {
		name     string
		dialects []string
		cfg      smbConfig
		smb2     bool
		dialect  uint16
	}{
		{"wildcard", []string{"NT LM 0.12", "SMB 2.002", "SMB 2.???"}, shareConfig(), true, 0x02FF},
		{"2.0.2", []string{"NT LM 0.12", "SMB 2.002"}, shareConfig(), true, 0x0202},
		{"without a share", []string{"NT LM 0.12", "SMB 2.002", "SMB 2.???"}, smbConfig{}, false, 0},
		{"no SMB2 dialect", []string{"NT LM 0.12"}, shareConfig(), false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			rs := runSMB(t, c.cfg, discardTriggers, smb1NegotiateDialects(c.dialects...))
			if len(rs) != 1 {
				t.Fatalf("%d replies, want 1", len(rs))
			}
			r := rs[0]
			if !c.smb2 {
				if !bytes.HasPrefix(r, []byte("\xffSMB")) {
					t.Fatalf("reply starts % x, want ff 'S' 'M' 'B'", r[:4])
				}
				return
			}
			if !bytes.HasPrefix(r, []byte("\xfeSMB")) || len(r) < 128 {
				t.Fatalf("reply % x, want an SMB2 NEGOTIATE response", r)
			}
			if got := le16At(r, 68); got != c.dialect {
				t.Errorf("DialectRevision %#x, want %#x", got, c.dialect)
			}
			if got := le64At(r, 24); got != 0 {
				t.Errorf("MessageId %d, want 0", got)
			}
			if got := le16At(r, 12); got != 0 {
				t.Errorf("Command %d, want NEGOTIATE", got)
			}
		})
	}
}

// The wildcard answer is followed by the client's own SMB2 NEGOTIATE, which
// is served as one sent first.
func TestSMB1WildcardIsFollowedByAnSMB2Negotiate(t *testing.T) {
	rs := runSMB(t, shareConfig(), discardTriggers,
		smb1NegotiateDialects("NT LM 0.12", "SMB 2.002", "SMB 2.???"),
		smb2NegotiateReq(1, 0x0202, 0x0210))
	if len(rs) != 2 {
		t.Fatalf("%d replies, want 2", len(rs))
	}
	if le16At(rs[1], 68) != 0x0210 || le64At(rs[1], 24) != 1 {
		t.Fatalf("second reply: dialect %#x, MessageId %d", le16At(rs[1], 68), le64At(rs[1], 24))
	}
}

func TestSMB2SessionIsAdmittedAsGuestWhenAShareIsConfigured(t *testing.T) {
	fixSMBIDs(t)
	var triggers triggerLog
	rs := runSMB(t, shareConfig(), triggers.report,
		smb2NegotiateReq(0, 0x0202, 0x0210),
		smb2SessionSetupReq(1, 0, spnegoNegTokenInit(ntlmNegotiateMessage())),
		smb2SessionSetupReq(2, 0x0000100000000001, spnegoNegTokenResp(ntlmv2Authenticate())))
	if len(rs) != 3 {
		t.Fatalf("%d replies, want 3", len(rs))
	}
	r1, r2 := rs[1], rs[2]
	if st := le32At(r1, 8); st != 0xC0000016 {
		t.Errorf("reply 1 status %#x, want MORE_PROCESSING_REQUIRED", st)
	}
	if got := le64At(r1, 40); got != 0x0000100000000001 {
		t.Errorf("reply 1 SessionId %#x", got)
	}
	if got := le64At(r1, 24); got != 1 {
		t.Errorf("reply 1 MessageId %d", got)
	}
	if le16At(r1, 64) != 9 || le16At(r1, 66) != 0 || le16At(r1, 68) != 72 || r1[72] != 0xa1 {
		t.Errorf("reply 1 body % x", r1[64:])
	}
	chalMsg := findNTLMBlob(sessionSetupBuffer(t, r1))
	if !isChallengeMessage(chalMsg) || len(chalMsg) < 32 {
		t.Fatalf("reply 1 carries no CHALLENGE: % x", r1[64:])
	}
	challenge := chalMsg[24:32]

	if st := le32At(r2, 8); st != 0 {
		t.Errorf("reply 2 status %#x, want success", st)
	}
	if got := le16At(r2, 66); got != 0x0001 {
		t.Errorf("reply 2 SessionFlags %#x, want IS_GUEST", got)
	}
	if got := le64At(r2, 40); got != 0x0000100000000001 {
		t.Errorf("reply 2 SessionId %#x", got)
	}
	if got := le64At(r2, 24); got != 2 {
		t.Errorf("reply 2 MessageId %d", got)
	}
	if got := sessionSetupBuffer(t, r2); !bytes.Equal(got, []byte{0xa1, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x0a, 0x01, 0x00}) {
		t.Errorf("reply 2 buffer % x, want accept-completed", got)
	}

	all := triggers.all()
	if len(all) != 2 || all[0].Detail["event"] != "negotiate" || all[1].Detail["event"] != "ntlm_credentials" {
		t.Fatalf("triggers %+v", all)
	}
	if all[1].Detail["username"] != "alice" {
		t.Errorf("username %v", all[1].Detail["username"])
	}
	if line, _ := all[1].Detail["hashcat"].(string); !strings.Contains(line, hexLower(challenge)) {
		t.Errorf("hashcat %q does not hold the challenge %x", line, challenge)
	}
}

func TestSMB2SessionIsRefusedWithoutAShare(t *testing.T) {
	fixSMBIDs(t)
	var triggers triggerLog
	rs := runSMB(t, smbConfig{}, triggers.report,
		smb2NegotiateReq(0, 0x0202, 0x0210),
		smb2SessionSetupReq(1, 0, spnegoNegTokenInit(ntlmNegotiateMessage())),
		smb2SessionSetupReq(2, 0x0000100000000001, spnegoNegTokenResp(ntlmv2Authenticate())),
		smb2Req(0x0003, 3, 0x0000100000000001, 0, make([]byte, 8)))
	if len(rs) != 3 {
		t.Fatalf("%d replies, want 3 and then the end of the connection", len(rs))
	}
	r2 := rs[2]
	if st := le32At(r2, 8); st != 0xC000006D {
		t.Errorf("status %#x, want LOGON_FAILURE", st)
	}
	if !bytes.Equal(r2[64:], []byte{0x09, 0, 0, 0, 0, 0, 0, 0, 0}) {
		t.Errorf("body % x, want the error body", r2[64:])
	}
	if n := countEvents(triggers.all(), "ntlm_credentials"); n != 1 {
		t.Errorf("%d ntlm_credentials triggers", n)
	}
}

func TestSMB2ABareNTLMClientGetsABareChallenge(t *testing.T) {
	fixSMBIDs(t)
	rs := runSMB(t, shareConfig(), discardTriggers,
		smb2NegotiateReq(0, 0x0210),
		smb2SessionSetupReq(1, 0, ntlmNegotiateMessage()),
		smb2SessionSetupReq(2, 0x0000100000000001, ntlmv2Authenticate()))
	if len(rs) != 3 {
		t.Fatalf("%d replies, want 3", len(rs))
	}
	if buf := sessionSetupBuffer(t, rs[1]); !bytes.HasPrefix(buf, []byte("NTLMSSP\x00\x02")) {
		t.Errorf("reply 1 buffer % x, want a bare CHALLENGE", buf)
	}
	if st := le32At(rs[2], 8); st != 0 {
		t.Errorf("reply 2 status %#x", st)
	}
	if n := le16At(rs[2], 70); n != 0 {
		t.Errorf("reply 2 buffer of %d bytes, want none", n)
	}
}

func TestSMB2ANullSessionIsFlaggedNull(t *testing.T) {
	fixSMBIDs(t)
	rs := runSMB(t, shareConfig(), discardTriggers,
		smb2NegotiateReq(0, 0x0210),
		smb2SessionSetupReq(1, 0, spnegoNegTokenInit(ntlmNegotiateMessage())),
		smb2SessionSetupReq(2, 0x0000100000000001, spnegoNegTokenResp(ntlmAuthenticateMessage("", "", "WS01", nil, nil))))
	if len(rs) != 3 {
		t.Fatalf("%d replies, want 3", len(rs))
	}
	if st, flags := le32At(rs[2], 8), le16At(rs[2], 66); st != 0 || flags != 0x0002 {
		t.Fatalf("status %#x, SessionFlags %#x; want 0 and IS_NULL", st, flags)
	}
}

func TestSMB2ASPNEGOInitWithoutAnNTLMTokenSelectsNTLM(t *testing.T) {
	fixSMBIDs(t)
	rs := runSMB(t, shareConfig(), discardTriggers,
		smb2NegotiateReq(0, 0x0210),
		smb2SessionSetupReq(1, 0, spnegoServerInit()))
	if len(rs) != 2 {
		t.Fatalf("%d replies, want 2", len(rs))
	}
	if st := le32At(rs[1], 8); st != 0xC0000016 {
		t.Errorf("status %#x", st)
	}
	if got := sessionSetupBuffer(t, rs[1]); !bytes.Equal(got, spnegoSelectNTLM()) {
		t.Errorf("buffer % x, want spnegoSelectNTLM()", got)
	}
}

func TestSMB2ACommandBeforeTheSessionIsRefused(t *testing.T) {
	rs := runSMB(t, shareConfig(), discardTriggers,
		smb2NegotiateReq(0, 0x0210),
		smb2Req(0x0003, 1, 0, 0, make([]byte, 8)))
	if len(rs) != 2 {
		t.Fatalf("%d replies, want 2", len(rs))
	}
	if st := le32At(rs[1], 8); st != 0xC0000203 {
		t.Fatalf("status %#x, want USER_SESSION_DELETED", st)
	}
}

func TestSMB2SessionIDsDiffer(t *testing.T) {
	var ids []uint64
	for i := 0; i < 2; i++ {
		rs := runSMB(t, shareConfig(), discardTriggers,
			smb2NegotiateReq(0, 0x0210),
			smb2SessionSetupReq(1, 0, spnegoNegTokenInit(ntlmNegotiateMessage())))
		if len(rs) != 2 {
			t.Fatalf("%d replies, want 2", len(rs))
		}
		ids = append(ids, le64At(rs[1], 40))
	}
	if ids[0] == 0 || ids[1] == 0 || ids[0] == ids[1] {
		t.Fatalf("session ids %#x and %#x", ids[0], ids[1])
	}
}

// chain joins requests into one compound frame, each but the last padded
// to 8 bytes with its NextCommand set.
func chain(reqs ...[]byte) []byte {
	var out []byte
	for i, r := range reqs {
		r = append([]byte(nil), r...)
		if i < len(reqs)-1 {
			for len(r)%8 != 0 {
				r = append(r, 0)
			}
			binary.LittleEndian.PutUint32(r[20:24], uint32(len(r)))
		}
		out = append(out, r...)
	}
	return out
}

func TestSMB2FrameSplitting(t *testing.T) {
	one := smb2Req(0x000d, 1, 0, 0, []byte{4, 0, 0, 0}) // ECHO
	got, ok := parseSMB2Frame(one)
	if !ok || len(got) != 1 || got[0].Command != 0x000d || got[0].MessageID != 1 || !bytes.Equal(got[0].Msg, one) {
		t.Fatalf("one command: %+v, %v", got, ok)
	}

	a := smb2Req(0x0005, 10, 7, 3, make([]byte, 57))
	b := smb2Req(0x0008, 11, 7, 3, make([]byte, 49))
	binary.LittleEndian.PutUint32(b[16:20], 0x4)
	c := smb2Req(0x0006, 12, 7, 3, make([]byte, 24))
	three := chain(a, b, c)
	got, ok = parseSMB2Frame(three)
	if !ok || len(got) != 3 {
		t.Fatalf("three commands: %d, %v", len(got), ok)
	}
	if got[0].Command != 0x0005 || got[1].Command != 0x0008 || got[2].Command != 0x0006 {
		t.Errorf("commands %d %d %d", got[0].Command, got[1].Command, got[2].Command)
	}
	if got[1].Flags != 0x4 || got[2].MessageID != 12 || got[0].TreeID != 3 || got[0].SessionID != 7 {
		t.Errorf("fields %+v", got)
	}
	if len(got[0].Msg) != 128 || len(got[1].Msg) != 120 || !bytes.Equal(got[2].Msg, c) {
		t.Errorf("message lengths %d %d %d", len(got[0].Msg), len(got[1].Msg), len(got[2].Msg))
	}

	for _, next := range []uint32{60, 65, uint32(len(three)) + 8} {
		bad := append([]byte(nil), three...)
		binary.LittleEndian.PutUint32(bad[20:24], next)
		if _, ok := parseSMB2Frame(bad); ok {
			t.Errorf("NextCommand %d accepted", next)
		}
	}

	var reqs [][]byte
	for i := 0; i < smb2MaxCompound+1; i++ {
		reqs = append(reqs, smb2Req(0x000d, uint64(i), 0, 0, []byte{4, 0, 0, 0}))
	}
	if _, ok := parseSMB2Frame(chain(reqs...)); ok {
		t.Error("17 chained commands accepted")
	}
	if got, ok := parseSMB2Frame(chain(reqs[:smb2MaxCompound]...)); !ok || len(got) != smb2MaxCompound {
		t.Errorf("16 chained commands: %d, %v", len(got), ok)
	}
	if _, ok := parseSMB2Frame(one[:63]); ok {
		t.Error("a 63-byte command accepted")
	}
	if _, ok := parseSMB2Frame(append([]byte("\xffSMB"), one[4:]...)); ok {
		t.Error("an SMB1 header accepted")
	}
}

func TestJoinSMB2ResponsesPadsAndChains(t *testing.T) {
	a := make([]byte, 73)
	b := make([]byte, 70)
	out := joinSMB2Responses([][]byte{a, b})
	if len(out) != 80+70 {
		t.Fatalf("%d bytes, want 150", len(out))
	}
	if next := le32At(out, 20); next != 80 {
		t.Errorf("first NextCommand %d, want 80", next)
	}
	if next := le32At(out, 80+20); next != 0 {
		t.Errorf("last NextCommand %d, want 0", next)
	}
}

func TestSMBConfigShareName(t *testing.T) {
	prev := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(prev)
	for share, want := range map[string]string{
		"Finance": "Finance", "a": "a", "HR_2024-q1": "HR_2024-q1",
		strings.Repeat("a", 32): strings.Repeat("a", 32), strings.Repeat("a", 33): "",
		"_x": "", "C$": "", "IPC$": "", "a b": "", "a/b": "", "": "", "Ünï": "",
	} {
		if got := parseSMBConfig(map[string]interface{}{"share": share}).Share; got != want {
			t.Errorf("share %q → %q, want %q", share, got, want)
		}
	}
	if got := parseSMBConfig(map[string]interface{}{"share": 5}).Share; got != "" {
		t.Errorf("a non-string share → %q", got)
	}
	cfg := parseSMBConfig(map[string]interface{}{"share": "Finance", "files": []interface{}{
		map[string]interface{}{"name": "notes.txt", "text": "x"},
	}})
	if cfg.FS == nil || cfg.FS.Len() != 1 {
		t.Errorf("files not parsed: %+v", cfg.FS)
	}
}

// smb2Commands splits a reply frame into its chained responses.
func smb2Commands(t *testing.T, frame []byte) [][]byte {
	t.Helper()
	reqs, ok := parseSMB2Frame(frame)
	if !ok {
		t.Fatalf("a reply frame that does not split: % x", frame)
	}
	out := make([][]byte, len(reqs))
	for i, r := range reqs {
		out[i] = r.Msg
	}
	return out
}

// guestSession is NEGOTIATE and both SESSION_SETUPs, with fixSMBIDs.
func guestSession(auth []byte) [][]byte {
	return [][]byte{
		smb2NegotiateReq(0, 0x0210),
		smb2SessionSetupReq(1, 0, spnegoNegTokenInit(ntlmNegotiateMessage())),
		smb2SessionSetupReq(2, 0x0000100000000001, spnegoNegTokenResp(auth)),
	}
}

// One connection reports at most three credentials; the rest are answered
// as before, counted, and the count is in the connection's summary line.
func TestSMB2CredentialReportsAreCappedPerConnection(t *testing.T) {
	fixSMBIDs(t)
	logs := captureLogSafe(t)
	frames := [][]byte{smb2NegotiateReq(0, 0x0210)}
	for i := uint64(0); i < 10; i++ {
		frames = append(frames,
			smb2SessionSetupReq(1+2*i, 0, spnegoNegTokenInit(ntlmNegotiateMessage())),
			smb2SessionSetupReq(2+2*i, 0x0000100000000001, spnegoNegTokenResp(ntlmv2Authenticate())))
	}
	var triggers triggerLog
	rs := runSMB(t, shareConfig(), triggers.report, frames...)
	if len(rs) != 21 {
		t.Fatalf("%d replies, want 21", len(rs))
	}
	for i := 2; i < 21; i += 2 {
		if st := le32At(rs[i], 8); st != 0 {
			t.Errorf("AUTHENTICATE %d answered %#x", i/2, st)
		}
	}
	if n := countEvents(triggers.all(), "ntlm_credentials"); n != 3 {
		t.Errorf("%d ntlm_credentials reports, want 3", n)
	}
	if line := logs.line("commands: "); !strings.HasSuffix(line, "; credentials not reported: 7") {
		t.Errorf("summary %q", line)
	}

	// Sixteen AUTHENTICATEs in one compound frame: three reports.
	var chained [][]byte
	for i := uint64(0); i < smb2MaxCompound; i++ {
		chained = append(chained, smb2SessionSetupReq(3+i, 0x0000100000000001, spnegoNegTokenResp(ntlmv2Authenticate())))
	}
	triggers = triggerLog{}
	rs = runSMB(t, shareConfig(), triggers.report, append(guestSession(ntlmv2Authenticate()), chain(chained...))...)
	if len(rs) != 4 || len(smb2Commands(t, rs[3])) != smb2MaxCompound {
		t.Fatalf("%d replies", len(rs))
	}
	if n := countEvents(triggers.all(), "ntlm_credentials"); n != 3 {
		t.Errorf("compound: %d ntlm_credentials reports, want 3", n)
	}
}

// Names are reported cleaned and capped, and the connection keeps the
// cleaned ones for its later reports; the cracking line is built from the
// names as sent, and left out when one of them is over 256 bytes.
func TestSMB2ReportedNamesAreCleanedAndCapped(t *testing.T) {
	fixSMBIDs(t)
	long := strings.Repeat("u", 20000)
	for _, c := range []struct {
		name               string
		auth               []byte
		user, domain, host string
		line               bool
	}{
		{"a 20 000-byte user name", ntlmAuthenticateMessage("CORP", long, "WS01", make([]byte, 24), make([]byte, 60)),
			strings.Repeat("u", maxReportName), "CORP", "WS01", false},
		{"U+202E in the domain", ntlmAuthenticateMessage("C‮ORP", "alice", "WS\x1b01", make([]byte, 24), make([]byte, 60)),
			"alice", "C?ORP", "WS?01", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var triggers triggerLog
			var in []byte
			frames := guestSession(c.auth)
			for _, f := range frames[1:] {
				in = append(in, netbiosFrame(f)...)
			}
			conn := newScriptConn(in)
			sc := newSMB2Conn(newSMBTransport(conn), "tok", Resolve(map[string]interface{}{"agent_hostname": "h"}, "smb"), shareConfig(), triggers.report)
			serveSMB2(sc, frames[0])
			all := triggers.all()
			if len(all) != 1 {
				t.Fatalf("%d reports", len(all))
			}
			d := all[0].Detail
			if d["username"] != c.user || d["domain"] != c.domain || d["host"] != c.host {
				t.Errorf("reported %q %q %q, want %q %q %q", d["username"], d["domain"], d["host"], c.user, c.domain, c.host)
			}
			if sc.user != c.user || sc.domain != c.domain {
				t.Errorf("the connection keeps %q %q", sc.user, sc.domain)
			}
			line, ok := d["hashcat"].(string)
			if ok != c.line {
				t.Fatalf("hashcat %q, want one: %v", line, c.line)
			}
			if ok && !strings.HasPrefix(line, "alice::C‮ORP:") {
				t.Errorf("hashcat %q is not built from the names as sent", line)
			}
		})
	}
}

// The Related flag of a request is echoed in its response.
func TestSMB2CompoundResponsesEchoTheRelatedFlag(t *testing.T) {
	fixSMBIDs(t)
	a := smb2Req(0x0003, 3, 0x0000100000000001, 0, make([]byte, 8))
	b := smb2Req(0x0003, 4, 0x0000100000000001, 0, make([]byte, 8))
	binary.LittleEndian.PutUint32(b[16:20], smb2FlagsRelated)
	rs := runSMB(t, shareConfig(), discardTriggers, append(guestSession(ntlmv2Authenticate()), chain(a, b))...)
	if len(rs) != 4 {
		t.Fatalf("%d replies", len(rs))
	}
	cmds := smb2Commands(t, rs[3])
	if len(cmds) != 2 {
		t.Fatalf("%d responses in the compound reply", len(cmds))
	}
	if f0, f1 := le32At(cmds[0], 16), le32At(cmds[1], 16); f0 != 0x1 || f1 != 0x5 {
		t.Errorf("flags %#x %#x, want 0x1 0x5", f0, f1)
	}
	if next := le32At(rs[3], 20); next == 0 || next%8 != 0 {
		t.Errorf("first NextCommand %d", next)
	}
}

// A connection is served smb2MaxRequests commands, then closed.
func TestSMB2StopsAfterMaxRequests(t *testing.T) {
	frames := [][]byte{smb2NegotiateReq(0, 0x0210)}
	echo := smb2Req(0x000d, 1, 0, 0, []byte{4, 0, 0, 0})
	for sent := 1; sent <= smb2MaxRequests+16; sent += smb2MaxCompound {
		var batch [][]byte
		for i := 0; i < smb2MaxCompound; i++ {
			batch = append(batch, echo)
		}
		frames = append(frames, chain(batch...))
	}
	rs := runSMB(t, smbConfig{}, discardTriggers, frames...)
	answered := 0
	for _, r := range rs {
		answered += len(smb2Commands(t, r))
	}
	if answered != smb2MaxRequests {
		t.Fatalf("%d commands answered, want %d", answered, smb2MaxRequests)
	}
	if len(rs) >= len(frames) {
		t.Errorf("every one of %d frames got a reply", len(frames))
	}
}

// DialectCount 0 is refused with STATUS_INVALID_PARAMETER and negotiation
// stays open.
func TestSMB2NegotiateWithNoDialects(t *testing.T) {
	rs := runSMB(t, smbConfig{}, discardTriggers, smb2NegotiateReq(0), smb2NegotiateReq(1, 0x0210))
	if len(rs) != 2 {
		t.Fatalf("%d replies, want 2", len(rs))
	}
	if st := le32At(rs[0], 8); st != 0xC000000D {
		t.Errorf("status %#x, want INVALID_PARAMETER", st)
	}
	if st, d := le32At(rs[1], 8), le16At(rs[1], 68); st != 0 || d != 0x0210 {
		t.Errorf("then %#x, dialect %#x", st, d)
	}
}

// The per-message idle is smbIdle with a share and smbIdleNoShare without,
// on SMB2 and on SMB1, NetBIOS-framed and raw.
func TestSMBIdleDependsOnTheShare(t *testing.T) {
	savedIdle, savedNoShare := smbIdle, smbIdleNoShare
	smbIdle, smbIdleNoShare = 3*time.Second, 100*time.Millisecond
	t.Cleanup(func() { smbIdle, smbIdleNoShare = savedIdle, savedNoShare })
	quiet := captureLogSafe(t)
	_ = quiet

	ext := smb1NegotiateRequest(smb1Flags2Unicode | smb1Flags2Status32 | smb1Flags2ExtSecurity | smb1Flags2LongNames)
	protocols := map[string][2][]byte{
		"SMB2": {smb2NegotiateReq(0, 0x0210), smb2SessionSetupReq(1, 0, spnegoNegTokenInit(ntlmNegotiateMessage()))},
		"SMB1": {ext, smb1SessionSetupExtended(spnegoNegTokenInit(ntlmNegotiateMessage()))},
	}
	for proto, msgs := range protocols {
		for _, raw := range []bool{false, true} {
			for _, share := range []bool{false, true} {
				name := proto + map[bool]string{false: " NetBIOS", true: " raw"}[raw] + map[bool]string{false: " without a share", true: " with a share"}[share]
				t.Run(name, func(t *testing.T) {
					cfg := smbConfig{}
					if share {
						cfg = shareConfig()
					}
					client, server := net.Pipe()
					defer client.Close()
					done := make(chan struct{})
					go func() {
						defer close(done)
						handleSMBConn(server, "tok", Resolve(nil, "smb"), cfg, discardTriggers)
					}()
					send := func(m []byte) error {
						if !raw {
							m = netbiosFrame(m)
						}
						_ = client.SetWriteDeadline(time.Now().Add(time.Second))
						_, err := client.Write(m)
						return err
					}
					recv := func() error {
						_ = client.SetReadDeadline(time.Now().Add(time.Second))
						_, err := client.Read(make([]byte, 64<<10))
						return err
					}
					if err := send(msgs[0]); err != nil {
						t.Fatal(err)
					}
					if err := recv(); err != nil {
						t.Fatalf("no reply to the first message: %v", err)
					}
					time.Sleep(400 * time.Millisecond)
					err := send(msgs[1])
					if err == nil {
						err = recv()
					}
					if share && err != nil {
						t.Errorf("with a share the second message, 400 ms later, was not answered: %v", err)
					}
					if !share && err == nil {
						t.Error("without a share the second message, 400 ms later, was answered")
					}
					client.Close()
					<-done
				})
			}
		}
	}
}
