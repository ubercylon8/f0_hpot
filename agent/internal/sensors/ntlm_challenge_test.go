package sensors

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// The server challenge is issued with the CHALLENGE message and must be
// carried to the AUTHENTICATE a round trip later. Every capture path used to
// discard it (`chalMsg, _, err := BuildChallenge(...)`), leaving a hashcat
// line with an all-zero challenge that cannot be cracked or correlated.
func TestBuildChallengeReturnsUsableChallenge(t *testing.T) {
	id := Resolve(map[string]interface{}{"agent_hostname": "testhost"}, "smb")
	msg, chal, err := BuildChallenge(id)
	if err != nil {
		t.Fatal(err)
	}
	if chal == ([8]byte{}) {
		t.Fatal("BuildChallenge returned a zero challenge")
	}
	// The challenge the caller keeps must be the one actually on the wire,
	// or the captured hash is scored against the wrong value.
	if !bytes.Contains(msg, chal[:]) {
		t.Fatal("challenge message does not carry the returned challenge")
	}

	second := func() [8]byte {
		_, c, err := BuildChallenge(id)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}()
	if chal == second {
		t.Fatal("challenge is not random across connections")
	}
}

func TestHashcatLineCarriesTheServerChallenge(t *testing.T) {
	id := Resolve(map[string]interface{}{"agent_hostname": "testhost"}, "smb")
	_, chal, err := BuildChallenge(id)
	if err != nil {
		t.Fatal(err)
	}
	auth := &ntlmAuth{
		Username:     "svc_backup",
		Domain:       "CORP",
		NtlmResponse: bytes.Repeat([]byte{0xab}, 16+28),
	}

	// Regression: without threading, the line carries 16 zeros.
	zeroed := HashcatLine(auth)
	if !strings.Contains(zeroed, "0000000000000000") {
		t.Fatal("expected an unset challenge to render as zeros (test premise)")
	}

	auth.Challenge = chal
	line := HashcatLine(auth)
	if strings.Contains(line, "0000000000000000") {
		t.Fatalf("hashcat line still carries a zero challenge: %s", line)
	}
	if !strings.Contains(line, hexLower(chal[:])) {
		t.Fatalf("hashcat line does not carry the server challenge: %s", line)
	}
	// The user field is the bare user name: hashcat computes the NTLMv2
	// key over UPPER(user) + domain, so "CORP\svc_backup" never cracks.
	if !strings.HasPrefix(line, `svc_backup::CORP:`) {
		t.Fatalf("unexpected hashcat line shape: %s", line)
	}
}

// The MS-NLMP example values (MS-NLMP 4.2.1): user "User", domain "Domain",
// password "Password", server challenge 0123456789abcdef, client challenge
// aa..aa, time zero, server name "Server".
var (
	nlmpServerChallenge = [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	// NTOWFv1("Password"), from the NTLMv1 example (MS-NLMP 4.2.2).
	nlmpNTOWFv1 = []byte{0xa4, 0xf4, 0x9c, 0x40, 0x65, 0x10, 0xbd, 0xca,
		0xb6, 0x82, 0x4e, 0xe7, 0xc3, 0x0f, 0xd8, 0x52}
	// The NTLMv1 and LMv1 responses of the same example.
	nlmpNTv1 = []byte{0x67, 0xc4, 0x30, 0x11, 0xf3, 0x02, 0x98, 0xa2, 0xad, 0x35, 0xec, 0xe6,
		0x4f, 0x16, 0x33, 0x1c, 0x44, 0xbd, 0xbe, 0xd9, 0x27, 0x84, 0x1f, 0x94}
	nlmpLMv1 = []byte{0x98, 0xde, 0xf7, 0xb8, 0x7f, 0x88, 0xaa, 0x5d, 0xaf, 0xe2, 0xdf, 0x77,
		0x96, 0x88, 0xa1, 0x72, 0xde, 0xf1, 0x1c, 0x7d, 0x5c, 0xcd, 0xef, 0x13}
	// NTProofStr of the NTLMv2 example (MS-NLMP 4.2.4).
	nlmpNTProofStr = []byte{0x68, 0xcd, 0x0a, 0xb8, 0x51, 0xe5, 0x1c, 0x96,
		0xaa, 0xbc, 0x92, 0x7b, 0xeb, 0xef, 0x6a, 0x1c}
)

// nlmpNTLMv2Temp is the "temp" of the NTLMv2 example (MS-NLMP 4.2.4):
// the part of the NT response after NTProofStr.
func nlmpNTLMv2Temp() []byte {
	temp := []byte{0x01, 0x01, 0, 0, 0, 0, 0, 0} // versions, reserved
	temp = append(temp, make([]byte, 8)...)      // time
	temp = append(temp, bytes.Repeat([]byte{0xaa}, 8)...)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, avPair(2, "Domain")...) // MsvAvNbDomainName
	temp = append(temp, avPair(1, "Server")...) // MsvAvNbComputerName
	temp = append(temp, avPair(avEOL, "")...)
	return append(temp, 0, 0, 0, 0)
}

func parsedAuthenticate(t *testing.T, lm, nt []byte) *ntlmAuth {
	t.Helper()
	auth, err := ParseAuthenticate(ntlmAuthenticateMessage("Domain", "User", "COMPUTER", lm, nt))
	if err != nil {
		t.Fatal(err)
	}
	auth.Challenge = nlmpServerChallenge
	return auth
}

// hashcat mode 5500 (NetNTLMv1) reads user::domain:LM:NT:challenge. The
// line used to put the challenge third, which hashcat refuses as a token
// length error, so every NTLMv1 capture was unusable.
func TestHashcatLineNTLMv1IsMode5500(t *testing.T) {
	line := HashcatLine(parsedAuthenticate(t, nlmpLMv1, nlmpNTv1))
	want := "User::Domain:" + hexLower(nlmpLMv1) + ":" + hexLower(nlmpNTv1) + ":" + hexLower(nlmpServerChallenge[:])
	if line != want {
		t.Fatalf("got  %s\nwant %s", line, want)
	}
}

// hashcat mode 5600 (NetNTLMv2) reads user::domain:challenge:NTProofStr:rest
// and recomputes NTProofStr from the user and domain fields, as this test
// does from the published NTOWFv1.
func TestHashcatLineNTLMv2IsMode5600(t *testing.T) {
	temp := nlmpNTLMv2Temp()
	nt := append(append([]byte(nil), nlmpNTProofStr...), temp...)
	line := HashcatLine(parsedAuthenticate(t, make([]byte, 24), nt))
	want := "User::Domain:" + hexLower(nlmpServerChallenge[:]) + ":" + hexLower(nlmpNTProofStr) + ":" + hexLower(temp)
	if line != want {
		t.Fatalf("got  %s\nwant %s", line, want)
	}

	fields := strings.Split(line, ":")
	if len(fields) != 6 || fields[1] != "" {
		t.Fatalf("line has %d fields: %s", len(fields), line)
	}
	user, domain := fields[0], fields[2]
	chal, _ := hex.DecodeString(fields[3])
	blob, _ := hex.DecodeString(fields[5])
	key := hmac.New(md5.New, nlmpNTOWFv1)
	key.Write(utf16Encode(strings.ToUpper(user) + domain))
	proof := hmac.New(md5.New, key.Sum(nil))
	proof.Write(chal)
	proof.Write(blob)
	if got := hex.EncodeToString(proof.Sum(nil)); got != fields[4] {
		t.Fatalf("NTProofStr recomputed from the line's fields is %s, the line says %s", got, fields[4])
	}
}

// The SMB1 legacy setup (no extended security) wrote its own line in the
// same wrong NTLMv1 order; it now goes through HashcatLine.
func TestSMB1LegacyLineIsMode5500(t *testing.T) {
	legacy := smb1NegotiateRequest(smb1Flags2LongNames)
	conn := newScriptConn(concat(netbiosFrame(legacy), netbiosFrame(smb1SessionSetupLegacy())))
	var triggers triggerLog
	handleSMBConn(conn, "tok", Resolve(map[string]interface{}{"agent_hostname": "h"}, "smb"), smbConfig{}, triggers.report)

	out := conn.Written()
	if len(out) < 4 {
		t.Fatal("no negotiate response")
	}
	n := int(out[1])<<16 | int(out[2])<<8 | int(out[3])
	if 4+n > len(out) || n < 77 {
		t.Fatalf("negotiate response frame of %d bytes", n)
	}
	// The raw challenge begins the data, after 32 header bytes, WordCount,
	// 34 parameter bytes and ByteCount.
	chal := out[4+69 : 4+77]

	var line string
	for _, tr := range triggers.all() {
		if tr.Detail["event"] == "legacy_credentials" {
			line, _ = tr.Detail["hashcat"].(string)
		}
	}
	// Only the response fields are checked: NTLMv1 does not hash the user
	// name, and the legacy parser's account name is a separate matter.
	want := ":" + hexLower([]byte(strings.Repeat("a", 24))) + ":" +
		hexLower([]byte(strings.Repeat("u", 24))) + ":" + hexLower(chal)
	if strings.Count(line, ":") != 5 || !strings.HasSuffix(line, want) {
		t.Fatalf("got  %s\nwant user::domain%s", line, want)
	}
}

// indexOf compared eight bytes whatever the needle's length, so the six-byte
// "mstsha" never matched and no RDP cookie was ever reported.
func TestIndexOfFindsANeedleShorterThanEightBytes(t *testing.T) {
	if got := indexOf([]byte("Cookie: mstshash=alice"), []byte("mstsha")); got != 8 {
		t.Fatalf("got %d, want 8", got)
	}
	if got := indexOf([]byte("abc"), []byte("abcd")); got != -1 {
		t.Fatalf("got %d, want -1", got)
	}
	if got := indexOf(nil, ntlmMagic); got != -1 {
		t.Fatalf("got %d, want -1", got)
	}
}

func challengeFlagsAndTarget(t *testing.T, cfg map[string]interface{}) (uint32, string) {
	t.Helper()
	msg, _, err := BuildChallenge(Resolve(cfg, "smb"))
	if err != nil {
		t.Fatal(err)
	}
	flags := binary.LittleEndian.Uint32(msg[20:24])
	tnLen := int(binary.LittleEndian.Uint16(msg[12:14]))
	tnOff := int(binary.LittleEndian.Uint32(msg[16:20]))
	if tnOff+tnLen > len(msg) {
		t.Fatalf("TargetName runs past the message")
	}
	return flags, utf16ToString(msg[tnOff : tnOff+tnLen])
}

// A client ignores TargetInfo unless TARGET_INFO is set, and Samba then
// refuses to compute NTLMv2; Samba requires EXTENDED_SESSIONSECURITY with
// NTLMv2; Windows requires 128-bit by default.
func TestChallengeFlagsAreTheOnesClientsRequire(t *testing.T) {
	for _, c := range []struct {
		name       string
		cfg        map[string]interface{}
		wantFlags  uint32
		wantTarget string
	}{
		{"workgroup", map[string]interface{}{"agent_hostname": "h"}, 0xA28A8205, "H"},
		{"domain", map[string]interface{}{"agent_hostname": "h", "domain": "CONTOSO"}, 0xA2898205, "CONTOSO"},
		{"samba", map[string]interface{}{"agent_hostname": "h", "persona": "samba-ubuntu-2204"}, 0xA08A8205, "H"},
	} {
		t.Run(c.name, func(t *testing.T) {
			flags, target := challengeFlagsAndTarget(t, c.cfg)
			if flags != c.wantFlags {
				t.Errorf("flags = 0x%08X, want 0x%08X", flags, c.wantFlags)
			}
			if target != c.wantTarget {
				t.Errorf("TargetName = %q, want %q", target, c.wantTarget)
			}
			if flags&(ntlmNegotiateSign|ntlmNegotiateSeal|ntlmNegotiateKeyExch) != 0 {
				t.Errorf("flags 0x%08X advertise sign, seal or key exchange", flags)
			}
		})
	}
}

// The version block shipped as hand-written bytes {10,0,7,183,...}, which
// decodes to build 46855 — no such Windows build exists. The comment above
// it claimed 18362. Round-tripping the encoder retires that class of bug.
func TestVersionEncodingRoundTrips(t *testing.T) {
	for _, p := range Personas() {
		if !p.HasVersion {
			continue
		}
		maj, min, build, ok := decodeVersion(encodeVersion(p.VerMajor, p.VerMinor, p.VerBuild))
		if !ok {
			t.Fatalf("persona %s: version block did not decode", p.ID)
		}
		if maj != p.VerMajor || min != p.VerMinor || build != p.VerBuild {
			t.Errorf("persona %s: round-trip gave %d.%d.%d, want %d.%d.%d",
				p.ID, maj, min, build, p.VerMajor, p.VerMinor, p.VerBuild)
		}
	}
}

// The old encoding is what this test would have caught.
func TestVersionEncodingRejectsTheOldBytes(t *testing.T) {
	_, _, build, ok := decodeVersion([]byte{10, 0, 7, 183, 0, 0, 0, 15})
	if !ok {
		t.Fatal("decodeVersion could not read a well-formed block")
	}
	if build == 17763 {
		t.Fatal("the old bytes decode to 17763, so this test proves nothing")
	}
	t.Logf("the shipped bytes decoded to build %d, which is not a real release", build)
}

func TestChallengeCarriesPersonaVersionOnlyWhenItHasOne(t *testing.T) {
	win := Resolve(map[string]interface{}{"persona": "windows-server-2019", "agent_hostname": "h"}, "smb")
	msg, _, err := BuildChallenge(win)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(msg, encodeVersion(10, 0, 17763)) {
		t.Error("Windows persona did not emit its version block")
	}

	samba := Resolve(map[string]interface{}{"persona": "samba-ubuntu-2204", "agent_hostname": "h"}, "smb")
	msg, _, err = BuildChallenge(samba)
	if err != nil {
		t.Fatal(err)
	}
	// NEGOTIATE_VERSION is bit 0x02000000 of the flags field at offset 20.
	flags := uint32(msg[20]) | uint32(msg[21])<<8 | uint32(msg[22])<<16 | uint32(msg[23])<<24
	if flags&0x02000000 != 0 {
		t.Error("Samba persona set NEGOTIATE_VERSION; real Samba does not")
	}
}

// A payload offset of 56 is right only while a version block is emitted. The
// Samba persona emits none, so its payload begins at 48. Get this wrong and
// the message is still well-formed — every length field agrees — but it
// points the client at the wrong bytes, which no other test here notices.
func TestChallengePayloadOffsetsFollowTheVersionBlock(t *testing.T) {
	for _, p := range Personas() {
		t.Run(p.ID, func(t *testing.T) {
			id := Resolve(map[string]interface{}{
				"persona": p.ID, "agent_hostname": "fs-win-02", "domain": "CORP",
			}, "smb")
			msg, _, err := BuildChallenge(id)
			if err != nil {
				t.Fatal(err)
			}
			// signature 8 + type 4 + TargetName fields 8 + flags 4 +
			// challenge 8 + reserved 8 + TargetInfo fields 8 = 48.
			wantFixed := 48
			if p.HasVersion {
				wantFixed = 56
			}
			if len(msg) < wantFixed {
				t.Fatalf("message is %d bytes, shorter than its own fixed part (%d)", len(msg), wantFixed)
			}
			u16 := func(off int) int { return int(msg[off]) | int(msg[off+1])<<8 }
			u32 := func(off int) int {
				return int(msg[off]) | int(msg[off+1])<<8 |
					int(msg[off+2])<<16 | int(msg[off+3])<<24
			}
			tnLen, tnMax, tnOff := u16(12), u16(14), u32(16)
			tiLen, tiMax, tiOff := u16(40), u16(42), u32(44)

			if tnLen != tnMax || tiLen != tiMax {
				t.Errorf("len/maxlen disagree: TargetName %d/%d, TargetInfo %d/%d",
					tnLen, tnMax, tiLen, tiMax)
			}
			if tnOff != wantFixed {
				t.Errorf("TargetName offset = %d, want %d (persona HasVersion=%v)",
					tnOff, wantFixed, p.HasVersion)
			}
			if tiOff != wantFixed+tnLen {
				t.Errorf("TargetInfo offset = %d, want %d", tiOff, wantFixed+tnLen)
			}
			if len(msg) != wantFixed+tnLen+tiLen {
				t.Fatalf("message is %d bytes, want %d — a trailing or missing version block",
					len(msg), wantFixed+tnLen+tiLen)
			}
			if tnOff+tnLen > len(msg) || tiOff+tiLen > len(msg) {
				t.Fatalf("payload fields point past the end of a %d-byte message", len(msg))
			}
			if got := utf16ToString(msg[tnOff : tnOff+tnLen]); got != id.NBDomain {
				t.Errorf("TargetName offset points at %q, want the NetBIOS domain %q", got, id.NBDomain)
			}
			ti := msg[tiOff : tiOff+tiLen]
			if !bytes.Equal(ti, buildTargetInfo(id, targetInfoTime(t, ti))) {
				t.Error("TargetInfo offset does not point at the AV pair list")
			}
			if p.HasVersion && !bytes.Equal(msg[48:56], encodeVersion(p.VerMajor, p.VerMinor, p.VerBuild)) {
				t.Error("the 8 bytes before the payload are not this persona's version block")
			}
		})
	}
}

// The weak-crypto flags are deliberate: they make clients fall back to
// crackable NTLMv1/v2 responses, which is the sensor's purpose.
func TestChallengePreservesTheDeliberatelyWeakFlags(t *testing.T) {
	id := Resolve(map[string]interface{}{"agent_hostname": "h"}, "smb")
	msg, _, err := BuildChallenge(id)
	if err != nil {
		t.Fatal(err)
	}
	flags := uint32(msg[20]) | uint32(msg[21])<<8 | uint32(msg[22])<<16 | uint32(msg[23])<<24
	const wantBase = ntlmNegotiateUnicode | ntlmNegotiateNTLM | ntlmNegotiateAlwaysSign
	if flags&wantBase != wantBase {
		t.Errorf("base flags = 0x%08X, want 0x%08X set", flags, wantBase)
	}
	if flags&ntlmNegotiateSign != 0 || flags&ntlmNegotiateSeal != 0 || flags&ntlmNegotiateKeyExch != 0 {
		t.Error("challenge advertised sign/seal/key-exchange; clients would stop sending crackable responses")
	}
}

func TestTargetInfoNamesDifferForDomainAndComputer(t *testing.T) {
	id := Resolve(map[string]interface{}{"agent_hostname": "fs-win-02", "domain": "CORP"}, "smb")
	ti := buildTargetInfo(id, time.Now())
	if !bytes.Contains(ti, utf16Encode("CORP")) {
		t.Error("target info is missing the NetBIOS domain")
	}
	if !bytes.Contains(ti, utf16Encode("FS-WIN-02")) {
		t.Error("target info is missing the NetBIOS computer name")
	}
}

// avPairs decodes a TargetInfo list into its ids, in order, and values: as
// UTF-16 text in values, as they are in raw.
func avPairs(t *testing.T, ti []byte) (ids []uint16, values map[uint16]string, raw map[uint16][]byte) {
	t.Helper()
	values = map[uint16]string{}
	raw = map[uint16][]byte{}
	for len(ti) >= 4 {
		id := binary.LittleEndian.Uint16(ti[0:2])
		n := int(binary.LittleEndian.Uint16(ti[2:4]))
		if 4+n > len(ti) {
			t.Fatalf("AV pair %d of %d bytes runs past the list", id, n)
		}
		ids = append(ids, id)
		values[id] = utf16ToString(ti[4 : 4+n])
		raw[id] = ti[4 : 4+n]
		ti = ti[4+n:]
		if id == avEOL {
			break
		}
	}
	if len(ti) != 0 {
		t.Fatalf("%d bytes after the EOL pair", len(ti))
	}
	return ids, values, raw
}

// targetInfoTime is the MsvAvTimestamp of a TargetInfo list.
func targetInfoTime(t *testing.T, ti []byte) time.Time {
	t.Helper()
	_, _, raw := avPairs(t, ti)
	ts, ok := raw[avTimestamp]
	if !ok || len(ts) != 8 {
		t.Fatalf("no 8-byte timestamp pair: % x", ts)
	}
	const filetimeUnixOffsetTicks = 116444736000000000
	return time.Unix(0, int64(binary.LittleEndian.Uint64(ts)-filetimeUnixOffsetTicks)*100)
}

func challengeTargetInfo(t *testing.T, id Identity) []byte {
	t.Helper()
	msg, _, err := BuildChallenge(id)
	if err != nil {
		t.Fatal(err)
	}
	n := int(binary.LittleEndian.Uint16(msg[40:42]))
	off := int(binary.LittleEndian.Uint32(msg[44:48]))
	if off+n > len(msg) {
		t.Fatal("TargetInfo runs past the message")
	}
	return msg[off : off+n]
}

// The ids were wrong (MS-NLMP 2.2.2.1): the NetBIOS domain went out as 1,
// which is the computer name, the computer as 3, the DNS computer name, and
// the DNS host name as 6, which is MsvAvFlags and holds four bytes.
//
// A machine in a workgroup answers as a standalone Windows server does: its
// own computer name as the NetBIOS domain and its DNS computer name as the
// DNS domain. Every list carries the current time (pair 7) before the end.
func TestTargetInfoSendsTheRightAVPairIDs(t *testing.T) {
	wantIDs := []uint16{avNbDomainName, avNbComputerName, avDnsDomainName, avDnsComputerName, avTimestamp, avEOL}
	for _, c := range []struct {
		name    string
		cfg     map[string]interface{}
		nbDom   string
		dnsDom  string
		dnsHost string
	}{
		{"domain", map[string]interface{}{"agent_hostname": "fs-win-02", "domain": "CORP"},
			"CORP", "corp.local", "fs-win-02.corp.local"},
		{"workgroup", map[string]interface{}{"agent_hostname": "fs-win-02"},
			"FS-WIN-02", "fs-win-02", "fs-win-02"},
	} {
		t.Run(c.name, func(t *testing.T) {
			id := Resolve(c.cfg, "smb")
			ti := challengeTargetInfo(t, id)
			ids, values, raw := avPairs(t, ti)
			if !equalIDs(ids, wantIDs) {
				t.Fatalf("ids %v, want %v", ids, wantIDs)
			}
			want := map[uint16]string{
				avNbDomainName: c.nbDom, avNbComputerName: "FS-WIN-02",
				avDnsDomainName: c.dnsDom, avDnsComputerName: c.dnsHost, avEOL: "",
			}
			for k, v := range want {
				if values[k] != v {
					t.Errorf("AV pair %d = %q, want %q", k, values[k], v)
				}
			}
			if len(raw[avTimestamp]) != 8 {
				t.Fatalf("timestamp of %d bytes", len(raw[avTimestamp]))
			}
			if d := time.Since(targetInfoTime(t, ti)); d < -time.Minute || d > time.Minute {
				t.Errorf("timestamp %s from now", d)
			}
		})
	}
	if avNbComputerName != 1 || avNbDomainName != 2 || avDnsComputerName != 3 || avDnsDomainName != 4 || avTimestamp != 7 {
		t.Fatal("the AV pair id constants do not follow MS-NLMP")
	}
}

func equalIDs(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// An AUTHENTICATE whose last field is empty puts its offset exactly at the
// end of the message. That is valid, and the event was being dropped.
func TestParseAuthenticateAcceptsAnEmptyFieldAtTheEnd(t *testing.T) {
	msg := ntlmAuthenticateMessage("Domain", "User", "", nlmpLMv1, nlmpNTv1)
	if off := int(binary.LittleEndian.Uint32(msg[48:52])); off != len(msg) {
		t.Fatalf("premise: the host offset is %d, not the message length %d", off, len(msg))
	}
	auth, err := ParseAuthenticate(msg)
	if err != nil {
		t.Fatal(err)
	}
	if auth.Username != "User" || auth.Domain != "Domain" || auth.Host != "" {
		t.Fatalf("parsed %q %q %q", auth.Username, auth.Domain, auth.Host)
	}
}

// HashcatLine gives a line only for responses hashcat can use, and only for
// names that cannot corrupt the line's colon-separated fields.
func TestHashcatLineIsEmptyUnlessTheResponsesAreAHash(t *testing.T) {
	v2 := append(append([]byte(nil), nlmpNTProofStr...), nlmpNTLMv2Temp()...)
	for _, c := range []struct {
		name         string
		user, domain string
		lm, nt       []byte
		wantLine     bool
	}{
		{"ntlmv1", "User", "Domain", nlmpLMv1, nlmpNTv1, true},
		{"ntlmv2", "User", "Domain", make([]byte, 24), v2, true},
		{"ntlmv2 at its minimum", "User", "Domain", nil, make([]byte, 16+28), true},
		{"ntlmv2 one byte short", "User", "Domain", nil, make([]byte, 16+27), false},
		{"ntlmv1 without an LM response", "User", "Domain", nil, nlmpNTv1, false},
		{"anonymous", "", "", nil, nil, false},
		{"anonymous with a one-byte LM", "", "", []byte{0}, nil, false},
		{"no responses", "User", "Domain", nil, nil, false},
		{"colon and newline in the user", "a:b\nevil::D:00:11:22", "Domain", nlmpLMv1, nlmpNTv1, false},
		{"colon in the domain", "User", "D:x", nlmpLMv1, nlmpNTv1, false},
		{"control character in the user", "User\x01", "Domain", nlmpLMv1, nlmpNTv1, false},
		{"DEL in the domain", "User", "Dom\x7fain", nil, v2, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			auth, err := ParseAuthenticate(ntlmAuthenticateMessage(c.domain, c.user, "WS", c.lm, c.nt))
			if err != nil {
				t.Fatal(err)
			}
			auth.Challenge = nlmpServerChallenge
			if line := HashcatLine(auth); (line != "") != c.wantLine {
				t.Fatalf("line %q, want one: %v", line, c.wantLine)
			}
		})
	}
}

// A name of odd UTF-16 length decodes to nothing; a line keyed on it would
// carry the wrong user and never crack.
func TestHashcatLineIsEmptyForANameOfOddLength(t *testing.T) {
	for _, field := range []int{28, 36} { // domain, user length fields
		msg := ntlmAuthenticateMessage("Domain", "User", "WS", nlmpLMv1, nlmpNTv1)
		n := binary.LittleEndian.Uint16(msg[field : field+2])
		binary.LittleEndian.PutUint16(msg[field:field+2], n-1)
		auth, err := ParseAuthenticate(msg)
		if err != nil {
			t.Fatal(err)
		}
		auth.Challenge = nlmpServerChallenge
		if line := HashcatLine(auth); line != "" {
			t.Errorf("field at %d: got a line %q for an odd-length name", field, line)
		}
	}
}

// Without a usable line the attempt is still reported, user and domain
// included, and the report has no hashcat field at all.
func TestAnonymousAuthenticateIsReportedWithoutAHashcatField(t *testing.T) {
	id := Resolve(map[string]interface{}{"agent_hostname": "h"}, "smb")
	anon := ntlmAuthenticateMessage("", "", "WS01", nil, nil)
	ext := smb1NegotiateRequest(smb1Flags2Unicode | smb1Flags2Status32 | smb1Flags2ExtSecurity | smb1Flags2LongNames)
	smb2 := smb2NegotiateRequest()
	for name, input := range map[string][]byte{
		"smb1": concat(netbiosFrame(ext),
			netbiosFrame(smb1SessionSetupExtended(spnegoNegTokenInit(ntlmNegotiateMessage()))),
			netbiosFrame(smb1SessionSetupExtended(spnegoNegTokenResp(anon)))),
		"smb2": concat(netbiosFrame(smb2),
			netbiosFrame(smb2SessionSetupRequest(ntlmNegotiateMessage())),
			netbiosFrame(smb2SessionSetupRequest(anon))),
	} {
		t.Run(name, func(t *testing.T) {
			var triggers triggerLog
			handleSMBConn(newScriptConn(input), "tok", id, smbConfig{}, triggers.report)
			var found bool
			for _, tr := range triggers.all() {
				if tr.Detail["event"] != "ntlm_credentials" {
					continue
				}
				found = true
				if _, ok := tr.Detail["hashcat"]; ok {
					t.Errorf("report carries hashcat %q", tr.Detail["hashcat"])
				}
				if _, ok := tr.Detail["username"]; !ok {
					t.Error("report lost the username field")
				}
				if _, ok := tr.Detail["domain"]; !ok {
					t.Error("report lost the domain field")
				}
			}
			if !found {
				t.Fatal("the attempt was not reported")
			}
		})
	}
}
