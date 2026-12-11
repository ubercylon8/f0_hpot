package sensors

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

func TestSelectDialect(t *testing.T) {
	if got := selectDialectIndex(smb1NegotiateDialects("LANMAN1.0")); got != -1 {
		t.Errorf("without NT LM 0.12: %d, want -1", got)
	}
	dialects := [][]byte{
		[]byte("\x02PC NETWORK PROGRAM 1.0"), []byte("\x02LANMAN1.0"),
		[]byte("\x02Windows for Workgroups 3.1a"), []byte("\x02LM1.2X002"),
		[]byte("\x02LANMAN2.1"), []byte("\x02NT LM 0.12"),
	}
	body := []byte{0}
	body = append(body, 0, 0)
	for _, d := range dialects {
		body = append(body, d...)
		body = append(body, 0)
	}
	body[1] = byte(len(body) - 2>>8)
	body[2] = byte(len(body) - 2)
	req := append(make([]byte, 32), body...)
	idx := selectDialectIndex(req)
	if idx != 5 {
		t.Fatalf("expected 5, got %d", idx)
	}
}

// smb1LegacySetup is a Session Setup AndX request without extended security
// (MS-CIFS 2.2.4.53.1): OEM and Unicode passwords, then, after a pad byte
// when the strings are Unicode and the offset is odd, AccountName,
// PrimaryDomain, NativeOS and NativeLanMan, null-terminated.
func smb1LegacySetup(flags2 uint16, wordCount byte, oem, uni []byte, names ...string) []byte {
	msg := smb1Header(smb1CmdSessionSetup, flags2)
	msg = append(msg, wordCount)
	msg = append(msg, 0xff, 0x00, 0x00, 0x00)           // AndX: none
	msg = binary.LittleEndian.AppendUint16(msg, 0xffff) // MaxBufferSize
	msg = binary.LittleEndian.AppendUint16(msg, 2)      // MaxMpxCount
	msg = binary.LittleEndian.AppendUint16(msg, 1)      // VcNumber
	msg = binary.LittleEndian.AppendUint32(msg, 0)      // SessionKey
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(oem)))
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(uni)))
	msg = binary.LittleEndian.AppendUint32(msg, 0) // Reserved
	if wordCount == 13 {
		msg = binary.LittleEndian.AppendUint32(msg, 0x000000d4) // Capabilities
	}
	data := append(append([]byte(nil), oem...), uni...)
	unicode := flags2&smb1Flags2Unicode != 0
	if unicode && (len(msg)+2+len(data))%2 == 1 {
		data = append(data, 0) // pad to an even offset from the header
	}
	for _, n := range names {
		if unicode {
			data = append(append(data, utf16Encode(n)...), 0, 0)
		} else {
			data = append(append(data, n...), 0)
		}
	}
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(data)))
	return append(msg, data...)
}

func TestSMB1LegacySetupReadsAccountAndDomainFromTheData(t *testing.T) {
	oem := []byte(strings.Repeat("a", 24))
	uni := []byte(strings.Repeat("u", 24))
	names := []string{"alice", "WORKGROUP", "Unix", "Samba"}
	legacy := smb1NegotiateRequest(smb1Flags2LongNames)
	legacyUnicode := smb1NegotiateRequest(smb1Flags2LongNames | smb1Flags2Unicode)
	for _, c := range []struct {
		name              string
		negotiate, setup  []byte
		wantUser, wantDom string
		wantTrigger       bool
	}{
		{"OEM", legacy, smb1SessionSetupLegacy(), "alice", "WORKGROUP", true},
		{"Unicode after a pad byte", legacyUnicode,
			smb1LegacySetup(smb1Flags2LongNames|smb1Flags2Unicode, 13, oem, uni, names...), "alice", "WORKGROUP", true},
		{"Unicode without a pad byte", legacyUnicode,
			smb1LegacySetup(smb1Flags2LongNames|smb1Flags2Unicode, 13, oem, uni[:23], names...), "alice", "WORKGROUP", true},
		{"DOMAIN\\user with no PrimaryDomain", legacy,
			smb1LegacySetup(smb1Flags2LongNames, 13, oem, uni, `CORP\alice`, "", "Unix", "Samba"), "alice", "CORP", true},
		{"WordCount 12", legacy, smb1LegacySetup(smb1Flags2LongNames, 12, oem, uni, names...), "", "", false},
		{"a password past the end", legacy, func() []byte {
			m := smb1SessionSetupLegacy()
			binary.LittleEndian.PutUint16(m[49:51], uint16(len(m)))
			return m
		}(), "", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var triggers triggerLog
			conn := newScriptConn(concat(netbiosFrame(c.negotiate), netbiosFrame(c.setup)))
			handleSMBConn(conn, "tok", Resolve(map[string]interface{}{"agent_hostname": "h"}, "smb"), smbConfig{}, triggers.report)
			var got []Trigger
			for _, tr := range triggers.all() {
				if tr.Detail["event"] == "legacy_credentials" {
					got = append(got, tr)
				}
			}
			if !c.wantTrigger {
				if len(got) != 0 {
					t.Fatalf("triggers %+v, want none", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("%d legacy_credentials triggers, want 1", len(got))
			}
			if got[0].Detail["username"] != c.wantUser || got[0].Detail["domain"] != c.wantDom {
				t.Errorf("username %q domain %q, want %q %q", got[0].Detail["username"], got[0].Detail["domain"], c.wantUser, c.wantDom)
			}
		})
	}
}

func TestSMB1LegacyNamesAreBounded(t *testing.T) {
	long := strings.Repeat("x", 300)
	for _, flags2 := range []uint16{smb1Flags2LongNames, smb1Flags2LongNames | smb1Flags2Unicode} {
		m := smb1LegacySetup(flags2, 13, nil, nil, long, long)
		account, domain, ok := smb1LegacyNames(m)
		if !ok || len([]rune(account)) != 256 || len([]rune(domain)) != 256 {
			t.Errorf("flags2 %#x: %d and %d characters, ok %v", flags2, len([]rune(account)), len([]rune(domain)), ok)
		}
	}
	// No terminator: the names run to the end of the message.
	m := smb1LegacySetup(smb1Flags2LongNames, 13, nil, nil)
	m = append(m, "bob"...)
	binary.LittleEndian.PutUint16(m[59:61], 3)
	if account, domain, ok := smb1LegacyNames(m); !ok || account != "bob" || domain != "" {
		t.Errorf("unterminated: %q %q %v", account, domain, ok)
	}
	if _, _, ok := smb1LegacyNames(m[:60]); ok {
		t.Error("a message without its ByteCount accepted")
	}
}

// The legacy negotiate response (MS-CIFS 2.2.4.52.2) had a Reserved byte
// after SecurityMode that the NT LM 0.12 layout does not have, which put
// every later field one byte late, and it named dialect 5 whatever the
// client offered: smbclient gave up on it (NT_STATUS_INVALID_NETWORK_RESPONSE).
func TestSMB1LegacyNegotiateResponseHasTheNTLMLayout(t *testing.T) {
	req := smb1NegotiateDialects("NT LANMAN 1.0", "NT LM 0.12")
	binary.LittleEndian.PutUint16(req[10:12], smb1Flags2LongNames|smb1Flags2Unicode|smb1Flags2Status32)
	id := Resolve(map[string]interface{}{"agent_hostname": "fs-01"}, "smb")
	r, chal, err := buildSMB1LegacyNegotiateResponse(req, id)
	if err != nil {
		t.Fatal(err)
	}
	if r[32] != 17 {
		t.Fatalf("WordCount %d", r[32])
	}
	if got := binary.LittleEndian.Uint16(r[33:35]); got != 1 {
		t.Errorf("DialectIndex %d, want 1", got)
	}
	if r[35] != 0x03 {
		t.Errorf("SecurityMode %#x", r[35])
	}
	if got := binary.LittleEndian.Uint32(r[40:44]); got != 65535 {
		t.Errorf("MaxBufferSize %d at 40", got)
	}
	if caps := binary.LittleEndian.Uint32(r[52:56]); caps&0x80000000 != 0 || caps&0x4 == 0 {
		t.Errorf("Capabilities %#x: want CAP_UNICODE and no extended security", caps)
	}
	if r[66] != 8 {
		t.Errorf("ChallengeLength %d at 66", r[66])
	}
	bc := int(binary.LittleEndian.Uint16(r[67:69]))
	if 69+bc != len(r) || bc < 8 {
		t.Fatalf("ByteCount %d with %d bytes after it", bc, len(r)-69)
	}
	if string(r[69:77]) != string(chal[:]) {
		t.Errorf("the challenge is not at 69")
	}
	want := concat(utf16Encode("WORKGROUP"), []byte{0, 0}, utf16Encode("FS-01"), []byte{0, 0})
	if got := r[77:]; string(got) != string(want) {
		t.Errorf("names % x, want % x", got, want)
	}
}

// smb1FixtureLegacy is what smbclient sent with SMB1 forced and SPNEGO off
// (smbclient -m NT1 --option='client min protocol=NT1' --option='client
// use spnego=no', user alice, password x, in a namespace with the host
// name ws01): its NEGOTIATE and its legacy Session Setup AndX, each in its
// NetBIOS frame. The setup's strings are Unicode and the data reaches the
// names at an odd offset, so a pad byte comes first.
const smb1FixtureLegacy = "testdata/smb/smbclient-nt1-legacy.bin"

func TestSMB1LegacySetupFromARealClient(t *testing.T) {
	stream, err := os.ReadFile(smb1FixtureLegacy)
	if err != nil {
		t.Fatal(err)
	}
	frames := netbiosReplies(t, stream)
	if len(frames) != 2 {
		t.Fatalf("premise: %d frames, want the negotiate and the setup", len(frames))
	}
	m := frames[1]
	if m[32] != 13 || binary.LittleEndian.Uint16(m[10:12])&smb1Flags2Unicode == 0 {
		t.Fatalf("premise: WordCount %d, flags2 %#x", m[32], binary.LittleEndian.Uint16(m[10:12]))
	}
	if (61+int(binary.LittleEndian.Uint16(m[47:49]))+int(binary.LittleEndian.Uint16(m[49:51])))%2 != 1 {
		t.Fatal("premise: the names do not start at an odd offset")
	}

	var triggers triggerLog
	conn := newScriptConn(stream)
	handleSMBConn(conn, "tok", Resolve(map[string]interface{}{"agent_hostname": "h"}, "smb"), smbConfig{}, triggers.report)
	var got []Trigger
	for _, tr := range triggers.all() {
		if tr.Detail["event"] == "legacy_credentials" {
			got = append(got, tr)
		}
	}
	if len(got) != 1 {
		t.Fatalf("%d legacy_credentials reports, want 1", len(got))
	}
	d := got[0].Detail
	if d["username"] != "alice" || d["domain"] != "WORKGROUP" {
		t.Errorf("username %q domain %q, want alice WORKGROUP", d["username"], d["domain"])
	}
	// The client answered with NTLMv2 (mode 5600): user::domain:challenge:
	// NTProofStr:blob, the challenge being the one this run issued.
	reply := netbiosReplies(t, conn.Written())[0]
	chal := hexLower(reply[69:77])
	line, _ := d["hashcat"].(string)
	f := strings.Split(line, ":")
	if len(f) != 6 || f[0] != "alice" || f[1] != "" || f[2] != "WORKGROUP" || f[3] != chal || len(f[4]) != 32 || len(f[5]) == 0 {
		t.Errorf("hashcat %q, want alice::WORKGROUP:%s:<32 hex>:<blob>", line, chal)
	}
}

// When the account is "DOMAIN\user" and PrimaryDomain is also given,
// PrimaryDomain wins and the account is reported as sent.
func TestSMB1LegacyPrimaryDomainWinsOverADomainInTheAccount(t *testing.T) {
	var triggers triggerLog
	setup := smb1LegacySetup(smb1Flags2LongNames, 13, make([]byte, 24), make([]byte, 24), `CORP\alice`, "WORKGROUP", "Unix", "Samba")
	handleSMBConn(newScriptConn(concat(netbiosFrame(smb1NegotiateRequest(smb1Flags2LongNames)), netbiosFrame(setup))),
		"tok", Resolve(map[string]interface{}{"agent_hostname": "h"}, "smb"), smbConfig{}, triggers.report)
	all := triggers.all()
	if len(all) != 2 || all[1].Detail["username"] != `CORP\alice` || all[1].Detail["domain"] != "WORKGROUP" {
		t.Fatalf("triggers %+v", all)
	}
}

// Names a client sends are reported cleaned and capped on every SMB1 path:
// control characters as '?', at most maxReportName bytes.
func TestSMB1ReportedNamesAreCleaned(t *testing.T) {
	id := Resolve(map[string]interface{}{"agent_hostname": "h"}, "smb")
	legacy := smb1LegacySetup(smb1Flags2LongNames, 13, make([]byte, 24), make([]byte, 24), "al\x1bice", "WORK\x1bGROUP", "Unix", "Samba")
	var triggers triggerLog
	handleSMBConn(newScriptConn(concat(netbiosFrame(smb1NegotiateRequest(smb1Flags2LongNames)), netbiosFrame(legacy))),
		"tok", id, smbConfig{}, triggers.report)
	all := triggers.all()
	if len(all) != 2 || all[1].Detail["username"] != "al?ice" || all[1].Detail["domain"] != "WORK?GROUP" {
		t.Fatalf("legacy: %+v", all)
	}
	// hashcatSafe refuses a control character in the raw name: no line.
	if line, ok := all[1].Detail["hashcat"]; ok {
		t.Errorf("legacy hashcat %q", line)
	}

	ext := smb1NegotiateRequest(smb1Flags2Unicode | smb1Flags2Status32 | smb1Flags2ExtSecurity | smb1Flags2LongNames)
	long := strings.Repeat("u", 20000)
	triggers = triggerLog{}
	handleSMBConn(newScriptConn(concat(netbiosFrame(ext),
		netbiosFrame(smb1SessionSetupExtended(spnegoNegTokenInit(ntlmNegotiateMessage()))),
		netbiosFrame(smb1SessionSetupExtended(spnegoNegTokenResp(
			ntlmAuthenticateMessage("C\u202eORP", long, "WS\x1b01", nil, make([]byte, 60))))))),
		"tok", id, smbConfig{}, triggers.report)
	all = triggers.all()
	if len(all) != 2 {
		t.Fatalf("extended: %d triggers", len(all))
	}
	d := all[1].Detail
	if u, _ := d["username"].(string); u != strings.Repeat("u", maxReportName) {
		t.Errorf("username of %d bytes", len(u))
	}
	if d["domain"] != "C?ORP" || d["host"] != "WS?01" {
		t.Errorf("domain %q host %q", d["domain"], d["host"])
	}
	if _, ok := d["hashcat"]; ok {
		t.Error("a 20 000-byte user name still produced a cracking line")
	}
}

// A client that offers no dialect the sensor supports gets the short
// answer: WordCount 1, DialectIndex 0xFFFF, ByteCount 0.
func TestSMB1NegotiateWithoutASupportedDialect(t *testing.T) {
	rs := runSMB(t, smbConfig{}, discardTriggers,
		smb1NegotiateDialects("PC NETWORK PROGRAM 1.0", "LANMAN1.0"),
		smb1SessionSetupLegacy())
	if len(rs) != 1 {
		t.Fatalf("%d replies, want 1 and then the end of the connection", len(rs))
	}
	if r := rs[0]; len(r) != 37 || r[32] != 1 || r[33] != 0xff || r[34] != 0xff || r[35] != 0 || r[36] != 0 {
		t.Fatalf("reply % x", r)
	}
}
