package sensors

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"strings"
	"time"
)

// SMB1 support via EXTENDED SECURITY (SPNEGO/NTLMSSP), which reuses the
// same capture helpers as SMB2:
//
//	negotiate (0x72) -> response advertising extended security + NTLM OID
//	session setup AndX (0x73) with NEGOTIATE -> MORE_PROCESSING + CHALLENGE
//	session setup AndX (0x73) with AUTHENTICATE -> capture + LOGON_FAILURE

const (
	smb1CmdNegotiate     = 0x72
	smb1CmdSessionSetup  = 0x73
	statusMoreProcessing = 0xC0000016
	statusLogonFailure   = 0xC000006D
)

// filetimeNow renders the current time as a little-endian FILETIME: 100ns
// ticks since 1601-01-01, which is 116444736000000000 ticks before the Unix
// epoch. Both negotiate responses used to ship the same frozen literal.
func filetimeNow() []byte {
	return filetime(time.Now())
}

// filetime renders t as a little-endian FILETIME.
func filetime(t time.Time) []byte {
	ft := uint64(t.UTC().UnixNano()/100) + 116444736000000000
	out := make([]byte, 8)
	binary.LittleEndian.PutUint64(out, ft)
	return out
}

// buildSMB1NegotiateResponse answers a core/NTLM negotiate with extended
// security so clients send SPNEGO blobs we already understand.
func buildSMB1NegotiateResponse(req []byte, id Identity) []byte {
	blob := spnegoServerInit()
	dialectIdx := selectDialectIndex(req)

	hdr := make([]byte, 32)
	copy(hdr[0:4], "\xffSMB")
	hdr[4] = smb1CmdNegotiate
	// status = 0
	hdr[9] = req[9]                                                    // flags
	flags2 := binary.LittleEndian.Uint16(req[10:12]) | 0x8000 | 0x0400 // STATUS32 | LONG_NAMES
	binary.LittleEndian.PutUint16(hdr[10:12], flags2)
	copy(hdr[12:32], req[12:32]) // PIDHigh, signature, reserved, TID, PID, UID, MID

	words := make([]byte, 0, 35)
	words = append(words, 17) // WordCount
	w := func(v uint16) { words = append(words, byte(v), byte(v>>8)) }
	w32 := func(v uint32) { words = append(words, byte(v), byte(v>>8), byte(v>>16), byte(v>>24)) }
	// WordCount 17 = 34 bytes matching SMBNTLMDialect_Parameters:
	// DialectIndex(2) SecurityMode(1) MaxMpx(2) MaxVCs(2) MaxBufferSize(4)
	// MaxRawSize(4) SessionKey(4) Capabilities(4) SysTimeLow(4) SysTimeHigh(4)
	// ServerTimeZone(2) ChallengeLength(1)
	w(uint16(dialectIdx))       // DialectIndex
	words = append(words, 0x03) // SecurityMode: user + encrypted passwords
	w(50)                       // MaxMpxCount
	w(1)                        // MaxNumberVCs
	w32(65535)                  // MaxBufferSize
	w32(65535)                  // MaxRawSize
	w32(0)                      // SessionKey
	w32(0x800002D0)             // Capabilities: EXT_SECURITY|NT_FIND|LEVEL2_OPLOCKS|STATUS32|NT_SMBS
	// SystemTime (Low + High). This was a fixed literal, so every honeypot
	// reported the same instant in 2023 forever.
	words = append(words, filetimeNow()...)
	w(0) // ServerTimeZone
	// ChallengeLength = security blob length (extended security carries the
	// SPNEGO blob where a raw challenge would be)
	words = append(words, byte(len(blob)))

	// Data section: ServerGUID(16) + security blob; ByteCount covers both.
	// The GUID shipped as 16 zero bytes, which no real server sends.
	data := make([]byte, 0, 16+len(blob))
	data = append(data, id.GUID[:]...)
	data = append(data, blob...)
	out := append(hdr, words...)
	out = append(out, byte(len(data)), byte(len(data)>>8))
	return append(out, data...)
}

// selectDialectIndex picks "NT LM 0.12" from the client's dialect list
// (SMB1 negotiate request: WordCount=0, ByteCount, null-terminated
// strings), or -1 when the client does not offer it: no other SMB1
// dialect is served.
func selectDialectIndex(req []byte) int {
	for i, name := range smb1Dialects(req) {
		// Dialect entries are prefixed with a 0x02 format byte.
		if name == "\x02NT LM 0.12" {
			return i
		}
	}
	return -1
}

// buildSMB1NoDialectResponse is the NEGOTIATE response for a client that
// offers no dialect the server supports (MS-CIFS 2.2.4.52.2): WordCount 1,
// DialectIndex 0xFFFF, ByteCount 0.
func buildSMB1NoDialectResponse(req []byte) []byte {
	out := make([]byte, 32, 38)
	copy(out[0:4], "\xffSMB")
	out[4] = smb1CmdNegotiate
	out[9] = req[9]
	binary.LittleEndian.PutUint16(out[10:12], binary.LittleEndian.Uint16(req[10:12])&^0x0800)
	copy(out[12:32], req[12:32])
	return append(out, 1, 0xff, 0xff, 0, 0)
}

// smb1Dialects returns the dialect strings of an SMB1 NEGOTIATE request,
// each with its 0x02 format byte, as far as ByteCount and the message go.
func smb1Dialects(req []byte) []string {
	if len(req) < 35 {
		return nil
	}
	count := int(binary.LittleEndian.Uint16(req[33:35]))
	pos := 35
	end := pos + count
	if end > len(req) {
		end = len(req)
	}
	var out []string
	for pos < end {
		start := pos
		for pos < end && req[pos] != 0 {
			pos++
		}
		out = append(out, string(req[start:pos]))
		pos++ // skip null
	}
	return out
}

// smb1OffersSMB2 reports which SMB2 dialect strings an SMB1 NEGOTIATE
// offers: "SMB 2.???" (wildcard: any SMB2 dialect, as Windows with SMB1
// enabled sends it) and "SMB 2.002" (as older Samba sends it alone).
func smb1OffersSMB2(req []byte) (wildcard, v202 bool) {
	for _, name := range smb1Dialects(req) {
		switch name {
		case "\x02SMB 2.???":
			wildcard = true
		case "\x02SMB 2.002":
			v202 = true
		}
	}
	return wildcard, v202
}

// buildSMB1SessionSetupReply answers a Session Setup AndX with a status
// and optional security blob, echoing the client's PID/UID/MID.
func buildSMB1SessionSetupReply(req []byte, status uint32, uid uint16, blob []byte, id Identity) []byte {
	hdr := make([]byte, 32)
	copy(hdr[0:4], "\xffSMB")
	hdr[4] = smb1CmdSessionSetup
	binary.LittleEndian.PutUint32(hdr[5:9], status)
	hdr[9] = req[9]
	flags2 := binary.LittleEndian.Uint16(req[10:12]) | 0x8000
	binary.LittleEndian.PutUint16(hdr[10:12], flags2)
	copy(hdr[12:32], req[12:32])
	binary.LittleEndian.PutUint16(hdr[28:30], uid)

	// Session Setup AndX response: WordCount 4
	//   AndXCommand(1) Reserved(1) AndXOffset(2) | Action(2) | SecBlobLen(2)
	words := []byte{4, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00}
	words = binary.LittleEndian.AppendUint16(words, uint16(len(blob)))
	// Data = blob + NativeOS + NativeLanMan (z-strings); ByteCount covers all
	// Unicode z-strings: utf16le + double-null terminator
	// Hardcoded Unix/Samba here contradicted the Windows version block the
	// NTLM challenge sent on the same connection.
	native := utf16Encode(id.Persona.NativeOS)
	native = append(native, 0, 0)
	native = append(native, utf16Encode(id.Persona.NativeLanMan)...)
	native = append(native, 0, 0)
	byteCount := len(blob) + len(native)
	out := append(hdr, words...)
	out = append(out, byte(byteCount), byte(byteCount>>8))
	out = append(out, blob...)
	return append(out, native...)
}

// buildSMB1LegacyNegotiateResponse: for clients that did NOT request
// extended security (flags2 EXTENDED_SECURITY clear). The NT LM 0.12
// response (MS-CIFS 2.2.4.52.2): the same 34 parameter bytes as the
// extended one, capabilities without CAP_EXTENDED_SECURITY, and as data
// the raw 8-byte challenge (clients hash against it directly), then the
// server's domain and computer names, in UTF-16 when the client's strings
// are.
func buildSMB1LegacyNegotiateResponse(req []byte, id Identity) ([]byte, [8]byte, error) {
	var challenge [8]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return nil, challenge, err
	}

	hdr := make([]byte, 32)
	copy(hdr[0:4], "\xffSMB")
	hdr[4] = smb1CmdNegotiate
	hdr[9] = req[9]
	// The client's flags without EXTENDED_SECURITY: this answer has none.
	flags2 := binary.LittleEndian.Uint16(req[10:12]) &^ 0x0800
	binary.LittleEndian.PutUint16(hdr[10:12], flags2)
	copy(hdr[12:32], req[12:32])

	words := make([]byte, 0, 35)
	words = append(words, 17) // WordCount
	w := func(v uint16) { words = append(words, byte(v), byte(v>>8)) }
	w32 := func(v uint32) { words = append(words, byte(v), byte(v>>8), byte(v>>16), byte(v>>24)) }
	// There is no Reserved byte after SecurityMode: one used to sit there
	// and put every later field a byte late.
	w(uint16(selectDialectIndex(req))) // DialectIndex: NT LM 0.12
	words = append(words, 0x03)        // SecurityMode: user + encrypted passwords
	w(50)                              // MaxMpxCount
	w(1)                               // MaxNumberVCs
	w32(65535)                         // MaxBufferSize
	w32(65535)                         // MaxRawSize
	w32(0)                             // SessionKey
	// UNICODE|NT_SMBS|STATUS32|LEVEL_II_OPLOCKS|NT_FIND, without extended
	// security.
	w32(0x000002D4)
	// SystemTime, previously a fixed literal shared by every deployment.
	words = append(words, filetimeNow()...)
	w(0)                     // ServerTimeZone
	words = append(words, 8) // ChallengeLength

	data := append([]byte(nil), challenge[:]...)
	for _, name := range []string{id.NBDomain, id.NBComputer} {
		if flags2&0x8000 != 0 {
			data = append(append(data, utf16Encode(name)...), 0, 0)
		} else {
			data = append(append(data, name...), 0)
		}
	}
	out := append(hdr, words...)
	out = binary.LittleEndian.AppendUint16(out, uint16(len(data)))
	return append(out, data...), challenge, nil
}

// clientRequestedExtendedSecurity: flags2 EXTENDED_SECURITY_NEGOTIATE bit.
func clientRequestedExtendedSecurity(req []byte) bool {
	if len(req) < 12 {
		return false
	}
	return binary.LittleEndian.Uint16(req[10:12])&0x0800 != 0
}

// smb1MaxLegacyName is the most characters kept of a legacy session
// setup's AccountName or PrimaryDomain.
const smb1MaxLegacyName = 256

// smb1LegacyNames reads AccountName and PrimaryDomain from a legacy (not
// extended-security) Session Setup AndX request (MS-CIFS 2.2.4.53.1). After
// the 32-byte header: WordCount 13 at 32, AndX 33-36, MaxBufferSize 37,
// MaxMpxCount 39, VcNumber 41, SessionKey 43, OEMPasswordLen 47,
// UnicodePasswordLen 49, Reserved 51-54, Capabilities 55, ByteCount 59, and
// the data from 61: OEMPassword, UnicodePassword, a pad byte when the
// strings are Unicode (Flags2 0x8000) and the next offset from the start of
// the header is odd, then AccountName, PrimaryDomain, NativeOS and
// NativeLanMan, each null-terminated. There is no account length field.
//
// ok is false unless WordCount is 13 and both passwords lie inside the
// message; a name without its terminator runs to the end of the data.
func smb1LegacyNames(buf []byte) (account, domain string, ok bool) {
	account, domain, _, ok = smb1LegacyNamesCut(buf)
	return account, domain, ok
}

// smb1LegacyNamesCut is smb1LegacyNames that also says whether a name was
// cut to smb1MaxLegacyName characters.
func smb1LegacyNamesCut(buf []byte) (account, domain string, cut, ok bool) {
	if len(buf) < 61 || buf[32] != 13 {
		return "", "", false, false
	}
	oemLen := int(binary.LittleEndian.Uint16(buf[47:49]))
	uniLen := int(binary.LittleEndian.Uint16(buf[49:51]))
	end := 61 + int(binary.LittleEndian.Uint16(buf[59:61]))
	if end > len(buf) {
		end = len(buf)
	}
	pos := 61 + oemLen + uniLen
	if pos > end {
		return "", "", false, false
	}
	unicode := binary.LittleEndian.Uint16(buf[10:12])&0x8000 != 0
	if unicode && pos%2 == 1 {
		pos++
	}
	data := buf[min(pos, end):end]
	account, data, cutAccount := smb1String(data, unicode)
	domain, _, cutDomain := smb1String(data, unicode)
	return account, domain, cutAccount || cutDomain, true
}

// smb1String reads one null-terminated string from the front of data, OEM
// or UTF-16LE, and returns it, cut to smb1MaxLegacyName characters, with
// what follows its terminator and whether it was cut.
func smb1String(data []byte, unicode bool) (string, []byte, bool) {
	var raw, rest []byte
	if unicode {
		i := 0
		for i+1 < len(data) && (data[i] != 0 || data[i+1] != 0) {
			i += 2
		}
		raw = data[:min(i, len(data)&^1)]
		rest = data[min(i+2, len(data)):]
	} else {
		i := bytes.IndexByte(data, 0)
		if i < 0 {
			i = len(data)
		}
		raw, rest = data[:i], data[min(i+1, len(data)):]
	}
	var s string
	if unicode {
		s = utf16ToString(raw)
	} else {
		s = string(raw)
	}
	if r := []rune(s); len(r) > smb1MaxLegacyName {
		return string(r[:smb1MaxLegacyName]), rest, true
	}
	return s, rest, false
}

// handleSMB1LegacySetup captures credentials from a legacy (non-SPNEGO)
// Session Setup AndX: the OEM and Unicode password fields carry the LM and
// NT responses to the negotiate's challenge, and the data names the account
// and its domain (smb1LegacyNames).
func handleSMB1LegacySetup(t *smbTransport, buf []byte, challenge [8]byte, uid uint16, tokenID string, id Identity, creds *smbCredentials, report Reporter) {
	account, domain, cut, ok := smb1LegacyNamesCut(buf)
	if !ok {
		return
	}
	oemLen := int(binary.LittleEndian.Uint16(buf[47:49]))
	uniLen := int(binary.LittleEndian.Uint16(buf[49:51]))
	oemPwd := buf[61 : 61+oemLen]
	uniPwd := buf[61+oemLen : 61+oemLen+uniLen]

	// An account of the form "DOMAIN\user" names its domain only when
	// PrimaryDomain does not: when both are given, PrimaryDomain wins and
	// the account is reported as sent.
	if domain == "" {
		if slash := strings.LastIndex(account, "\\"); slash >= 0 {
			domain = account[:slash]
			account = account[slash+1:]
		}
	}

	if creds.take() {
		// The line is built from the names as sent, so that it cracks; a
		// name cut to smb1MaxLegacyName would not.
		line := ""
		if !cut {
			line = reportableHashcatLine(&ntlmAuth{
				Username:     account,
				Domain:       domain,
				LmResponse:   oemPwd,
				NtlmResponse: uniPwd,
				Challenge:    challenge,
			})
		}
		user, dom := reportName(account), reportName(domain)
		log.Printf("[smb1] captured legacy credentials user=%q domain=%q from %s",
			user, dom, remoteIP(t.conn))
		report(Trigger{
			Sensor:   "smb",
			TokenID:  tokenID,
			Severity: "high",
			Detail: withHashcat(map[string]interface{}{
				"event":     "legacy_credentials",
				"protocol":  "SMB1-legacy",
				"source_ip": remoteIP(t.conn),
				"username":  user,
				"domain":    dom,
			}, line),
			SeenAt: time.Now().UTC(),
		})
	}
	_ = t.writeMsg(buildSMB1SessionSetupReply(buf, statusLogonFailure, uid, nil, id))
}

// handleSMB1 runs the SMB1 state machine after the negotiate frame. A
// client that also offers SMB2 is answered in SMB2 when a share is
// configured, so that it reaches the share; otherwise SMB1 captures and
// refuses.
func handleSMB1(t *smbTransport, firstMsg []byte, tokenID string, id Identity, cfg smbConfig, report Reporter) {
	// Negotiate: extended (SPNEGO) vs legacy (raw challenge) by flags2.
	if len(firstMsg) < 35 || firstMsg[4] != smb1CmdNegotiate {
		return
	}
	if cfg.Share != "" {
		if wildcard, v202 := smb1OffersSMB2(firstMsg); wildcard || v202 {
			c := newSMB2Conn(t, tokenID, id, cfg, report)
			if c.answerSMB1Negotiate(wildcard) {
				serveSMB2(c, nil)
			}
			return
		}
	}
	if selectDialectIndex(firstMsg) < 0 {
		_ = t.writeMsg(buildSMB1NoDialectResponse(firstMsg))
		return
	}
	// One connection makes at most smbMaxCredentialReports credential
	// reports; this path ends after its first.
	var creds smbCredentials
	defer creds.reportTruncated(report, tokenID, remoteIP(t.conn))
	var challenge [8]byte
	if clientRequestedExtendedSecurity(firstMsg) {
		if err := t.writeMsg(buildSMB1NegotiateResponse(firstMsg, id)); err != nil {
			return
		}
	} else {
		resp, chal, err := buildSMB1LegacyNegotiateResponse(firstMsg, id)
		if err != nil {
			return
		}
		challenge = chal
		if err := t.writeMsg(resp); err != nil {
			return
		}
	}

	uid := uint16(0x1000)
	// Held across round trips so the AUTHENTICATE can be scored against
	// the challenge we actually issued (extended-security path).
	var serverChallenge [8]byte
	challenged := false
	for i := 0; i < 4; i++ {
		buf, err := t.readMsg(cfg.idle())
		if err != nil || len(buf) < 35 {
			return
		}
		if buf[4] != smb1CmdSessionSetup {
			return
		}
		if !clientRequestedExtendedSecurity(firstMsg) {
			handleSMB1LegacySetup(t, buf, challenge, uid, tokenID, id, &creds, report)
			return
		}
		blob := findNTLMBlob(buf)
		if blob == nil {
			return
		}
		switch {
		case IsNegotiate(blob):
			chalMsg, chal, err := BuildChallenge(id)
			if err != nil {
				return
			}
			serverChallenge, challenged = chal, true
			resp := spnegoChallenge(chalMsg)
			uid += 0x10
			if err := t.writeMsg(buildSMB1SessionSetupReply(buf, statusMoreProcessing, uid, resp, id)); err != nil {
				return
			}

		case IsAuthenticate(blob):
			auth, err := ParseAuthenticate(blob)
			if err != nil {
				log.Printf("[smb1] auth parse failed from %s: %v", remoteIP(t.conn), err)
				return
			}
			auth.Challenge = serverChallenge
			if creds.take() {
				line := ""
				if challenged {
					line = reportableHashcatLine(auth)
				}
				user, domain, host := reportName(auth.Username), reportName(auth.Domain), reportName(auth.Host)
				log.Printf("[smb1] captured credentials user=%q domain=%q host=%q from %s",
					user, domain, host, remoteIP(t.conn))
				report(Trigger{
					Sensor:   "smb",
					TokenID:  tokenID,
					Severity: "high",
					Detail: withHashcat(map[string]interface{}{
						"event":     "ntlm_credentials",
						"protocol":  "SMB1",
						"source_ip": remoteIP(t.conn),
						"username":  user,
						"domain":    domain,
						"host":      host,
					}, line),
					SeenAt: time.Now().UTC(),
				})
			}
			_ = t.writeMsg(buildSMB1SessionSetupReply(buf, statusLogonFailure, uid, nil, id))
			return

		default:

			return
		}
	}
}

var _ = fmt.Sprintf
