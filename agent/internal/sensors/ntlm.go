package sensors

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf16"
)

// Minimal NTLMSSP message handling for credential capture.
//
// Flow: client sends NEGOTIATE (type 1), we reply with a CHALLENGE
// (type 2, random 8-byte server challenge), client responds with an
// AUTHENTICATE (type 3) carrying username/domain and LM/NTLM responses
// that are crackable offline. This mirrors Responder-style capture.

var ntlmMagic = []byte("NTLMSSP\x00")

const (
	ntlmTypeNegotiate    = 1
	ntlmTypeChallenge    = 2
	ntlmTypeAuthenticate = 3
)

// NTLM negotiate flags (MS-NLMP 2.2.2.5). Named so the constant below
// cannot drift from its own comment, as it did: the value was 0x00008201
// while the comment claimed REQUEST_TARGET, which is not among those bits.
const (
	ntlmNegotiateUnicode    = 0x00000001
	ntlmRequestTarget       = 0x00000004
	ntlmNegotiateSign       = 0x00000010
	ntlmNegotiateSeal       = 0x00000020
	ntlmNegotiateNTLM       = 0x00000200
	ntlmNegotiateAlwaysSign = 0x00008000
	// One target type is set, naming what TargetName holds.
	ntlmTargetTypeDomain          = 0x00010000
	ntlmTargetTypeServer          = 0x00020000
	ntlmNegotiateExtendedSecurity = 0x00080000
	ntlmNegotiateTargetInfo       = 0x00800000
	// ntlmNegotiateVersion is the only flag a persona controls; it is set
	// with the VERSION structure and cleared without it. Real Samba sends
	// neither.
	ntlmNegotiateVersion = 0x02000000
	ntlmNegotiate128     = 0x20000000
	ntlmNegotiateKeyExch = 0x40000000
	ntlmNegotiate56      = 0x80000000
)

// ntlmChallengeFlags we advertise on the challenge, the set capture servers
// of the Responder kind send. It holds the ones current clients insist on:
// a client ignores TargetInfo unless TARGET_INFO is set, and Samba then
// refuses to compute NTLMv2; Samba requires EXTENDED_SESSIONSECURITY with
// NTLMv2; Windows requires 128-bit by default. Deliberately NOT advertising key
// exchange, sign or seal: the responses stay crackable NTLMv1/v2 over our
// challenge, and nothing HashcatLine reads changes.
const ntlmChallengeFlags = ntlmNegotiateUnicode | ntlmRequestTarget | ntlmNegotiateNTLM |
	ntlmNegotiateAlwaysSign | ntlmNegotiateExtendedSecurity | ntlmNegotiateTargetInfo |
	ntlmNegotiate128 | ntlmNegotiate56

// findNTLMBlob locates the NTLMSSP signature inside a security blob,
// which may be raw or SPNEGO-wrapped.
func findNTLMBlob(blob []byte) []byte {
	idx := indexOf(blob, ntlmMagic)
	if idx < 0 {
		return nil
	}
	return blob[idx:]
}

// indexOf compares the whole needle, whatever its length. It compared
// eight bytes, so the six-byte "mstsha" never matched.
func indexOf(haystack, needle []byte) int {
	return bytes.Index(haystack, needle)
}

type ntlmAuth struct {
	Username     string
	Domain       string
	Host         string
	LmResponse   []byte
	NtlmResponse []byte // first 16 bytes = NTProofStr; rest = blob
	Challenge    [8]byte
	// oddName is set when the user or domain field has an odd number of
	// bytes: it is not UTF-16, so it decodes to nothing usable.
	oddName bool
}

// IsAuthenticate returns true if the blob is an NTLM AUTHENTICATE message.
func IsAuthenticate(blob []byte) bool {
	msg := findNTLMBlob(blob)
	if msg == nil || len(msg) < 16 {
		return false
	}
	return binary.LittleEndian.Uint32(msg[8:12]) == ntlmTypeAuthenticate
}

// IsNegotiate returns true if the blob is an NTLM NEGOTIATE message.
func IsNegotiate(blob []byte) bool {
	msg := findNTLMBlob(blob)
	if msg == nil || len(msg) < 16 {
		return false
	}
	return binary.LittleEndian.Uint32(msg[8:12]) == ntlmTypeNegotiate
}

// ParseAuthenticate extracts identity + response fields from an
// AUTHENTICATE message.
func ParseAuthenticate(msg []byte) (*ntlmAuth, error) {
	if len(msg) < 56 {
		return nil, fmt.Errorf("authenticate message too short: %d", len(msg))
	}
	u16 := func(off int) int { return int(binary.LittleEndian.Uint16(msg[off : off+2])) }
	u32off := func(off int) int { return int(binary.LittleEndian.Uint32(msg[off : off+4])) }

	lmLen, lmOff := u16(12), u32off(16)
	ntlLen, ntlOff := u16(20), u32off(24)
	domLen, domOff := u16(28), u32off(32)
	userLen, userOff := u16(36), u32off(40)
	hostLen, hostOff := u16(44), u32off(48)

	safe := func(off, l int) ([]byte, error) {
		// An empty field reads nothing wherever it points; a client puts
		// the last one's offset exactly at the end of the message.
		if l == 0 {
			return nil, nil
		}
		// Honeypot-tolerant: clients (and our own emulators) sometimes lie
		// by a couple of bytes. Clamp rather than reject.
		if off < 0 || l < 0 || off >= len(msg) {
			return nil, fmt.Errorf("field out of bounds: off=%d len=%d msg=%d", off, l, len(msg))
		}
		end := off + l
		if end > len(msg) {
			end = len(msg)
		}
		return msg[off:end], nil
	}

	auth := &ntlmAuth{}
	var err error
	if auth.LmResponse, err = safe(lmOff, lmLen); err != nil {
		return nil, err
	}
	if auth.NtlmResponse, err = safe(ntlOff, ntlLen); err != nil {
		return nil, err
	}
	domain, err := safe(domOff, domLen)
	if err != nil {
		return nil, err
	}
	user, err := safe(userOff, userLen)
	if err != nil {
		return nil, err
	}
	host, err := safe(hostOff, hostLen)
	if err != nil {
		return nil, err
	}
	auth.oddName = len(user)%2 != 0 || len(domain)%2 != 0
	auth.Username = utf16ToString(user)
	auth.Domain = utf16ToString(domain)
	auth.Host = utf16ToString(host)
	return auth, nil
}

// utf16ToString decodes little-endian UTF-16, surrogate pairs included: a
// name the client sent with a character outside the BMP keeps it, so the
// reported line verifies against the password it was made with. An
// unpaired surrogate becomes U+FFFD.
func utf16ToString(b []byte) string {
	if len(b) < 2 || len(b)%2 != 0 {
		return ""
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// NTLM AV pair IDs (MS-NLMP 2.2.2.1). The list used 1 for the NetBIOS
// domain, 3 for the NetBIOS computer and 6, which is MsvAvFlags and holds a
// four-byte value, for the DNS host name.
const (
	avEOL             = 0x0000
	avNbComputerName  = 0x0001
	avNbDomainName    = 0x0002
	avDnsComputerName = 0x0003
	avDnsDomainName   = 0x0004
	avTimestamp       = 0x0007
)

func avPair(id uint16, value string) []byte {
	return avPairBytes(id, utf16Encode(value))
}

func avPairBytes(id uint16, v []byte) []byte {
	out := le16(nil, int(id))
	out = le16(out, len(v))
	return append(out, v...)
}

// encodeVersion renders the VERSION structure (MS-NLMP 2.2.2.10). The build is
// a little-endian uint16; writing those two bytes by hand is how this file
// came to advertise build 46855.
func encodeVersion(major, minor uint8, build uint16) []byte {
	return []byte{major, minor, byte(build), byte(build >> 8), 0, 0, 0, 15}
}

func decodeVersion(b []byte) (major, minor uint8, build uint16, ok bool) {
	if len(b) < 8 {
		return 0, 0, 0, false
	}
	return b[0], b[1], uint16(b[2]) | uint16(b[3])<<8, true
}

// buildTargetInfo constructs AV pairs the way real servers do (impacket
// and other clients parse them eagerly; an empty list trips some parsers).
//
// The order and the names are a Windows server's: NetBIOS domain, NetBIOS
// computer, DNS domain, DNS computer name, the time (MsvAvTimestamp), EOL.
// A domain member names its domain in the two domain fields. A standalone
// server (a workgroup) has no domain and names itself there: its computer
// name as the NetBIOS domain and its DNS computer name as the DNS domain.
//
// The timestamp is what a current Windows server sends; a client that sees
// it puts it in its NTLMv2 response and may add a MIC, which the sensor
// does not need to check.
func buildTargetInfo(id Identity, now time.Time) []byte {
	nbDomain, dnsDomain := id.NBDomain, id.DNSDomain
	if id.NBDomain == "WORKGROUP" {
		nbDomain, dnsDomain = id.NBComputer, id.DNSHostname
	}
	ti := avPair(avNbDomainName, nbDomain)
	ti = append(ti, avPair(avNbComputerName, id.NBComputer)...)
	ti = append(ti, avPair(avDnsDomainName, dnsDomain)...)
	ti = append(ti, avPair(avDnsComputerName, id.DNSHostname)...)
	ti = append(ti, avPairBytes(avTimestamp, filetime(now))...)
	ti = append(ti, avPair(avEOL, "")...) // 4-byte EOL: type + zero length
	return ti
}

// ntlmChallengeFixedLen is the CHALLENGE header up to but excluding the
// optional VERSION structure (MS-NLMP 2.2.1.2): signature 8 + message type 4
// + TargetName fields 8 + flags 4 + server challenge 8 + reserved 8 +
// TargetInfo fields 8. The payload starts here, or 8 bytes later when a
// version block is emitted — never at a fixed 56.
const ntlmChallengeFixedLen = 48

// BuildChallenge constructs an NTLM CHALLENGE (type 2) message with a
// fresh random server challenge. A standalone server (NetBIOS domain
// WORKGROUP) names itself as the target, a domain member its domain.
func BuildChallenge(id Identity) (msg []byte, challenge [8]byte, err error) {
	if _, err := rand.Read(challenge[:]); err != nil {
		return nil, challenge, err
	}
	flags := uint32(ntlmChallengeFlags)
	var target []byte
	if id.NBDomain == "WORKGROUP" {
		flags |= ntlmTargetTypeServer
		target = utf16Encode(id.NBComputer)
	} else {
		flags |= ntlmTargetTypeDomain
		target = utf16Encode(id.NBDomain)
	}
	ti := buildTargetInfo(id, time.Now())

	var version []byte
	if id.Persona.HasVersion {
		flags |= ntlmNegotiateVersion
		version = encodeVersion(id.Persona.VerMajor, id.Persona.VerMinor, id.Persona.VerBuild)
	}
	// Derived, not hardcoded: a persona that sends no version block puts its
	// payload 8 bytes earlier, and a stale 56 would still parse while
	// pointing the client at the wrong bytes.
	targetOff := ntlmChallengeFixedLen + len(version)

	m := make([]byte, 0, targetOff+len(target)+len(ti))
	m = append(m, ntlmMagic...)
	m = le32(m, ntlmTypeChallenge)
	// TargetName: len, alloc, offset
	m = le16(m, len(target))
	m = le16(m, len(target))
	m = le32(m, targetOff)
	// User flags
	m = le32(m, int(flags))
	// Server challenge
	m = append(m, challenge[:]...)
	// Reserved (8 zero bytes)
	m = append(m, make([]byte, 8)...)
	// TargetInfo: len, alloc, offset
	m = le16(m, len(ti))
	m = le16(m, len(ti))
	m = le32(m, targetOff+len(target))
	// Version block, only when NEGOTIATE_VERSION is set
	m = append(m, version...)
	// Payloads
	m = append(m, target...)
	m = append(m, ti...)
	return m, challenge, nil
}

func utf16Encode(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(units)*2)
	for _, u := range units {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func le16(dst []byte, v int) []byte { return append(dst, byte(v), byte(v>>8)) }
func le32(dst []byte, v int) []byte {
	return append(dst, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

// HashcatLine renders the captured material in hashcat's NetNTLMv2 format
// (mode 5600): user::domain:challenge:NTProofStr:rest of the NT response,
// or its NetNTLMv1 format (mode 5500) when both responses are 24 bytes:
// user::domain:LM response:NT response:challenge. The user field is the
// bare name: hashcat keys NTLMv2 on UPPER(user) + domain, so a
// "DOMAIN\user" there never cracks.
//
// It returns "" when there is nothing hashcat can use: anonymous
// authentication, responses of any other length, a name that is not
// UTF-16, or a name holding ':' or a control character, which no Windows
// account name holds and which would corrupt the line's fields.
func HashcatLine(auth *ntlmAuth) string {
	if auth.oddName || !hashcatSafe(auth.Username) || !hashcatSafe(auth.Domain) {
		return ""
	}
	user := auth.Username
	chal := hexLower(auth.Challenge[:])
	switch {
	case len(auth.NtlmResponse) == 24 && len(auth.LmResponse) == 24:
		return fmt.Sprintf("%s::%s:%s:%s:%s",
			user, auth.Domain,
			hexLower(auth.LmResponse), hexLower(auth.NtlmResponse), chal)
	case len(auth.NtlmResponse) >= ntlmv2MinResponse:
		return fmt.Sprintf("%s::%s:%s:%s:%s",
			user, auth.Domain, chal,
			hexLower(auth.NtlmResponse[:16]), hexLower(auth.NtlmResponse[16:]))
	}
	return ""
}

// The most a reported cracking line takes from a client: a user or domain
// of maxHashcatName bytes and responses of maxHashcatResponse bytes. One
// event then stays far below the spool's 64 KiB, whatever a client sends.
const (
	maxHashcatName     = 256
	maxHashcatResponse = 4096
)

// reportableHashcatLine is HashcatLine, or "" when the user or domain is
// longer than maxHashcatName bytes or a response longer than
// maxHashcatResponse: the report then goes without its line.
func reportableHashcatLine(auth *ntlmAuth) string {
	if len(auth.Username) > maxHashcatName || len(auth.Domain) > maxHashcatName ||
		len(auth.LmResponse) > maxHashcatResponse || len(auth.NtlmResponse) > maxHashcatResponse {
		return ""
	}
	return HashcatLine(auth)
}

// ntlmv2MinResponse is the shortest NTLMv2 response (MS-NLMP 2.2.2.8):
// NTProofStr 16, then the fixed 28 bytes of the client challenge structure
// before its AV pairs.
const ntlmv2MinResponse = 16 + 28

// hashcatSafe reports whether a name can sit in a colon-separated line.
func hashcatSafe(s string) bool {
	for _, r := range s {
		if r == ':' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// withHashcat adds the hashcat line to a report's detail when there is one;
// without one the attempt is still reported, user and domain included.
func withHashcat(detail map[string]interface{}, line string) map[string]interface{} {
	if line != "" {
		detail["hashcat"] = line
	}
	return detail
}

func hexLower(b []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, x := range b {
		out = append(out, hexdigits[x>>4], hexdigits[x&0xf])
	}
	return string(out)
}
