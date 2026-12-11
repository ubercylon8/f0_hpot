package sensors

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"time"
)

// SMBSensor: protocol-aware low-interaction SMB honeypot on :445.
// Parses the NetBIOS session header + SMB negotiate request, replies with a
// minimal SMB2 negotiate response advertising NTLM so scanners proceed to
// session setup, then closes. Full NTLM credential capture is future work.
type SMBSensor struct{}

func (SMBSensor) Name() string { return "smb" }

func (SMBSensor) Start(ctx context.Context, cfg map[string]interface{}, report Reporter) error {
	port := intVal(cfg, "port", 445)
	tokenID := str(cfg, "token_id", "")
	// Resolved once and closed over, so serveTCPSensor's shared handler
	// type stays a plain func(net.Conn, string, Reporter).
	id := Resolve(cfg, "smb")
	log.Printf("[smb] identity: persona=%s domain=%s computer=%s", id.Persona.ID, id.NBDomain, id.NBComputer)
	handle := func(conn net.Conn, tokenID string, report Reporter) {
		handleSMBConn(conn, tokenID, id, report)
	}
	return serveTCPSensor(ctx, "smb", port, tokenID, handle, report)
}

func handleSMBConn(conn net.Conn, tokenID string, id Identity, report Reporter) {
	defer conn.Close()
	t := newSMBTransport(conn)
	buf, err := t.readHead()
	if err != nil {
		return
	}

	detail := map[string]interface{}{
		"source_ip": remoteIP(conn),
		"bytes":     len(buf),
	}
	if len(buf) < 4 || string(buf[0:4]) != "\xffSMB" && string(buf[0:4]) != "\xfeSMB" {
		log.Printf("[smb] non-SMB payload from %s (%d bytes)", detail["source_ip"], len(buf))
		detail["event"] = "probe"
		report(Trigger{
			Sensor:   "smb",
			TokenID:  tokenID,
			Severity: "medium",
			Detail:   detail,
			SeenAt:   time.Now().UTC(),
		})
		return
	}

	// The protocol id tells the versions apart. This used to test bytes 4-6
	// for 36, the NEGOTIATE body's StructureSize; there an SMB2 header has
	// its own StructureSize, 64, so every SMB2 client was taken for SMB1
	// and dropped without a reply.
	isSMB2 := string(buf[0:4]) == "\xfeSMB"
	if isSMB2 {
		detail["protocol"] = "SMB2"
	} else {
		detail["protocol"] = "SMB1"
	}
	detail["event"] = "negotiate"
	log.Printf("[smb] %s negotiate from %s", detail["protocol"], detail["source_ip"])

	if !isSMB2 {
		// SMB1 path: negotiate + session loop with its own framing.
		report(Trigger{
			Sensor:   "smb",
			TokenID:  tokenID,
			Severity: "high",
			Detail:   detail,
			SeenAt:   time.Now().UTC(),
		})
		handleSMB1(t, buf, tokenID, id, report)
		return
	}

	resp := buildSMB2NegotiateResponse(id)
	if err := t.writeMsg(resp); err != nil {
		return
	}

	report(Trigger{
		Sensor:   "smb",
		TokenID:  tokenID,
		Severity: "high",
		Detail:   detail,
		SeenAt:   time.Now().UTC(),
	})

	smbSessionLoop(t, tokenID, id, report)
}

// smbSessionLoop handles SESSION_SETUP exchanges after negotiation,
// running one NTLM challenge round and capturing whatever credentials
// the client volunteers.
func smbSessionLoop(t *smbTransport, tokenID string, id Identity, report Reporter) {
	// The server challenge is issued with the CHALLENGE message and needed
	// again when the AUTHENTICATE arrives a round trip later. Without it the
	// hashcat line carries a zeroed challenge and cannot be cracked.
	var serverChallenge [8]byte
	for i := 0; i < 4; i++ { // bounded: at most a few round trips
		buf, err := t.readMsg()
		if err != nil || len(buf) < 64 {
			return
		}
		command := binary.LittleEndian.Uint16(buf[12:14])
		sessionID := binary.LittleEndian.Uint64(buf[40:48])
		if command != 0x01 { // SMB2 SESSION_SETUP only
			return
		}
		secBlob, ok := smb2SecurityBuffer(buf)
		if !ok {
			return
		}

		switch {
		case IsNegotiate(secBlob):
			challengeMsg, chal, err := BuildChallenge(id)
			if err != nil {
				return
			}
			serverChallenge = chal
			reply := buildSMB2StatusReply(0xC0000016, sessionID|1, challengeMsg) // MORE_PROCESSING_REQUIRED
			if err := t.writeMsg(reply); err != nil {
				return
			}

		case IsAuthenticate(secBlob):
			msg := findNTLMBlob(secBlob)
			auth, err := ParseAuthenticate(msg)
			if err != nil {
				log.Printf("[smb] auth parse failed from %s: %v", remoteIP(t.conn), err)
				return
			}
			auth.Challenge = serverChallenge
			line := HashcatLine(auth)
			log.Printf("[smb] captured credentials user=%q domain=%q host=%q from %s",
				auth.Username, auth.Domain, auth.Host, remoteIP(t.conn))
			report(Trigger{
				Sensor:   "smb",
				TokenID:  tokenID,
				Severity: "high",
				Detail: map[string]interface{}{
					"event":     "ntlm_credentials",
					"source_ip": remoteIP(t.conn),
					"username":  auth.Username,
					"domain":    auth.Domain,
					"host":      auth.Host,
					"hashcat":   line,
				},
				SeenAt: time.Now().UTC(),
			})
			fail := buildSMB2StatusReply(0xC000006D, sessionID|1, nil) // LOGON_FAILURE
			_ = t.writeMsg(fail)
			return
		default:
			return
		}
	}
}

// Where an SMB2 SESSION_SETUP request (MS-SMB2 2.2.5) keeps its security
// buffer: after the 64-byte header come StructureSize (2), Flags (1),
// SecurityMode (1), Capabilities (4) and Channel (4), then the buffer's
// offset and length, two bytes each. The offset counts from the start of
// the header.
const (
	smb2SecBufOffsetAt = 76
	smb2SecBufLengthAt = 78
)

// smb2SecurityBuffer returns the security buffer of an SMB2 SESSION_SETUP
// request. ok is false when the message is too short to hold the fields,
// or the range they give starts inside the header or leaves the message.
func smb2SecurityBuffer(msg []byte) (blob []byte, ok bool) {
	if len(msg) < smb2SecBufLengthAt+2 {
		return nil, false
	}
	off := int(binary.LittleEndian.Uint16(msg[smb2SecBufOffsetAt:]))
	n := int(binary.LittleEndian.Uint16(msg[smb2SecBufLengthAt:]))
	if off < 64 || off+n > len(msg) {
		return nil, false
	}
	return msg[off : off+n], true
}

// readNetBIOSMessage reads one NetBIOS-framed SMB message.
func readNetBIOSMessage(conn net.Conn) ([]byte, error) {
	nb := make([]byte, 4)
	if _, err := io.ReadFull(conn, nb); err != nil {
		return nil, err
	}
	length := int(nb[1])<<16 | int(nb[2])<<8 | int(nb[3])
	if length <= 0 || length > 16*1024 {
		return nil, fmt.Errorf("bad NetBIOS length %d", length)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeNetBIOS(conn net.Conn, msg []byte) error {
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	totalLen := len(msg)
	hdr := []byte{0x00, byte(totalLen >> 16), byte(totalLen >> 8), byte(totalLen)}
	_, err := conn.Write(append(hdr, msg...))
	return err
}

// buildSMB2StatusReply constructs a bare SMB2 reply with a status and an
// optional security blob (used for session setup flows).
func buildSMB2StatusReply(status uint32, sessionID uint64, blob []byte) []byte {
	const secOffset = 72
	out := make([]byte, 64)
	copy(out[0:4], "\xfeSMB")
	binary.LittleEndian.PutUint16(out[4:6], 64)
	binary.LittleEndian.PutUint32(out[8:12], status)
	binary.LittleEndian.PutUint16(out[12:14], 0x01) // SESSION_SETUP

	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:2], 9) // StructureSize
	if blob != nil {
		binary.LittleEndian.PutUint16(body[4:6], secOffset)
		binary.LittleEndian.PutUint16(body[6:8], uint16(len(blob)))
	}
	out = append(out, body...)
	binary.LittleEndian.PutUint64(out[40:48], sessionID)
	out = append(out, blob...)
	return out
}

// buildSMB2NegotiateResponse returns header(64) + fixed body(64) + SPNEGO/NTLM
// token, per MS-SMB2 2.2.4. Enough for scanners to attempt session setup.
func buildSMB2NegotiateResponse(id Identity) []byte {
	hdr := make([]byte, 64)
	copy(hdr[0:4], "\xfeSMB")
	hdr[4] = 64   // StructureSize
	hdr[6] = 0x01 // Flags: SERVER_TO_REDIR

	body := make([]byte, 64)
	binary.LittleEndian.PutUint16(body[0:2], 65) // StructureSize
	// MS-SMB2 2.2.4: 0x0002 is SMB2_NEGOTIATE_SIGNING_REQUIRED (0x0001 is
	// SMB2_NEGOTIATE_SIGNING_ENABLED). The comment here used to say
	// "signing disabled", the opposite of what the value means.
	binary.LittleEndian.PutUint16(body[2:4], 0x02)   // SecurityMode: signing required
	binary.LittleEndian.PutUint16(body[4:6], 0x0202) // Dialect 2.0.2
	// ServerGuid: previously never written, so every deployment shipped the
	// same 16 zero bytes. No real server does.
	copy(body[8:24], id.GUID[:])
	binary.LittleEndian.PutUint32(body[24:28], 0x00000001) // Capabilities: DFS
	binary.LittleEndian.PutUint32(body[28:32], 8192)       // MaxTransactionSize
	binary.LittleEndian.PutUint32(body[32:36], 65536)      // MaxReadSize
	binary.LittleEndian.PutUint32(body[36:40], 65536)      // MaxWriteSize
	copy(body[40:48], filetimeNow())
	binary.LittleEndian.PutUint16(body[48:50], 128) // SecurityBufferOffset

	token := ntlmSpnegoPlaceholder()
	binary.LittleEndian.PutUint16(body[50:52], uint16(len(token)))

	out := append(hdr, body...)
	return append(out, token...)
}

// ntlmSpnegoPlaceholder: minimal SPNEGO response advertising NTLMSSP.
func ntlmSpnegoPlaceholder() []byte {
	inner := []byte{
		0xa0, 0x03, 0x02, 0x01, 0x00, // negResult: accept-completed
		0xa1, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a, // NTLM OID
		0xa2, 0x06, 0x04, 0x04, 'N', 'T', 'L', 'M', // mech token
	}
	body := append([]byte{0x30, byte(len(inner))}, inner...)
	return append([]byte{0xa1, byte(len(body))}, body...)
}

var _ = fmt.Sprintf
