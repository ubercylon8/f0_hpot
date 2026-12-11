// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"log"
	"net"
	"time"
)

// RDPSensor: low-interaction RDP honeypot on :3389. It parses the X.224
// Connection Request (which carries the protocols the client offers and,
// from mstsc and most tools, the user name in the mstshash cookie),
// answers with a Connection Confirm that selects CredSSP or TLS when it
// can, and on CredSSP captures the NTLM exchange (rdp_credssp.go).
type RDPSensor struct{}

func (RDPSensor) Name() string { return "rdp" }

func (RDPSensor) Start(ctx context.Context, cfg map[string]interface{}, report Reporter) error {
	port := intVal(cfg, "port", 3389)
	tokenID := str(cfg, "token_id", "")
	id := Resolve(cfg, "rdp")
	log.Printf("[rdp] identity: persona=%s computer=%s cn=%s", id.Persona.ID, id.NBComputer, id.DNSHostname)
	// The key and certificate are loaded once per sensor generation, never
	// per connection: an RSA-2048 keygen costs ~100ms, and NLA is the
	// common path. They live in the state directory, so the sensor
	// presents the same certificate across restarts, as a real host does.
	cert, err := rdpCertificate(sensorKeys(), sensorKeyName("rdp", port, "pem"), id, time.Now())
	if err != nil {
		log.Printf("[rdp] no certificate (%v); NLA credential capture disabled", err)
		cert = nil
	}
	handle := func(conn net.Conn, tokenID string, report Reporter) {
		handleRDPConn(conn, tokenID, id, cert, report)
	}
	return serveTCPSensor(ctx, "rdp", port, tokenID, handle, report)
}

// rdpMaxPDU is the largest Connection Request PDU the sensor reads.
const rdpMaxPDU = 1024

// rdpTLSPause is how long the sensor waits after the Connection Confirm
// before starting TLS; tests shorten it.
var rdpTLSPause = 200 * time.Millisecond

// rdpAfterTLS sees each connection once TLS is up, before the sensor reads
// from it; tests record through it.
var rdpAfterTLS = func(c net.Conn) net.Conn { return c }

// Protocol bits of RDP_NEG_REQ.requestedProtocols (MS-RDPBCGR 2.2.1.1.1)
// and RDP_NEG_RSP.selectedProtocol (MS-RDPBCGR 2.2.1.2.1), failure codes
// of RDP_NEG_FAILURE (MS-RDPBCGR 2.2.1.2.2), and the cap on a reported
// cookie user name.
const (
	rdpProtocolSSL      = 0x1
	rdpProtocolHybrid   = 0x2
	rdpProtocolRDSTLS   = 0x4
	rdpProtocolHybridEx = 0x8
	rdpProtocolRDSAAD   = 0x10

	rdpFailSSLRequiredByServer = 0x00000001
	rdpFailSSLCertNotOnServer  = 0x00000003

	rdpMaxCookieUser = 64
)

// rdpProtocolNames names each requestedProtocols bit, in bit order, as
// requested_protocols reports it.
var rdpProtocolNames = []struct {
	bit  uint32
	name string
}{
	{rdpProtocolSSL, "tls"},
	{rdpProtocolHybrid, "credssp"},
	{rdpProtocolRDSTLS, "rdstls"},
	{rdpProtocolHybridEx, "credssp_ex"},
	{rdpProtocolRDSAAD, "rdsaad"},
}

// rdpCR is what the sensor keeps of an X.224 Connection Request.
type rdpCR struct {
	CookieUser   string // from mstshash; at most 64 bytes, bytes outside 0x20–0x7e shown as '?'; "" when absent
	RoutingToken bool   // a "Cookie: msts=" line was present; its value is not kept
	SrcRef       [2]byte
	HasNegReq    bool
	Protocols    uint32
}

var (
	rdpCookiePrefix  = []byte("Cookie: ")
	rdpMstshash      = []byte("Cookie: mstshash=")
	rdpRoutingPrefix = []byte("Cookie: msts=")
	rdpCRLF          = []byte("\r\n")
)

// parseRDPConnectionRequest reads a whole TPKT-framed X.224 Connection
// Request (MS-RDPBCGR 2.2.1.1):
//
//	0  TPKT: 03 00, then the PDU's length, big-endian
//	4  LI: the length of the X.224 part after this byte
//	5  code: 0xE0 in the high nibble
//	6  DST-REF, 8 SRC-REF, 10 class
//	11 variable part: an optional cookie line, an optional RDP_NEG_REQ,
//	   then an optional correlation structure, which is ignored
//
// It is false for anything that is not one.
func parseRDPConnectionRequest(pdu []byte) (rdpCR, bool) {
	var req rdpCR
	if len(pdu) < 11 || pdu[0] != 3 {
		return req, false
	}
	length := int(binary.BigEndian.Uint16(pdu[2:4]))
	if length != len(pdu) || length < 11 || length > rdpMaxPDU {
		return req, false
	}
	li := int(pdu[4])
	if li < 6 || li+5 > len(pdu) {
		return req, false
	}
	if pdu[5]&0xf0 != 0xe0 {
		return req, false
	}
	copy(req.SrcRef[:], pdu[8:10])

	rest := pdu[11 : 5+li]
	if bytes.HasPrefix(rest, rdpCookiePrefix) {
		end := bytes.Index(rest, rdpCRLF)
		if end < 0 {
			return req, false
		}
		line := rest[:end]
		switch {
		case bytes.HasPrefix(line, rdpMstshash):
			req.CookieUser = rdpPrintable(line[len(rdpMstshash):], rdpMaxCookieUser)
		case bytes.HasPrefix(line, rdpRoutingPrefix):
			req.RoutingToken = true
		}
		rest = rest[end+len(rdpCRLF):]
	}
	if len(rest) >= 8 && rest[0] == 0x01 && rest[2] == 0x08 && rest[3] == 0x00 {
		req.HasNegReq = true
		req.Protocols = binary.LittleEndian.Uint32(rest[4:8])
	}
	return req, true
}

// rdpPrintable is at most max bytes of b with every byte outside
// 0x20–0x7e replaced by '?'.
func rdpPrintable(b []byte, max int) string {
	if len(b) > max {
		b = b[:max]
	}
	out := make([]byte, len(b))
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		out[i] = c
	}
	return string(out)
}

// rdpSelect picks the protocol the Connection Confirm selects, or the
// failure it reports when none can be: CredSSP over TLS, then TLS; both
// need the certificate. PROTOCOL_HYBRID_EX is never selected.
func rdpSelect(req rdpCR, haveCert bool) (selected uint32, failure uint32) {
	switch {
	case !haveCert && req.Protocols&(rdpProtocolSSL|rdpProtocolHybrid) != 0:
		return 0, rdpFailSSLCertNotOnServer
	case req.Protocols&rdpProtocolHybrid != 0:
		return rdpProtocolHybrid, 0
	case req.Protocols&rdpProtocolSSL != 0:
		return rdpProtocolSSL, 0
	default:
		return 0, rdpFailSSLRequiredByServer
	}
}

// rdpConnectionConfirm is the X.224 Connection Confirm answering req
// (MS-RDPBCGR 2.2.1.2): DST-REF echoes the client's SRC-REF, the
// server's SRC-REF is 12 34. A request with an RDP_NEG_REQ gets an
// RDP_NEG_RSP for the selected protocol or, with none selected, an
// RDP_NEG_FAILURE; one without gets the bare confirm.
func rdpConnectionConfirm(req rdpCR, selected, failure uint32) []byte {
	if !req.HasNegReq {
		return []byte{0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, req.SrcRef[0], req.SrcRef[1], 0x12, 0x34, 0x00}
	}
	cc := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, req.SrcRef[0], req.SrcRef[1], 0x12, 0x34, 0x00}
	if selected != 0 {
		// RDP_NEG_RSP. The flags are what Windows Server 2016 and later
		// send; a client ignores bits it does not know.
		cc = append(cc, 0x02, 0x1f, 0x08, 0x00)
		return binary.LittleEndian.AppendUint32(cc, selected)
	}
	cc = append(cc, 0x03, 0x00, 0x08, 0x00) // RDP_NEG_FAILURE
	return binary.LittleEndian.AppendUint32(cc, failure)
}

func handleRDPConn(conn net.Conn, tokenID string, id Identity, cert *tls.Certificate, report Reporter) {
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	// TPKT header: version(1)=3, reserved(1), length(2 BE)
	tpkt := make([]byte, 4)
	if _, err := io.ReadFull(conn, tpkt); err != nil || tpkt[0] != 3 {
		return
	}
	// The header announces the whole PDU's length. It must cover at least
	// a Connection Request (4 + 7 bytes) and fit the buffer, and every byte
	// it announces must arrive: a client that stops early is dropped, not
	// reported from a partial payload.
	length := int(binary.BigEndian.Uint16(tpkt[2:4]))
	if length < 11 || length > rdpMaxPDU {
		return
	}
	pdu := make([]byte, length)
	copy(pdu, tpkt)
	if _, err := io.ReadFull(conn, pdu[4:]); err != nil {
		return
	}
	req, ok := parseRDPConnectionRequest(pdu)
	if !ok {
		return
	}

	selected, failure := rdpSelect(req, cert != nil)
	requested := []string{}
	for _, p := range rdpProtocolNames {
		if req.Protocols&p.bit != 0 {
			requested = append(requested, p.name)
		}
	}
	detail := map[string]interface{}{
		"event":               "connection_request",
		"source_ip":           remoteIP(conn),
		"requested_protocols": requested,
		"selected":            "none",
	}
	if req.CookieUser != "" {
		detail["cookie_user"] = req.CookieUser
	}
	if req.RoutingToken {
		detail["routing_cookie"] = true
	}
	// A client that offers no NLA is the rarer one, so it is high.
	severity := "high"
	switch selected {
	case rdpProtocolHybrid:
		detail["selected"] = "credssp"
		severity = "medium"
	case rdpProtocolSSL:
		detail["selected"] = "tls"
		severity = "medium"
	}
	log.Printf("[rdp] connection request from %s user=%q requested=%v selected=%v",
		detail["source_ip"], req.CookieUser, requested, detail["selected"])
	report(Trigger{
		Sensor:   "rdp",
		TokenID:  tokenID,
		Severity: severity,
		Detail:   detail,
		SeenAt:   time.Now().UTC(),
	})

	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(rdpConnectionConfirm(req, selected, failure)); err != nil {
		return
	}
	if !req.HasNegReq || selected == 0 {
		return
	}

	time.Sleep(rdpTLSPause)
	tlsConn := upgradeRDPToTLS(conn, cert)
	if tlsConn == nil {
		return
	}
	tlsConn = rdpAfterTLS(tlsConn)
	if selected == rdpProtocolHybrid {
		handleRDPCredSSP(tlsConn, tokenID, id, report)
		return
	}
	// TLS alone carries no credential the sensor can take: read at most
	// the client's next PDU, so it sees a server that listened, and close.
	defer tlsConn.Close()
	tlsConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(tlsConn, hdr); err != nil || hdr[0] != 3 {
		return
	}
	if n := int(binary.BigEndian.Uint16(hdr[2:4])); n > 4 && n <= rdpMaxPDU {
		_, _ = io.CopyN(io.Discard, tlsConn, int64(n-4))
	}
}
