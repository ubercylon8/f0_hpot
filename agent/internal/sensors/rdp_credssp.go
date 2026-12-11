// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"time"
	"unicode"
)

// CredSSP/NLA credential capture on top of TLS (MS-CSSP):
//
//  1. the client sends a TSRequest carrying an NTLM NEGOTIATE, bare or in
//     SPNEGO
//  2. the sensor answers with an NTLM CHALLENGE in the same wrapping
//  3. the client sends the NTLM AUTHENTICATE (with its pubKeyAuth): it is
//     captured, and the logon is refused
//
// The certificate is the sensor's own (rdp_cert.go). mstsc shows a
// certificate warning; scripted tools skip verification and hand over the
// response.

// tsRequestMax bounds one TSRequest the sensor reads.
const tsRequestMax = 16 << 10

// tsRequest is what the sensor reads from a TSRequest (MS-CSSP 2.2.1).
type tsRequest struct {
	Version   int
	NegoToken []byte // the first token, or nil
}

// readTSRequest reads one TSRequest: tag 0x30, a length in short form or
// as 81 nn or 82 hi lo of at most tsRequestMax, then that many bytes,
// however many reads they take. It returns the whole element.
func readTSRequest(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 2, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != 0x30 {
		return nil, errors.New("tsrequest: not a SEQUENCE")
	}
	n := int(hdr[1])
	switch {
	case hdr[1] < 0x80:
	case hdr[1] == 0x81 || hdr[1] == 0x82:
		hdr = hdr[:2+int(hdr[1]&0x7f)]
		if _, err := io.ReadFull(r, hdr[2:]); err != nil {
			return nil, err
		}
		n = 0
		for _, b := range hdr[2:] {
			n = n<<8 | int(b)
		}
	default:
		return nil, errors.New("tsrequest: unsupported length form")
	}
	if n > tsRequestMax {
		return nil, errors.New("tsrequest: over the size limit")
	}
	out := make([]byte, len(hdr)+n)
	copy(out, hdr)
	if _, err := io.ReadFull(r, out[len(hdr):]); err != nil {
		return nil, err
	}
	return out, nil
}

// tsRequestMaxFields bounds the fields of one TSRequest; MS-CSSP defines
// seven.
const tsRequestMaxFields = 8

// parseTSRequest reads the fields of a TSRequest the sensor uses: version
// [0] and the first of negoTokens [1] (SEQUENCE OF SEQUENCE { [0] OCTET
// STRING }). Other fields are skipped; more than tsRequestMaxFields
// fields, or a malformed one it reads, is false.
func parseTSRequest(b []byte) (tsRequest, bool) {
	var req tsRequest
	tag, body, _, ok := derRead(b)
	if !ok || tag != 0x30 {
		return req, false
	}
	for fields := 0; len(body) > 0; fields++ {
		if fields == tsRequestMaxFields {
			return req, false
		}
		tag, field, rest, ok := derRead(body)
		if !ok {
			return req, false
		}
		body = rest
		switch tag {
		case 0xa0:
			v, ok := derInteger(field)
			if !ok {
				return req, false
			}
			req.Version = v
		case 0xa1:
			tok, ok := firstNegoToken(field)
			if !ok {
				return req, false
			}
			req.NegoToken = tok
		}
	}
	return req, true
}

// derInteger reads an INTEGER element of one to four content bytes.
func derInteger(b []byte) (int, bool) {
	tag, content, _, ok := derRead(b)
	if !ok || tag != 0x02 || len(content) == 0 || len(content) > 4 {
		return 0, false
	}
	v := int32(int8(content[0]))
	for _, c := range content[1:] {
		v = v<<8 | int32(c)
	}
	return int(v), true
}

// firstNegoToken reads the first token of negoTokens; nil when the list
// is empty.
func firstNegoToken(b []byte) ([]byte, bool) {
	tag, list, _, ok := derRead(b)
	if !ok || tag != 0x30 {
		return nil, false
	}
	if len(list) == 0 {
		return nil, true
	}
	tag, item, _, ok := derRead(list)
	if !ok || tag != 0x30 {
		return nil, false
	}
	tag, inner, _, ok := derRead(item)
	if !ok || tag != 0xa0 {
		return nil, false
	}
	tag, tok, _, ok := derRead(inner)
	if !ok || tag != 0x04 {
		return nil, false
	}
	return tok, true
}

// buildTSRequestToken renders
// 30 { a0 { 02 01 v }  a1 { 30 { 30 { a0 { 04 token } } } } }.
func buildTSRequestToken(version int, token []byte) []byte {
	negoTokens := derTLV(0xa1, derTLV(0x30, derTLV(0x30, derTLV(0xa0, derTLV(0x04, token)))))
	return derTLV(0x30, concatBytes(tsRequestVersion(version), negoTokens))
}

// buildTSRequestError renders 30 { a0 { 02 01 v }  a4 { 02 04 status } }.
func buildTSRequestError(version int, status uint32) []byte {
	code := derTLV(0xa4, derTLV(0x02, []byte{byte(status >> 24), byte(status >> 16), byte(status >> 8), byte(status)}))
	return derTLV(0x30, concatBytes(tsRequestVersion(version), code))
}

func tsRequestVersion(version int) []byte {
	return derTLV(0xa0, derTLV(0x02, []byte{byte(version)}))
}

// rdpAnswerVersion is the TSRequest version the sensor answers a client
// with: the client's own, raised to 2 and capped at 6, the newest the
// sensor speaks.
func rdpAnswerVersion(client int) int {
	return min(max(client, 2), 6)
}

func handleRDPCredSSP(tlsConn net.Conn, tokenID string, id Identity, report Reporter) {
	defer tlsConn.Close()
	tlsConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	tlsConn.SetWriteDeadline(time.Now().Add(15 * time.Second))

	// Held across CredSSP round trips: the AUTHENTICATE must be scored
	// against the challenge we issued, or the hashcat line is worthless.
	var serverChallenge [8]byte
	// Once the sensor has selected NTLMSSP in its own reply, later SPNEGO
	// replies carry no supportedMech: only the first reply does (RFC 4178
	// 4.2.2).
	mechSelected := false
	for round := 0; round < 3; round++ {
		raw, err := readTSRequest(tlsConn)
		if err != nil {
			return
		}
		req, ok := parseTSRequest(raw)
		if !ok || req.NegoToken == nil {
			return
		}
		v := rdpAnswerVersion(req.Version)
		wrapped := spnegoWrapped(req.NegoToken)
		msg := findNTLMBlob(req.NegoToken)
		switch {
		case msg == nil && wrapped:
			// The client led with another mechanism: select NTLMSSP and
			// ask for its NEGOTIATE.
			if _, err := tlsConn.Write(buildTSRequestToken(v, spnegoSelectNTLM())); err != nil {
				return
			}
			mechSelected = true
		case IsNegotiate(msg):
			chalMsg, chal, err := BuildChallenge(id)
			if err != nil {
				return
			}
			serverChallenge = chal
			reply := chalMsg
			switch {
			case wrapped && mechSelected:
				reply = spnegoContinue(chalMsg)
			case wrapped:
				reply = spnegoChallenge(chalMsg)
				mechSelected = true
			}
			if _, err := tlsConn.Write(buildTSRequestToken(v, reply)); err != nil {
				return
			}
		case IsAuthenticate(msg):
			auth, err := ParseAuthenticate(msg)
			if err != nil {
				log.Printf("[rdp] credssp parse failed from %s: %v", remoteIP(tlsConn), err)
				return
			}
			auth.Challenge = serverChallenge
			line := HashcatLine(auth)
			user, domain, host := rdpReportName(auth.Username), rdpReportName(auth.Domain), rdpReportName(auth.Host)
			log.Printf("[rdp] captured credentials user=%q domain=%q from %s",
				user, domain, remoteIP(tlsConn))
			report(Trigger{
				Sensor:   "rdp",
				TokenID:  tokenID,
				Severity: "high",
				Detail: withHashcat(map[string]interface{}{
					"event":     "credssp_credentials",
					"source_ip": remoteIP(tlsConn),
					"username":  user,
					"domain":    domain,
					"host":      host,
				}, line),
				SeenAt: time.Now().UTC(),
			})
			// From version 3 a client reads an errorCode; an older one
			// is simply closed on.
			if req.Version >= 3 {
				_, _ = tlsConn.Write(buildTSRequestError(v, statusLogonFailure))
			}
			return
		default:
			return
		}
	}
}

// spnegoContinue is the NegTokenResp carrying the NTLM CHALLENGE once
// NTLMSSP has been selected: negState accept-incomplete and the
// responseToken, without supportedMech, which only the first reply
// carries (RFC 4178 4.2.2).
func spnegoContinue(ntlm []byte) []byte {
	return negTokenResp(negStateField(negStateAcceptIncomplete), derTLV(0xa2, derTLV(0x04, ntlm)))
}

// rdpReportName is a name from an AUTHENTICATE as the report and the log
// carry it: control characters (C0, DEL, C1) and Unicode format
// characters (category Cf: bidirectional overrides, zero-width spaces, the
// byte order mark) shown as '?', at most rdpMaxCookieUser bytes, cut on a
// character boundary.
func rdpReportName(s string) string {
	clean := []rune(s)
	for i, r := range clean {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || unicode.Is(unicode.Cf, r) {
			clean[i] = '?'
		}
	}
	return truncateUTF8(string(clean), rdpMaxCookieUser)
}

// upgradeRDPToTLS wraps an established RDP connection in TLS using the
// sensor's certificate, checked again for this handshake. Returns nil if
// there is no certificate or the handshake fails (client rejected).
func upgradeRDPToTLS(raw net.Conn, cert *rdpCert) net.Conn {
	if cert == nil {
		return nil
	}
	tlsConn := tls.Server(raw, &tls.Config{
		GetCertificate: cert.getCertificate,
	})
	tlsConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		log.Printf("[rdp] tls handshake failed from %s: %v", remoteIP(raw), err)
		return nil
	}
	return tlsConn
}
