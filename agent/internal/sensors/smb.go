// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"regexp"
	"time"
)

// SMBSensor: protocol-aware low-interaction SMB honeypot on :445. It
// answers SMB1 and SMB2 negotiation, runs one NTLM exchange through
// SESSION_SETUP and reports the credentials. Without a share it then
// refuses the logon; with one it admits the client as a guest, for the
// share the later commands serve (smb2.go).
type SMBSensor struct{}

func (SMBSensor) Name() string { return "smb" }

func (SMBSensor) Start(ctx context.Context, cfg map[string]interface{}, report Reporter) error {
	port := intVal(cfg, "port", 445)
	tokenID := str(cfg, "token_id", "")
	// Resolved once and closed over, so the listener's shared handler
	// type stays a plain func(net.Conn, string, Reporter).
	id, smb := smbSensorSetup(cfg, sensorKeys())
	log.Printf("[smb] identity: persona=%s domain=%s computer=%s share=%q files=%d",
		id.Persona.ID, id.NBDomain, id.NBComputer, smb.Share, smb.FS.Len())
	handle := func(conn net.Conn, tokenID string, report Reporter) {
		handleSMBConn(conn, tokenID, id, smb, report)
	}
	total := connTotal
	if smb.Share != "" {
		total = smbShareConnTotal
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}
	log.Printf("[smb] listening on :%d", port)
	return serveListenerFor(ctx, "smb", ln, tokenID, total, handle, report)
}

// smbConfig is what an SMB sensor serves beyond the logon.
type smbConfig struct {
	Share string // "" when none is configured: no session is admitted
	FS    *DecoyFS
	// seed is what the sensor's visible values derive from (smb_seed.go):
	// smbSensorSetup sets it from the key store.
	seed [smbSeedSize]byte
}

// smbShareName is the shape of a configurable share name: no "$" (an
// administrative or IPC share), no path separator, no space.
var smbShareName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

// parseSMBConfig reads cfg["share"] and the decoy files. A share name of
// any other shape is logged and ignored, which leaves the sensor without a
// share.
func parseSMBConfig(cfg map[string]interface{}) smbConfig {
	out := smbConfig{FS: ParseDecoyFiles(cfg)}
	raw, present := cfg["share"]
	if !present {
		return out
	}
	share, _ := raw.(string)
	if !smbShareName.MatchString(share) {
		log.Printf("[smb] share name %q ignored: it must match %s", truncateUTF8(fmt.Sprint(raw), 80), smbShareName)
		return out
	}
	out.Share = share
	return out
}

// smbShareConnTotal is a connection's total when a share is configured; 60 s
// (connTotal) without. A browse that is cut after 60 seconds tells the
// intruder more than it protects.
var smbShareConnTotal = 300 * time.Second

// smbIdle is the read deadline for each message after the first when a
// share is configured; smbIdleNoShare without one, as before there was a
// share to browse.
var (
	smbIdle        = 60 * time.Second
	smbIdleNoShare = 5 * time.Second
)

// idle is how long the sensor waits for a connection's next message.
func (c smbConfig) idle() time.Duration {
	if c.Share != "" {
		return smbIdle
	}
	return smbIdleNoShare
}

// smbNewID returns 8 random non-zero bytes as a session (or file) id;
// tests make it a counter.
var smbNewID = func() uint64 {
	var b [8]byte
	for {
		_, _ = rand.Read(b[:]) // it does not fail: since Go 1.24 it would crash instead
		ok := true
		for _, c := range b {
			ok = ok && c != 0
		}
		id := binary.LittleEndian.Uint64(b[:])
		if ok && id != ^uint64(0) {
			return id
		}
	}
}

// smbMaxCredentialReports is the most credential reports one connection
// makes. Further logons are answered as before and only counted: a client
// that repeats SESSION_SETUP cannot flood the spool.
const smbMaxCredentialReports = 3

// smbCredentials counts a connection's credential reports.
type smbCredentials struct {
	reported, unreported int
	truncatedReported    bool
}

// reportTruncated reports, once, how many credential attempts the
// connection did not report, when there were any. Every SMB path calls it
// as the connection ends.
func (s *smbCredentials) reportTruncated(report Reporter, tokenID, ip string) {
	if s.unreported == 0 || s.truncatedReported {
		return
	}
	s.truncatedReported = true
	report(Trigger{
		Sensor:   "smb",
		TokenID:  tokenID,
		Severity: "medium",
		Detail: map[string]interface{}{
			"event":     "credentials_truncated",
			"count":     s.unreported,
			"source_ip": ip,
		},
		SeenAt: time.Now().UTC(),
	})
}

// take is true while the connection may report one more; otherwise it
// counts the one not reported.
func (s *smbCredentials) take() bool {
	if s.reported < smbMaxCredentialReports {
		s.reported++
		return true
	}
	s.unreported++
	return false
}

// smbMaxFrame is the largest SMB message (NetBIOS frame) the sensor reads.
const smbMaxFrame = 128 << 10

func handleSMBConn(conn net.Conn, tokenID string, id Identity, cfg smbConfig, report Reporter) {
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
	report(Trigger{
		Sensor:   "smb",
		TokenID:  tokenID,
		Severity: "high",
		Detail:   detail,
		SeenAt:   time.Now().UTC(),
	})

	if !isSMB2 {
		// SMB1 path: negotiate + session loop with its own framing.
		handleSMB1(t, buf, tokenID, id, cfg, report)
		return
	}
	serveSMB2(newSMB2Conn(t, tokenID, id, cfg, report), buf)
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
