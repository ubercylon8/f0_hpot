// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"encoding/binary"
	"fmt"
	"log"
	"strings"
	"time"
)

// The SMB2 server (MS-SMB2): negotiation up to dialect 2.1, one NTLM
// exchange in SESSION_SETUP, and, when a share is configured, a guest
// session for the commands that serve it. Every command a connection
// sends is read from frames the transport bounds to smbMaxFrame.

// SMB2 commands (MS-SMB2 2.2.1.2).
const (
	smb2Negotiate      = 0x0000
	smb2SessionSetup   = 0x0001
	smb2CommandsKnown  = 0x0013 // OPLOCK_BREAK is the last, 0x0012
	smb2HeaderSize     = 64
	smb2FlagsResponse  = 0x00000001
	smb2FlagsRelated   = 0x00000004
	smb2MaxDialects    = 64
	smb2MaxCreditGrant = 32
)

// NTSTATUS values the SMB2 server answers with.
const (
	statusInvalidParameter   = 0xC000000D
	statusNotSupported       = 0xC00000BB
	statusUserSessionDeleted = 0xC0000203
)

// SESSION_SETUP response SessionFlags (MS-SMB2 2.2.6).
const (
	smb2SessionFlagIsGuest = 0x0001
	smb2SessionFlagIsNull  = 0x0002
)

var smb2CommandNames = [smb2CommandsKnown]string{
	"NEGOTIATE", "SESSION_SETUP", "LOGOFF", "TREE_CONNECT", "TREE_DISCONNECT",
	"CREATE", "CLOSE", "FLUSH", "READ", "WRITE", "LOCK", "IOCTL", "CANCEL",
	"ECHO", "QUERY_DIRECTORY", "CHANGE_NOTIFY", "QUERY_INFO", "SET_INFO",
	"OPLOCK_BREAK",
}

func smb2CommandName(cmd uint16) string {
	if int(cmd) < len(smb2CommandNames) {
		return smb2CommandNames[cmd]
	}
	return fmt.Sprintf("0x%04x", cmd)
}

// smb2MaxCompound is the most commands one frame may chain.
const smb2MaxCompound = 16

// smb2MaxRequests is the most commands served on one connection.
const smb2MaxRequests = 4096

// smb2MaxSummary is the most entries each list of the connection's summary
// line keeps.
const smb2MaxSummary = 32

// smb2Request is one command of a frame.
type smb2Request struct {
	Command       uint16
	CreditRequest uint16
	Flags         uint32
	MessageID     uint64
	TreeID        uint32
	SessionID     uint64
	Msg           []byte // this command from its header to the next command or the end of the frame
}

// smb2Result is what a command's handler decided.
type smb2Result struct {
	Status  uint32
	Body    []byte // nil: the 9-byte error body
	Data    []byte // written after Body, not copied before the reply frame is built: a READ's bytes
	TreeID  uint32
	FileID  [16]byte // set by a successful CREATE; a related command reads it (Task 7)
	HasFile bool
	Close   bool // close the connection after writing
	NoReply bool // CANCEL
}

// parseSMB2Frame splits a frame into its commands (MS-SMB2 3.3.5.2.7). It
// is false for a command shorter than the header or without the SMB2
// protocol id, a NextCommand below 64, not a multiple of 8 or past the
// frame, and more than smb2MaxCompound commands.
func parseSMB2Frame(frame []byte) ([]smb2Request, bool) {
	var reqs []smb2Request
	for off := 0; ; {
		rest := frame[off:]
		if len(rest) < smb2HeaderSize || string(rest[0:4]) != "\xfeSMB" || len(reqs) == smb2MaxCompound {
			return nil, false
		}
		next := binary.LittleEndian.Uint32(rest[20:24])
		msg := rest
		if next != 0 {
			if next < smb2HeaderSize || next%8 != 0 || uint64(next) > uint64(len(rest)) {
				return nil, false
			}
			msg = rest[:next]
		}
		reqs = append(reqs, smb2Request{
			Command:       binary.LittleEndian.Uint16(rest[12:14]),
			CreditRequest: binary.LittleEndian.Uint16(rest[14:16]),
			Flags:         binary.LittleEndian.Uint32(rest[16:20]),
			MessageID:     binary.LittleEndian.Uint64(rest[24:32]),
			TreeID:        binary.LittleEndian.Uint32(rest[36:40]),
			SessionID:     binary.LittleEndian.Uint64(rest[40:48]),
			Msg:           msg,
		})
		if next == 0 {
			return reqs, true
		}
		off += int(next)
	}
}

// smb2ErrorBody is the error response body (MS-SMB2 2.2.2): StructureSize
// 9, no error contexts, ByteCount 0, one byte of ErrorData.
var smb2ErrorBody = []byte{0x09, 0, 0, 0, 0, 0, 0, 0, 0}

// smb2Response renders the response to req: the header (MS-SMB2 2.2.1.2)
// and res's body. CreditCharge, MessageId and bytes 32-35 are the
// request's; message ids are echoed, not checked against a credit window.
func smb2Response(req smb2Request, res smb2Result, sessionID uint64) []byte {
	return appendSMB2Response(make([]byte, 0, smb2ResponseSize(res)), req, res, sessionID)
}

// smb2ResponseSize is the length of the response carrying res.
func smb2ResponseSize(res smb2Result) int {
	body := res.Body
	if body == nil {
		body = smb2ErrorBody
	}
	return smb2HeaderSize + len(body) + len(res.Data)
}

// appendSMB2Response appends to dst the response to req (smb2Response)
// and answers the extended slice.
func appendSMB2Response(dst []byte, req smb2Request, res smb2Result, sessionID uint64) []byte {
	body := res.Body
	if body == nil {
		body = smb2ErrorBody
	}
	start := len(dst)
	dst = append(dst, make([]byte, smb2HeaderSize)...)
	out := dst[start:]
	copy(out[0:4], "\xfeSMB")
	binary.LittleEndian.PutUint16(out[4:6], smb2HeaderSize)
	if len(req.Msg) >= smb2HeaderSize {
		copy(out[6:8], req.Msg[6:8])     // CreditCharge
		copy(out[32:36], req.Msg[32:36]) // Reserved (ProcessId)
	}
	binary.LittleEndian.PutUint32(out[8:12], res.Status)
	binary.LittleEndian.PutUint16(out[12:14], req.Command)
	binary.LittleEndian.PutUint16(out[14:16], min(max(req.CreditRequest, 1), smb2MaxCreditGrant))
	binary.LittleEndian.PutUint32(out[16:20], smb2FlagsResponse|req.Flags&smb2FlagsRelated)
	binary.LittleEndian.PutUint64(out[24:32], req.MessageID)
	binary.LittleEndian.PutUint32(out[36:40], res.TreeID)
	binary.LittleEndian.PutUint64(out[40:48], sessionID)
	dst = append(dst, body...)
	return append(dst, res.Data...)
}

// joinSMB2Responses chains responses into one frame: every response but
// the last is padded to 8 bytes and its NextCommand set to its padded
// length.
func joinSMB2Responses(rs [][]byte) []byte {
	var out []byte
	for i, r := range rs {
		start := len(out)
		out = append(out, r...)
		if i < len(rs)-1 && len(r) >= smb2HeaderSize {
			out = smb2Chain(out, start)
		}
	}
	return out
}

// smb2Chain pads the response that starts at start, the last in out, to
// 8 bytes and sets its NextCommand to its padded length: another follows.
func smb2Chain(out []byte, start int) []byte {
	for (len(out)-start)%8 != 0 {
		out = append(out, 0)
	}
	binary.LittleEndian.PutUint32(out[start+20:start+24], uint32(len(out)-start))
	return out
}

// smb2Answer is a command of a frame and what its handler decided.
type smb2Answer struct {
	req smb2Request
	res smb2Result
	sid uint64
}

// smb2ReplyFrame builds the reply to a frame's answers once, in one
// buffer sized for them, with the transport's room before it
// (writeFrame): a READ's bytes are copied once, from the file into it.
func smb2ReplyFrame(answers []smb2Answer) []byte {
	size := smbFrameRoom
	for _, a := range answers {
		size += smb2ResponseSize(a.res) + 7
	}
	out := make([]byte, smbFrameRoom, size)
	last := -1
	for _, a := range answers {
		if last >= 0 {
			out = smb2Chain(out, last)
		}
		last = len(out)
		out = appendSMB2Response(out, a.req, a.res, a.sid)
	}
	return out
}

// smb2PickDialect chooses 2.1 when the client offers it, else 2.0.2.
func smb2PickDialect(dialects []uint16) (uint16, bool) {
	has := func(d uint16) bool {
		for _, x := range dialects {
			if x == d {
				return true
			}
		}
		return false
	}
	switch {
	case has(0x0210):
		return 0x0210, true
	case has(0x0202):
		return 0x0202, true
	}
	return 0, false
}

// smb2NegotiateBody is the NEGOTIATE response body (MS-SMB2 2.2.4): 64
// fixed bytes, then the server's SPNEGO NegTokenInit at offset 128 from the
// header. Signing is enabled and not required; no capability is claimed
// (no DFS, leasing, large MTU or encryption).
func smb2NegotiateBody(id Identity, dialect uint16) []byte {
	token := spnegoServerInit()
	b := make([]byte, 64, 64+len(token))
	binary.LittleEndian.PutUint16(b[0:2], 65)     // StructureSize
	binary.LittleEndian.PutUint16(b[2:4], 0x0001) // SecurityMode: signing enabled
	binary.LittleEndian.PutUint16(b[4:6], dialect)
	copy(b[8:24], id.GUID[:])                      // ServerGuid
	binary.LittleEndian.PutUint32(b[24:28], 0)     // Capabilities
	binary.LittleEndian.PutUint32(b[28:32], 65536) // MaxTransactSize
	binary.LittleEndian.PutUint32(b[32:36], 65536) // MaxReadSize
	binary.LittleEndian.PutUint32(b[36:40], 65536) // MaxWriteSize
	copy(b[40:48], filetimeNow())                  // SystemTime; ServerStartTime 0
	binary.LittleEndian.PutUint16(b[56:58], smb2HeaderSize+64)
	binary.LittleEndian.PutUint16(b[58:60], uint16(len(token)))
	return append(b, token...)
}

// smb2Conn is one SMB2 connection's state.
type smb2Conn struct {
	t       *smbTransport
	id      Identity
	tokenID string
	report  Reporter
	cfg     smbConfig
	ip      string

	dialect    uint16 // 0 until NEGOTIATE is answered
	sessionID  uint64 // given with the first challenge, kept for the connection
	authed     bool
	user       string
	domain     string
	challenge  [8]byte
	challenged bool
	// mechSelected: a SPNEGO reply has named NTLMSSP already.
	mechSelected bool

	share smb2Share // trees, handles and report counts (smb2_tree.go)

	creds     smbCredentials
	commands  []string // names in first-seen order, for the summary line
	notServed []string
	// readLeft is what the READs of the frame being answered may still
	// serve: smb2MaxRead for the frame together.
	readLeft uint64
}

func newSMB2Conn(t *smbTransport, tokenID string, id Identity, cfg smbConfig, report Reporter) *smb2Conn {
	return &smb2Conn{t: t, id: id, tokenID: tokenID, report: report, cfg: cfg, ip: remoteIP(t.conn)}
}

// answerSMB1Negotiate answers an SMB1 NEGOTIATE that offers SMB2 with an
// SMB2 NEGOTIATE response (MS-SMB2 3.3.5.3.1): dialect 0x02FF after
// "SMB 2.???", when the client goes on with an SMB2 NEGOTIATE of its own,
// else 2.0.2, which ends negotiation. It is false when the write fails.
func (c *smb2Conn) answerSMB1Negotiate(wildcard bool) bool {
	dialect := uint16(0x0202)
	if wildcard {
		dialect = 0x02FF
	} else {
		c.dialect = dialect
	}
	c.seen(smb2Negotiate)
	resp := smb2Response(smb2Request{Command: smb2Negotiate}, smb2Result{Body: smb2NegotiateBody(c.id, dialect)}, 0)
	return c.t.writeMsg(resp) == nil
}

// serveSMB2 serves a connection's SMB2 frames: first, the NEGOTIATE frame,
// or nil after an answer to SMB1, then each frame read with the transport.
// It stops on a transport error, a frame parseSMB2Frame refuses, a result
// with Close, or smb2MaxRequests commands, and logs the connection's
// summary when it ends.
func serveSMB2(c *smb2Conn, first []byte) {
	defer func() {
		c.logSummary()
		c.creds.reportTruncated(c.report, c.tokenID, c.ip)
		c.reportUnreported()
	}()
	frame := first
	served := 0
	var answers []smb2Answer
	for {
		if frame == nil {
			f, err := c.t.readMsg(c.cfg.idle())
			if err != nil {
				return
			}
			frame = f
		}
		reqs, ok := parseSMB2Frame(frame)
		frame = nil
		if !ok {
			return
		}
		answers = answers[:0]
		var prev *smb2Result
		stop := false
		c.readLeft = smb2MaxRead
		for _, req := range reqs {
			if served == smb2MaxRequests {
				stop = true
				break
			}
			served++
			c.seen(req.Command)
			res := c.handle(req, prev)
			if !res.NoReply {
				answers = append(answers, smb2Answer{req, res, c.responseSessionID(req)})
			}
			if req.Command != smb2Cancel {
				// A CANCEL is no command a related one can follow.
				prev = &res
			}
			if res.Close {
				stop = true
				break
			}
		}
		if len(answers) > 0 {
			err := c.t.writeFrame(smb2ReplyFrame(answers))
			clear(answers) // the bytes they point at are the reply's now
			if err != nil {
				return
			}
		}
		if stop {
			return
		}
	}
}

// responseSessionID is the SessionId a response carries: none for
// NEGOTIATE, the connection's for SESSION_SETUP (whose first request has
// none yet) and for a related command (which inherits it), the request's
// otherwise.
func (c *smb2Conn) responseSessionID(req smb2Request) uint64 {
	switch {
	case req.Command == smb2Negotiate:
		return 0
	case req.Command == smb2SessionSetup, req.Flags&smb2FlagsRelated != 0:
		return c.sessionID
	}
	return req.SessionID
}

// handle serves one command. prev is the result of the command before it
// in the same frame, nil for the first.
func (c *smb2Conn) handle(req smb2Request, prev *smb2Result) smb2Result {
	if c.dialect == 0 {
		// Negotiation is not done: only a NEGOTIATE may come, and anything
		// else ends the connection (MS-SMB2 3.3.5.2).
		if req.Command != smb2Negotiate {
			return smb2Result{Close: true, NoReply: true}
		}
		return c.negotiate(req)
	}
	switch req.Command {
	case smb2Negotiate:
		// A second NEGOTIATE on a connection ends it (MS-SMB2 3.3.5.3).
		return smb2Result{Close: true, NoReply: true}
	case smb2SessionSetup:
		return c.sessionSetup(req)
	case smb2Cancel:
		// A CANCEL is never answered (MS-SMB2 3.3.5.16); there is nothing
		// pending to cancel.
		return smb2Result{NoReply: true}
	}
	if !c.authed {
		return smb2Result{Status: statusUserSessionDeleted}
	}
	return c.serveShare(req, prev)
}

// negotiate answers an SMB2 NEGOTIATE request (MS-SMB2 2.2.3): DialectCount
// at 66, the dialects from 100.
func (c *smb2Conn) negotiate(req smb2Request) smb2Result {
	m := req.Msg
	if len(m) < smb2HeaderSize+36 {
		return smb2Result{Close: true, NoReply: true}
	}
	count := int(binary.LittleEndian.Uint16(m[66:68]))
	if count > smb2MaxDialects || len(m) < 100+2*count {
		return smb2Result{Close: true, NoReply: true}
	}
	if count == 0 {
		// Fail the request (MS-SMB2 3.3.5.3.1); negotiation is still open.
		return smb2Result{Status: statusInvalidParameter}
	}
	dialects := make([]uint16, count)
	for i := range dialects {
		dialects[i] = binary.LittleEndian.Uint16(m[100+2*i:])
	}
	dialect, ok := smb2PickDialect(dialects)
	if !ok {
		return smb2Result{Status: statusNotSupported, Close: true}
	}
	c.dialect = dialect
	return smb2Result{Body: smb2NegotiateBody(c.id, dialect)}
}

// sessionSetup runs the NTLM exchange (MS-SMB2 3.3.5.5): a NEGOTIATE gets
// the challenge, an AUTHENTICATE is reported and then refused, or admitted
// as a guest when a share is configured.
func (c *smb2Conn) sessionSetup(req smb2Request) smb2Result {
	blob, ok := smb2SecurityBuffer(req.Msg)
	if !ok {
		return smb2Result{Status: statusInvalidParameter, Close: true}
	}
	wrapped := spnegoWrapped(blob)
	switch {
	case IsNegotiate(blob):
		msg, chal, err := BuildChallenge(c.id)
		if err != nil {
			return smb2Result{Status: statusInvalidParameter, Close: true}
		}
		c.challenge, c.challenged = chal, true
		switch {
		case wrapped && c.mechSelected:
			// Only the first reply names the mechanism (RFC 4178 4.2.2).
			msg = spnegoContinue(msg)
		case wrapped:
			msg = spnegoChallenge(msg)
			c.mechSelected = true
		}
		return c.sessionSetupReply(statusMoreProcessing, 0, msg)

	case wrapped && findNTLMBlob(blob) == nil:
		// A NegTokenInit that names its mechanisms and carries no NTLM
		// token: select NTLMSSP and ask for its first message.
		c.mechSelected = true
		return c.sessionSetupReply(statusMoreProcessing, 0, spnegoSelectNTLM())

	case IsAuthenticate(blob):
		auth, err := ParseAuthenticate(findNTLMBlob(blob))
		if err != nil {
			log.Printf("[smb] auth parse failed from %s: %v", c.ip, err)
			return smb2Result{Status: statusInvalidParameter, Close: true}
		}
		auth.Challenge = c.challenge
		// What the connection keeps for later reports, and what this one
		// carries, is the cleaned name; the line is built from the names
		// as sent, so that it cracks.
		user, domain, host := reportName(auth.Username), reportName(auth.Domain), reportName(auth.Host)
		if c.creds.take() {
			line := ""
			if c.challenged {
				// Without a challenge of ours the responses answer nothing
				// hashcat can be given.
				line = reportableHashcatLine(auth)
			}
			log.Printf("[smb] captured credentials user=%q domain=%q host=%q from %s",
				user, domain, host, c.ip)
			c.report(Trigger{
				Sensor:   "smb",
				TokenID:  c.tokenID,
				Severity: "high",
				Detail: withHashcat(map[string]interface{}{
					"event":     "ntlm_credentials",
					"source_ip": c.ip,
					"username":  user,
					"domain":    domain,
					"host":      host,
				}, line),
				SeenAt: time.Now().UTC(),
			})
		}
		if c.cfg.Share == "" {
			return smb2Result{Status: statusLogonFailure, Close: true}
		}
		flags := uint16(smb2SessionFlagIsGuest)
		if auth.Username == "" && len(auth.NtlmResponse) == 0 {
			flags = smb2SessionFlagIsNull
		}
		c.authed, c.user, c.domain = true, user, domain
		var accept []byte
		if wrapped {
			accept = spnegoAccept()
		}
		return c.sessionSetupReply(0, flags, accept)
	}
	return smb2Result{Status: statusInvalidParameter, Close: true}
}

// sessionSetupReply is a SESSION_SETUP response (MS-SMB2 2.2.6):
// StructureSize 9, SessionFlags, and the security buffer at 72. The
// connection's session id is given with the first one.
func (c *smb2Conn) sessionSetupReply(status uint32, flags uint16, buf []byte) smb2Result {
	if c.sessionID == 0 {
		c.sessionID = smbNewID()
	}
	body := make([]byte, 8, 8+len(buf))
	binary.LittleEndian.PutUint16(body[0:2], 9)
	binary.LittleEndian.PutUint16(body[2:4], flags)
	binary.LittleEndian.PutUint16(body[4:6], smb2HeaderSize+8)
	binary.LittleEndian.PutUint16(body[6:8], uint16(len(buf)))
	return smb2Result{Status: status, Body: append(body, buf...)}
}

// seen records a command for the summary line.
func (c *smb2Conn) seen(cmd uint16) {
	c.commands = addSummary(c.commands, smb2CommandName(cmd))
}

// unserved records a command, or a command's information class, the
// sensor answered without serving it.
func (c *smb2Conn) unserved(what string) {
	c.notServed = addSummary(c.notServed, what)
}

func addSummary(list []string, s string) []string {
	if len(list) > smb2MaxSummary {
		return list
	}
	for _, x := range list {
		if x == s {
			return list
		}
	}
	if len(list) == smb2MaxSummary {
		return append(list, "…")
	}
	return append(list, s)
}

// logSummary logs what the connection asked for and what it was not
// served, once, when it ends.
func (c *smb2Conn) logSummary() {
	notServed := "none"
	if len(c.notServed) > 0 {
		notServed = strings.Join(c.notServed, " ")
	}
	unreported := ""
	for _, n := range []struct {
		what  string
		count int
	}{
		{"credentials", c.creds.unreported},
		{"refusals", c.share.refusalsUnreported},
		{"tree connects", c.share.treesUnreported},
	} {
		if n.count > 0 {
			unreported += fmt.Sprintf("; %s not reported: %d", n.what, n.count)
		}
	}
	log.Printf("[smb] %s commands: %s; not served: %s%s", c.ip, strings.Join(c.commands, " "), notServed, unreported)
}
