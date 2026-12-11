// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"time"
	"unicode/utf16"
)

// The share an SMB2 guest session reaches (MS-SMB2 section 3.3.5, from
// receiving a TREE_CONNECT to receiving a SET_INFO request):
// the configured share and IPC$, a flat set of read-only decoy files.
// Opening, reading and closing a file is served; every write, every pipe
// open, lock, flush and IOCTL is refused and reported. Nothing a client
// sends is stored beyond the connection or served back.

// SMB2 commands the share serves (MS-SMB2 2.2.1.2).
const (
	smb2Logoff         = 0x0002
	smb2TreeConnect    = 0x0003
	smb2TreeDisconnect = 0x0004
	smb2Create         = 0x0005
	smb2Close          = 0x0006
	smb2Flush          = 0x0007
	smb2Read           = 0x0008
	smb2Write          = 0x0009
	smb2Lock           = 0x000a
	smb2Ioctl          = 0x000b
	smb2Cancel         = 0x000c
	smb2Echo           = 0x000d
	smb2QueryDirectory = 0x000e
	smb2ChangeNotify   = 0x000f
	smb2QueryInfo      = 0x0010
	smb2SetInfo        = 0x0011
	smb2OplockBreak    = 0x0012
)

// NTSTATUS values the share answers with.
const (
	statusEndOfFile             = 0xC0000011
	statusInvalidDeviceRequest  = 0xC0000010
	statusAccessDenied          = 0xC0000022
	statusObjectNameNotFound    = 0xC0000034
	statusInsufficientResources = 0xC000009A
	statusFileIsADirectory      = 0xC00000BA
	statusNetworkNameDeleted    = 0xC00000C9
	statusBadNetworkName        = 0xC00000CC
	statusNotADirectory         = 0xC0000103
	statusTooManyOpenedFiles    = 0xC000011F
	statusFileClosed            = 0xC0000128
)

const (
	smb2MaxTrees              = 8          // tree connects held at once
	smb2MaxOpens              = 16         // open handles held at once
	smb2MaxRefusalReports     = 16         // write_refused reports per connection
	smb2MaxTreeConnectReports = 16         // tree_connect reports per connection
	smbWriteAccess            = 0x500D0156 // write data, append, write EA, delete child, write attributes, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE
	smbReadOnlyAccess         = 0x001200A9 // what a tree grants
	smb2MaxPath               = 520        // bytes of a TREE_CONNECT path
	smb2MaxRead               = 65536      // the MaxReadSize NEGOTIATE announces
	smb2ValidateNegotiate     = 0x00140204 // FSCTL_VALIDATE_NEGOTIATE_INFO
	smb2DFSReferrals          = 0x00060194 // FSCTL_DFS_GET_REFERRALS
	smb2DFSReferralsEx        = 0x000601B0 // FSCTL_DFS_GET_REFERRALS_EX
	smbShareReportName        = 80         // bytes of a share name a report carries
	smbIPCShare               = "IPC$"
)

// CREATE request fields (MS-SMB2 2.2.13).
const (
	smbFileOpen          = 1      // CreateDisposition FILE_OPEN
	smbFileOverwriteIf   = 5      // CreateDisposition FILE_OVERWRITE_IF, the last
	smbDirectoryFile     = 0x0001 // CreateOptions FILE_DIRECTORY_FILE
	smbNonDirectoryFile  = 0x0040 // CreateOptions FILE_NON_DIRECTORY_FILE
	smbDeleteOnClose     = 0x1000 // CreateOptions FILE_DELETE_ON_CLOSE
	smbAttributeDir      = 0x10
	smbAttributeArchive  = 0x20
	smbCloseQueryAttrib  = 0x0001 // CLOSE Flags SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB
	smbAllocationQuantum = 4096
)

type smb2Tree struct {
	id  uint32
	ipc bool
}

// smb2Open is an open handle: the share's root or one of its files.
type smb2Open struct {
	id   [16]byte // persistent: a counter from 1; volatile: smbNewID()
	tree uint32
	dir  bool
	file DecoyFile
	// A listing's state (MS-FSA 2.1.5.6.3): the next entry, the pattern
	// kept from the first query, and whether there was one.
	next    int
	pattern string
	scanned bool
}

// smb2Share is a connection's share state, held in its smb2Conn.
type smb2Share struct {
	trees    []smb2Tree
	nextTree uint32
	opens    []*smb2Open
	nextOpen uint64
	// read holds the lowercased names of the files a file_read has been
	// reported for: once per file per connection.
	read map[string]bool

	refusalReports, refusalsUnreported int
	treeReports, treesUnreported       int
	truncatedReported                  bool // refusals_truncated is sent
	listed                             bool // share_listed is sent
}

// smb2Body4 is the 4-byte body of the TREE_DISCONNECT, LOGOFF and ECHO
// responses: StructureSize 4 and a reserved word.
var smb2Body4 = []byte{4, 0, 0, 0}

// failed is true for an NTSTATUS of the error severity.
func failed(status uint32) bool { return status >= 0xC0000000 }

// smbFileTime is t as a FILETIME: 100 ns ticks since 1601-01-01 UTC, 0
// before then.
func smbFileTime(t time.Time) uint64 {
	const unixToFiletime = 11644473600 // seconds from 1601 to 1970
	secs := t.Unix() + unixToFiletime
	if secs < 0 {
		return 0
	}
	return uint64(secs)*10_000_000 + uint64(t.Nanosecond()/100)
}

// decoyIndex is a file's stable 64-bit id: the first 8 bytes of
// sha256(id.GUID + name), little-endian.
func decoyIndex(id Identity, name string) uint64 {
	h := sha256.New()
	h.Write(id.GUID[:])
	h.Write([]byte(name))
	return binary.LittleEndian.Uint64(h.Sum(nil)[:8])
}

// decodeUTF16 decodes little-endian UTF-16; an unpaired surrogate becomes
// U+FFFD. ok is false for an odd number of bytes.
func decodeUTF16(b []byte) (string, bool) {
	if len(b)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(units)), true
}

// serveShare serves a command of an authenticated session. A related
// command (MS-SMB2 3.3.5.2.7.2) takes the session, tree and handle of the
// command before it. It fails as that one did when that one failed
// leaving it no handle (a CREATE that opened nothing); a command that
// failed on a valid handle passes the handle on, so a related CLOSE still
// closes it, as Windows and Samba do. Every other command must name the
// connection's session (MS-SMB2 3.3.5.2.9) and one of its trees
// (MS-SMB2 3.3.5.2.11).
func (c *smb2Conn) serveShare(req smb2Request, prev *smb2Result) smb2Result {
	if req.Flags&smb2FlagsRelated != 0 {
		if prev == nil {
			return smb2Result{Status: statusInvalidParameter}
		}
		if failed(prev.Status) && !prev.HasFile {
			return smb2Result{Status: prev.Status, TreeID: prev.TreeID}
		}
		req.SessionID, req.TreeID = c.sessionID, prev.TreeID
	}
	if req.SessionID != c.sessionID && !(req.Command == smb2Echo && req.SessionID == 0) {
		return smb2Result{Status: statusUserSessionDeleted, TreeID: req.TreeID}
	}

	switch req.Command {
	case smb2Echo:
		return smb2Result{Body: smb2Body4, TreeID: req.TreeID}
	case smb2Logoff:
		// The session ends with its trees and handles; the counters stay
		// the connection's.
		c.authed = false
		c.share.trees, c.share.opens = nil, nil
		return smb2Result{Body: smb2Body4}
	case smb2TreeConnect:
		return c.treeConnect(req)
	case smb2ChangeNotify, smb2OplockBreak:
		return smb2Result{Status: statusNotSupported, TreeID: req.TreeID}
	}

	tree := c.tree(req.TreeID)
	if tree == nil {
		return smb2Result{Status: statusNetworkNameDeleted, TreeID: req.TreeID}
	}
	var res smb2Result
	switch req.Command {
	case smb2TreeDisconnect:
		c.treeDisconnect(tree.id)
		res = smb2Result{Body: smb2Body4}
	case smb2Create:
		res = c.create(req, tree)
	case smb2Close:
		res = c.close(req, prev)
	case smb2Read:
		res = c.read(req, prev, tree)
	case smb2Write:
		res = c.refuseOn(req, prev, tree, 80, "write")
	case smb2SetInfo:
		res = c.refuseOn(req, prev, tree, 80, "set_info")
	case smb2Lock:
		res = c.refuseOn(req, prev, tree, 72, "lock")
	case smb2Flush:
		res = c.refuseOn(req, prev, tree, 72, "flush")
	case smb2Ioctl:
		res = c.ioctl(req, prev, tree)
	case smb2QueryDirectory:
		res = c.queryDirectory(req, prev, tree)
	case smb2QueryInfo:
		res = c.queryInfo(req, prev)
	default:
		c.unserved(smb2CommandName(req.Command))
		res = smb2Result{Status: statusNotSupported}
	}
	res.TreeID = tree.id
	return res
}

// tree returns a copy of the connection's tree id, or nil: a copy, because
// TREE_DISCONNECT rewrites the list the command's tree came from.
func (c *smb2Conn) tree(id uint32) *smb2Tree {
	for _, t := range c.share.trees {
		if t.id == id {
			return &t
		}
	}
	return nil
}

// treeConnect answers a TREE_CONNECT (MS-SMB2 2.2.9, 2.2.10): PathOffset at
// 68, PathLength at 70, a UTF-16 path whose last component names the
// share. Each attempt is reported.
func (c *smb2Conn) treeConnect(req smb2Request) smb2Result {
	m := req.Msg
	if len(m) < 72 {
		return smb2Result{Status: statusInvalidParameter}
	}
	off, n := int(binary.LittleEndian.Uint16(m[68:])), int(binary.LittleEndian.Uint16(m[70:]))
	if n > smb2MaxPath || off < smb2HeaderSize || off+n > len(m) {
		return smb2Result{Status: statusInvalidParameter}
	}
	path, ok := decodeUTF16(m[off : off+n])
	if !ok {
		return smb2Result{Status: statusInvalidParameter}
	}
	share := path
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '\\' {
			share = path[i+1:]
			break
		}
	}
	ipc := asciiLower(share) == asciiLower(smbIPCShare)
	granted := ipc || c.cfg.Share != "" && asciiLower(share) == asciiLower(c.cfg.Share)
	status := uint32(0)
	switch {
	case !granted:
		status = statusBadNetworkName
	case len(c.share.trees) == smb2MaxTrees:
		status, granted = statusInsufficientResources, false
	}
	c.reportTreeConnect(share, granted)
	if !granted {
		return smb2Result{Status: status}
	}

	c.share.nextTree++
	t := smb2Tree{id: c.share.nextTree, ipc: ipc}
	c.share.trees = append(c.share.trees, t)
	body := make([]byte, 16)
	binary.LittleEndian.PutUint16(body[0:], 16)
	body[2] = 0x01 // ShareType: disk
	if ipc {
		body[2] = 0x02                                  // pipe
		binary.LittleEndian.PutUint32(body[4:], 0x0030) // ShareFlags: no caching
	}
	binary.LittleEndian.PutUint32(body[12:], smbReadOnlyAccess)
	return smb2Result{Body: body, TreeID: t.id}
}

func (c *smb2Conn) reportTreeConnect(share string, granted bool) {
	if c.share.treeReports == smb2MaxTreeConnectReports {
		c.share.treesUnreported++
		return
	}
	c.share.treeReports++
	shown := reportText(share, smbShareReportName)
	log.Printf("[smb] tree connect share=%q granted=%v user=%q from %s", shown, granted, c.user, c.ip)
	c.report(Trigger{
		Sensor:   "smb",
		TokenID:  c.tokenID,
		Severity: "medium",
		Detail: map[string]interface{}{
			"event":     "tree_connect",
			"share":     shown,
			"granted":   granted,
			"username":  c.user,
			"domain":    c.domain,
			"source_ip": c.ip,
		},
		SeenAt: time.Now().UTC(),
	})
}

// treeDisconnect drops a tree and the handles opened on it.
func (c *smb2Conn) treeDisconnect(id uint32) {
	trees := c.share.trees[:0]
	for _, t := range c.share.trees {
		if t.id != id {
			trees = append(trees, t)
		}
	}
	c.share.trees = trees
	opens := c.share.opens[:0]
	for _, o := range c.share.opens {
		if o.tree != id {
			opens = append(opens, o)
		}
	}
	c.share.opens = opens
}

// shareName is what a report names a tree by.
func (c *smb2Conn) shareName(t *smb2Tree) string {
	if t.ipc {
		return smbIPCShare
	}
	return c.cfg.Share
}

// create answers a CREATE (MS-SMB2 2.2.13, 2.2.14): DesiredAccess at 88,
// CreateDisposition at 100, CreateOptions at 104, NameOffset at 108 and
// NameLength at 110. Create contexts are ignored. The name is looked up as
// sent in the flat set of files: no path, stream or alias resolves.
func (c *smb2Conn) create(req smb2Request, tree *smb2Tree) smb2Result {
	m := req.Msg
	if len(m) < 120 {
		return smb2Result{Status: statusInvalidParameter}
	}
	access := binary.LittleEndian.Uint32(m[88:])
	disposition := binary.LittleEndian.Uint32(m[100:])
	options := binary.LittleEndian.Uint32(m[104:])
	off, n := int(binary.LittleEndian.Uint16(m[108:])), int(binary.LittleEndian.Uint16(m[110:]))
	var name string
	if n > 0 {
		if off < smb2HeaderSize || off+n > len(m) {
			return smb2Result{Status: statusInvalidParameter}
		}
		s, ok := decodeUTF16(m[off : off+n])
		if !ok {
			return smb2Result{Status: statusInvalidParameter}
		}
		name = s
	}

	switch {
	case disposition > smbFileOverwriteIf:
		// No disposition past FILE_OVERWRITE_IF exists (MS-SMB2 2.2.13): a
		// malformed request, not a write.
		return smb2Result{Status: statusInvalidParameter}
	case tree.ipc:
		return c.refuse("pipe", name, map[string]interface{}{"share": smbIPCShare})
	case disposition != smbFileOpen || access&smbWriteAccess != 0 || options&smbDeleteOnClose != 0:
		return c.refuse("create", name, nil)
	}
	o := &smb2Open{tree: tree.id}
	switch {
	case name == "":
		if options&smbNonDirectoryFile != 0 {
			return smb2Result{Status: statusFileIsADirectory}
		}
		o.dir = true
	default:
		file, ok := c.cfg.FS.Lookup(name)
		if !ok {
			return smb2Result{Status: statusObjectNameNotFound}
		}
		if options&smbDirectoryFile != 0 {
			return smb2Result{Status: statusNotADirectory}
		}
		o.file = file
	}
	if len(c.share.opens) == smb2MaxOpens {
		return smb2Result{Status: statusTooManyOpenedFiles}
	}
	c.share.nextOpen++
	binary.LittleEndian.PutUint64(o.id[0:8], c.share.nextOpen)
	binary.LittleEndian.PutUint64(o.id[8:16], smbNewID())
	c.share.opens = append(c.share.opens, o)

	body := make([]byte, 88)
	binary.LittleEndian.PutUint16(body[0:], 89)
	binary.LittleEndian.PutUint32(body[4:], 1) // CreateAction: FILE_OPENED
	c.putAttributes(body[8:60], o)
	copy(body[64:80], o.id[:])
	return smb2Result{Body: body, FileID: o.id, HasFile: true}
}

// putAttributes writes an open's four times, allocation size, end of file
// and attributes (52 bytes), as CREATE and CLOSE responses carry them.
func (c *smb2Conn) putAttributes(b []byte, o *smb2Open) {
	modified, size, attrs := o.file.Modified, uint64(len(o.file.Data)), uint32(smbAttributeArchive)
	if o.dir {
		modified, size, attrs = c.rootModified(), 0, smbAttributeDir
	}
	ft := smbFileTime(modified)
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(b[8*i:], ft)
	}
	alloc := (size + smbAllocationQuantum - 1) / smbAllocationQuantum * smbAllocationQuantum
	binary.LittleEndian.PutUint64(b[32:], alloc)
	binary.LittleEndian.PutUint64(b[40:], size)
	binary.LittleEndian.PutUint32(b[48:], attrs)
}

// rootModified is the newest time of the share's files, or the decoy epoch
// when it has none.
func (c *smb2Conn) rootModified() time.Time {
	var newest time.Time
	for _, f := range c.cfg.FS.Files() {
		if f.Modified.After(newest) {
			newest = f.Modified
		}
	}
	if newest.IsZero() {
		return currentDecoyEpoch()
	}
	return newest
}

// open finds the handle whose 16-byte FileId is at offset at of the
// request: on the request's tree, or, in a related command naming sixteen
// 0xFF bytes, the previous command's. It returns STATUS_FILE_CLOSED when
// the id names no handle there.
func (c *smb2Conn) open(req smb2Request, at int, prev *smb2Result) (*smb2Open, uint32) {
	m := req.Msg
	if len(m) < at+16 {
		return nil, statusInvalidParameter
	}
	var id [16]byte
	copy(id[:], m[at:at+16])
	if id == [16]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff} &&
		req.Flags&smb2FlagsRelated != 0 {
		if prev == nil || !prev.HasFile {
			return nil, statusFileClosed
		}
		id = prev.FileID
	}
	for _, o := range c.share.opens {
		if o.id == id && o.tree == req.TreeID {
			return o, 0
		}
	}
	return nil, statusFileClosed
}

// close answers a CLOSE (MS-SMB2 2.2.15, 2.2.16): Flags at 66, FileId at
// 72; with POSTQUERY_ATTRIB the response carries the open's attributes.
func (c *smb2Conn) close(req smb2Request, prev *smb2Result) smb2Result {
	o, st := c.open(req, 72, prev)
	if st != 0 {
		return smb2Result{Status: st}
	}
	flags := binary.LittleEndian.Uint16(req.Msg[66:])
	opens := c.share.opens[:0]
	for _, x := range c.share.opens {
		if x != o {
			opens = append(opens, x)
		}
	}
	c.share.opens = opens
	body := make([]byte, 60)
	binary.LittleEndian.PutUint16(body[0:], 60)
	binary.LittleEndian.PutUint16(body[2:], flags&smbCloseQueryAttrib)
	if flags&smbCloseQueryAttrib != 0 {
		c.putAttributes(body[8:60], o)
	}
	return smb2Result{Body: body, FileID: o.id, HasFile: true}
}

// read answers a READ (MS-SMB2 2.2.19, 2.2.20): Length at 68, Offset at
// 72, FileId at 80. It serves at most smb2MaxRead bytes, all inside the
// file; the first read of a file on the connection is reported.
func (c *smb2Conn) read(req smb2Request, prev *smb2Result, tree *smb2Tree) smb2Result {
	o, st := c.open(req, 80, prev)
	if st != 0 {
		return smb2Result{Status: st}
	}
	res := smb2Result{FileID: o.id, HasFile: true}
	if o.dir {
		res.Status = statusInvalidDeviceRequest
		return res
	}
	c.reportRead(tree, o)
	m := req.Msg
	length := uint64(binary.LittleEndian.Uint32(m[68:]))
	offset := binary.LittleEndian.Uint64(m[72:])
	size := uint64(len(o.file.Data))
	if offset >= size {
		res.Status = statusEndOfFile
		return res
	}
	n := min(length, smb2MaxRead, size-offset)
	body := make([]byte, 16, 16+n)
	binary.LittleEndian.PutUint16(body[0:], 17)
	body[2] = smb2HeaderSize + 16 // DataOffset
	binary.LittleEndian.PutUint32(body[4:], uint32(n))
	res.Body = append(body, o.file.Data[offset:offset+n]...)
	return res
}

func (c *smb2Conn) reportRead(tree *smb2Tree, o *smb2Open) {
	key := asciiLower(o.file.Name)
	if c.share.read[key] {
		return
	}
	if c.share.read == nil {
		c.share.read = map[string]bool{}
	}
	c.share.read[key] = true
	detail := map[string]interface{}{
		"event":     "file_read",
		"share":     c.shareName(tree),
		"file":      o.file.Name,
		"size":      len(o.file.Data),
		"username":  c.user,
		"domain":    c.domain,
		"source_ip": c.ip,
	}
	if o.file.ArtifactOf != "" {
		detail["artifact_of"] = o.file.ArtifactOf
	}
	log.Printf("[smb] file read share=%q file=%q user=%q from %s", c.shareName(tree), o.file.Name, c.user, c.ip)
	c.report(Trigger{Sensor: "smb", TokenID: c.tokenID, Severity: "high", Detail: detail, SeenAt: time.Now().UTC()})
}

// refuseOn refuses a write-like command on the handle at offset at: a
// handle the connection does not hold is STATUS_FILE_CLOSED, unreported.
func (c *smb2Conn) refuseOn(req smb2Request, prev *smb2Result, tree *smb2Tree, at int, operation string) smb2Result {
	o, st := c.open(req, at, prev)
	if st != 0 {
		return smb2Result{Status: st}
	}
	res := c.refuse(operation, o.file.Name, map[string]interface{}{"share": c.shareName(tree)})
	res.FileID, res.HasFile = o.id, true
	return res
}

// ioctl answers an IOCTL (MS-SMB2 2.2.31): CtlCode at 68, FileId at 72,
// which names the open when it is one. FSCTL_VALIDATE_NEGOTIATE_INFO is
// answered, DFS referrals on IPC$ are not found, and every other IOCTL is
// refused.
func (c *smb2Conn) ioctl(req smb2Request, prev *smb2Result, tree *smb2Tree) smb2Result {
	m := req.Msg
	if len(m) < 88 {
		return smb2Result{Status: statusInvalidParameter}
	}
	code := binary.LittleEndian.Uint32(m[68:])
	switch {
	case code == smb2ValidateNegotiate:
		return c.validateNegotiate(req)
	case tree.ipc && (code == smb2DFSReferrals || code == smb2DFSReferralsEx):
		// Not a DFS server: what Windows answers on IPC$ without DFS.
		return smb2Result{Status: statusNotFound}
	}
	file := ""
	o, st := c.open(req, 72, prev)
	if st == 0 {
		file = o.file.Name
	}
	res := c.refuse("ioctl", file, map[string]interface{}{"share": c.shareName(tree), "code": fmt.Sprintf("0x%08x", code)})
	if o != nil {
		res.FileID, res.HasFile = o.id, true
	}
	return res
}

// refuse answers STATUS_ACCESS_DENIED and reports write_refused for the
// connection's first smb2MaxRefusalReports refusals; the rest are counted
// in its summary line. file is the open's name or the name the client
// sent; extra adds to or overrides the detail.
func (c *smb2Conn) refuse(operation, file string, extra map[string]interface{}) smb2Result {
	if c.share.refusalReports == smb2MaxRefusalReports {
		c.share.refusalsUnreported++
		return smb2Result{Status: statusAccessDenied}
	}
	c.share.refusalReports++
	detail := map[string]interface{}{
		"event":     "write_refused",
		"operation": operation,
		"share":     c.cfg.Share,
		"username":  c.user,
		"domain":    c.domain,
		"source_ip": c.ip,
	}
	if file != "" {
		detail["file"] = reportName(file)
	}
	for k, v := range extra {
		detail[k] = v
	}
	log.Printf("[smb] refused %s share=%q file=%q user=%q from %s", operation, detail["share"], detail["file"], c.user, c.ip)
	c.report(Trigger{Sensor: "smb", TokenID: c.tokenID, Severity: "high", Detail: detail, SeenAt: time.Now().UTC()})
	return smb2Result{Status: statusAccessDenied}
}

// reportUnreported reports, once, how many refusals and tree connects the
// connection answered without reporting, when there were any.
func (c *smb2Conn) reportUnreported() {
	if c.share.refusalsUnreported == 0 && c.share.treesUnreported == 0 || c.share.truncatedReported {
		return
	}
	c.share.truncatedReported = true
	c.report(Trigger{
		Sensor:   "smb",
		TokenID:  c.tokenID,
		Severity: "medium",
		Detail: map[string]interface{}{
			"event":         "refusals_truncated",
			"refusals":      c.share.refusalsUnreported,
			"tree_connects": c.share.treesUnreported,
			"source_ip":     c.ip,
		},
		SeenAt: time.Now().UTC(),
	})
}

// validateNegotiate answers FSCTL_VALIDATE_NEGOTIATE_INFO
// (MS-SMB2 2.2.32.6) with what NEGOTIATE said: no capabilities, the
// server GUID, signing enabled, the dialect. FileId must be all ones
// (MS-SMB2 3.3.5.15). The reply is unsigned, as nothing in a guest
// session can be; it is not reported.
func (c *smb2Conn) validateNegotiate(req smb2Request) smb2Result {
	m := req.Msg
	for _, b := range m[72:88] {
		if b != 0xff {
			return smb2Result{Status: statusInvalidParameter}
		}
	}
	body := make([]byte, 48, 48+24)
	binary.LittleEndian.PutUint16(body[0:], 49)
	copy(body[4:8], m[68:72])  // CtlCode
	copy(body[8:24], m[72:88]) // FileId
	binary.LittleEndian.PutUint32(body[24:], smb2HeaderSize+48)
	binary.LittleEndian.PutUint32(body[32:], smb2HeaderSize+48)
	binary.LittleEndian.PutUint32(body[36:], 24)
	out := make([]byte, 24)
	copy(out[4:20], c.id.GUID[:])
	binary.LittleEndian.PutUint16(out[20:], 0x0001) // SecurityMode: signing enabled
	binary.LittleEndian.PutUint16(out[22:], c.dialect)
	return smb2Result{Body: append(body, out...)}
}
