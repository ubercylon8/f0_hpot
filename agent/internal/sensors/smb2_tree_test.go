// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Request builders for the share's commands (MS-SMB2 2.2). Every request
// carries the guest session's id (testSessionID).

// readAccess is what smbclient asks for to read a file: READ_DATA,
// READ_EA, READ_ATTRIBUTES, READ_CONTROL and SYNCHRONIZE.
const readAccess = 0x00120089

// allOnes is the FileId a related command sends for "the previous one".
var allOnes = [16]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

func treeConnectReq(msgID uint64, path string) []byte {
	return treeConnectRaw(msgID, utf16Encode(path))
}

func treeConnectRaw(msgID uint64, path []byte) []byte {
	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:], 9)
	binary.LittleEndian.PutUint16(body[4:], 72)
	binary.LittleEndian.PutUint16(body[6:], uint16(len(path)))
	return smb2Req(0x0003, msgID, testSessionID, 0, append(body, path...))
}

func createReq(msgID uint64, tree uint32, name string, access, disposition, options uint32) []byte {
	return createRaw(msgID, tree, utf16Encode(name), access, disposition, options)
}

func createRaw(msgID uint64, tree uint32, name []byte, access, disposition, options uint32) []byte {
	body := make([]byte, 56)
	binary.LittleEndian.PutUint16(body[0:], 57)
	binary.LittleEndian.PutUint32(body[4:], 2) // ImpersonationLevel
	binary.LittleEndian.PutUint32(body[24:], access)
	binary.LittleEndian.PutUint32(body[32:], 7) // ShareAccess
	binary.LittleEndian.PutUint32(body[36:], disposition)
	binary.LittleEndian.PutUint32(body[40:], options)
	binary.LittleEndian.PutUint16(body[44:], 120)
	binary.LittleEndian.PutUint16(body[46:], uint16(len(name)))
	buf := name
	if len(buf) == 0 {
		buf = []byte{0}
	}
	return smb2Req(0x0005, msgID, testSessionID, tree, append(body, buf...))
}

// openReq opens name for reading: FILE_OPEN, no options.
func openReq(msgID uint64, tree uint32, name string) []byte {
	return createReq(msgID, tree, name, readAccess, 1, 0)
}

func readReq(msgID uint64, tree uint32, fid [16]byte, offset uint64, length uint32) []byte {
	body := make([]byte, 49)
	binary.LittleEndian.PutUint16(body[0:], 49)
	body[2] = 0x50
	binary.LittleEndian.PutUint32(body[4:], length)
	binary.LittleEndian.PutUint64(body[8:], offset)
	copy(body[16:32], fid[:])
	return smb2Req(0x0008, msgID, testSessionID, tree, body)
}

func closeReq(msgID uint64, tree uint32, fid [16]byte, flags uint16) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:], 24)
	binary.LittleEndian.PutUint16(body[2:], flags)
	copy(body[8:24], fid[:])
	return smb2Req(0x0006, msgID, testSessionID, tree, body)
}

func writeReq(msgID uint64, tree uint32, fid [16]byte, data []byte) []byte {
	body := make([]byte, 48)
	binary.LittleEndian.PutUint16(body[0:], 49)
	binary.LittleEndian.PutUint16(body[2:], 112)
	binary.LittleEndian.PutUint32(body[4:], uint32(len(data)))
	copy(body[16:32], fid[:])
	return smb2Req(0x0009, msgID, testSessionID, tree, append(body, data...))
}

func setInfoReq(msgID uint64, tree uint32, fid [16]byte, infoType, class byte, buf []byte) []byte {
	body := make([]byte, 32)
	binary.LittleEndian.PutUint16(body[0:], 33)
	body[2], body[3] = infoType, class
	binary.LittleEndian.PutUint32(body[4:], uint32(len(buf)))
	binary.LittleEndian.PutUint16(body[8:], 96)
	copy(body[16:32], fid[:])
	return smb2Req(0x0011, msgID, testSessionID, tree, append(body, buf...))
}

func lockReq(msgID uint64, tree uint32, fid [16]byte) []byte {
	body := make([]byte, 48)
	binary.LittleEndian.PutUint16(body[0:], 48)
	binary.LittleEndian.PutUint16(body[2:], 1) // LockCount
	copy(body[8:24], fid[:])
	binary.LittleEndian.PutUint64(body[32:], 1)    // Length
	binary.LittleEndian.PutUint32(body[40:], 0x02) // EXCLUSIVE_LOCK
	return smb2Req(0x000a, msgID, testSessionID, tree, body)
}

func flushReq(msgID uint64, tree uint32, fid [16]byte) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:], 24)
	copy(body[8:24], fid[:])
	return smb2Req(0x0007, msgID, testSessionID, tree, body)
}

func ioctlReq(msgID uint64, tree uint32, code uint32, fid [16]byte) []byte {
	body := make([]byte, 56)
	binary.LittleEndian.PutUint16(body[0:], 57)
	binary.LittleEndian.PutUint32(body[4:], code)
	copy(body[8:24], fid[:])
	binary.LittleEndian.PutUint32(body[48:], 1) // SMB2_0_IOCTL_IS_FSCTL
	return smb2Req(0x000b, msgID, testSessionID, tree, body)
}

// fourByteReq is a request whose body is StructureSize 4 and two reserved
// bytes: LOGOFF, TREE_DISCONNECT, ECHO.
func fourByteReq(command uint16, msgID uint64, tree uint32) []byte {
	return smb2Req(command, msgID, testSessionID, tree, []byte{4, 0, 0, 0})
}

// related marks req as related to the command before it, with the
// session, tree and (when it has one at fidAt) file ids all ones.
func related(req []byte, fidAt int) []byte {
	r := append([]byte(nil), req...)
	binary.LittleEndian.PutUint32(r[16:20], binary.LittleEndian.Uint32(r[16:20])|smb2FlagsRelated)
	binary.LittleEndian.PutUint64(r[40:48], ^uint64(0))
	binary.LittleEndian.PutUint32(r[36:40], ^uint32(0))
	if fidAt > 0 {
		copy(r[fidAt:fidAt+16], allOnes[:])
	}
	return r
}

func fileIDOf(t *testing.T, r []byte) [16]byte {
	t.Helper()
	if len(r) < 144 || le32At(r, 8) != 0 {
		t.Fatalf("not a successful CREATE response: status %#x, %d bytes", le32At(r, 8), len(r))
	}
	var id [16]byte
	copy(id[:], r[128:144])
	return id
}

func status(r []byte) uint32 { return le32At(r, 8) }

// passwordsFile is the share the tests serve: Passwords.txt, 11 bytes.
var passwordsModified = time.Date(2025, 3, 4, 10, 0, 0, 0, time.UTC)

func passwordsShare(extra ...interface{}) smbConfig {
	files := []interface{}{map[string]interface{}{
		"name": "Passwords.txt", "text": "hunter2-ish", "modified": passwordsModified.Format(time.RFC3339),
	}}
	return smbConfig{Share: "Finance", FS: ParseDecoyFiles(map[string]interface{}{"files": append(files, extra...)})}
}

// connectFinance connects the share and returns its tree id.
func connectFinance(t *testing.T, s *smbTestSession) uint32 {
	t.Helper()
	r := s.one(treeConnectReq(3, `\\127.0.0.1\Finance`))
	if status(r) != 0 {
		t.Fatalf("tree connect: %#x", status(r))
	}
	return le32At(r, 36)
}

func eventsOf(triggers []Trigger, event string) []Trigger {
	var out []Trigger
	for _, tr := range triggers {
		if tr.Detail["event"] == event {
			out = append(out, tr)
		}
	}
	return out
}

func TestSMB2TreeConnect(t *testing.T) {
	s := smbSession(t, passwordsShare())

	r := s.one(treeConnectReq(3, `\\127.0.0.1\Finance`))
	if status(r) != 0 || le32At(r, 36) != 1 {
		t.Fatalf("status %#x TreeId %d", status(r), le32At(r, 36))
	}
	want := []byte{0x10, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xa9, 0, 0x12, 0}
	if !bytes.Equal(r[64:], want) {
		t.Errorf("body % x, want % x", r[64:], want)
	}
	if le64At(r, 40) != testSessionID {
		t.Errorf("SessionId %#x", le64At(r, 40))
	}

	r = s.one(treeConnectReq(4, `\\h\finance`))
	if status(r) != 0 || le32At(r, 36) != 2 {
		t.Fatalf("finance: status %#x TreeId %d", status(r), le32At(r, 36))
	}
	r = s.one(treeConnectReq(5, `\\h\IPC$`))
	if status(r) != 0 || r[66] != 0x02 || le32At(r, 68) != 0x30 {
		t.Fatalf("IPC$: status %#x ShareType %d ShareFlags %#x", status(r), r[66], le32At(r, 68))
	}

	r = s.one(treeConnectReq(6, `\\h\C$`))
	if status(r) != 0xC00000CC {
		t.Fatalf("C$: status %#x", status(r))
	}
	tcs := eventsOf(s.triggers.all(), "tree_connect")
	if len(tcs) != 4 {
		t.Fatalf("%d tree_connect reports, want 4", len(tcs))
	}
	last := tcs[3]
	if last.Severity != "medium" || last.Detail["share"] != "C$" || last.Detail["granted"] != false ||
		last.Detail["username"] != "alice" || last.Detail["domain"] != "CORP" || last.Detail["source_ip"] == nil {
		t.Errorf("C$ report %+v", last)
	}
	if tcs[0].Detail["share"] != "Finance" || tcs[0].Detail["granted"] != true {
		t.Errorf("Finance report %+v", tcs[0])
	}

	for i := 0; i < 5; i++ {
		if r := s.one(treeConnectReq(uint64(7+i), `\\h\Finance`)); status(r) != 0 {
			t.Fatalf("tree %d: %#x", 4+i, status(r))
		}
	}
	if r := s.one(treeConnectReq(12, `\\h\Finance`)); status(r) != 0xC000009A {
		t.Errorf("a ninth tree: %#x", status(r))
	}
	if r := s.one(treeConnectReq(13, `\\h\`+strings.Repeat("a", 296))); status(r) != 0xC000000D {
		t.Errorf("a 600-byte path: %#x", status(r))
	}
	if r := s.one(treeConnectRaw(14, []byte{'\\', 0, '\\', 0, 'h'})); status(r) != 0xC000000D {
		t.Errorf("a path of odd length: %#x", status(r))
	}
}

func TestSMB2CreateOpensTheRootAndConfiguredFilesForRead(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)

	r := s.one(createReq(4, tree, "", readAccess, 1, 0x01))
	if status(r) != 0 {
		t.Fatalf("root: %#x", status(r))
	}
	if le16At(r, 64) != 89 || le32At(r, 68) != 1 || le32At(r, 120) != 0x10 {
		t.Errorf("root: StructureSize %d CreateAction %d attributes %#x", le16At(r, 64), le32At(r, 68), le32At(r, 120))
	}
	if len(r) != 64+88 {
		t.Errorf("root: a %d-byte body, want 88", len(r)-64)
	}
	if bytes.Equal(r[128:144], make([]byte, 16)) {
		t.Error("root: FileId all zero")
	}
	if got := le64At(r, 88); got != smbFileTime(passwordsModified) {
		t.Errorf("root: LastWriteTime %#x, want its newest file's", got)
	}

	r = s.one(openReq(5, tree, "passwords.txt"))
	if status(r) != 0 {
		t.Fatalf("passwords.txt: %#x", status(r))
	}
	if le64At(r, 112) != 11 || le64At(r, 104) != 4096 || le32At(r, 120) != 0x20 {
		t.Errorf("EndOfFile %d AllocationSize %d attributes %#x", le64At(r, 112), le64At(r, 104), le32At(r, 120))
	}
	for _, at := range []int{72, 80, 88, 96} {
		if got := le64At(r, at); got != smbFileTime(passwordsModified) {
			t.Errorf("time at %d = %#x, want %#x", at, got, smbFileTime(passwordsModified))
		}
	}
	if le32At(r, 144) != 0 || le32At(r, 148) != 0 {
		t.Error("create contexts in the response")
	}

	for _, c := range []struct {
		name    string
		options uint32
		want    uint32
	}{
		{"missing.txt", 0, 0xC0000034},
		{`sub\x.txt`, 0, 0xC0000034},
		{"", 0x40, 0xC00000BA},
		{"passwords.txt", 0x01, 0xC0000103},
	} {
		if r := s.one(createReq(6, tree, c.name, readAccess, 1, c.options)); status(r) != c.want {
			t.Errorf("%q options %#x: %#x, want %#x", c.name, c.options, status(r), c.want)
		}
	}
	if n := len(s.triggers.all()); n != 3 { // negotiate, credentials, tree_connect
		t.Errorf("%d reports: %+v", n, s.triggers.all())
	}

	for i := 2; i < smb2MaxOpens; i++ {
		if r := s.one(openReq(uint64(7+i), tree, "passwords.txt")); status(r) != 0 {
			t.Fatalf("open %d: %#x", i+1, status(r))
		}
	}
	if r := s.one(openReq(40, tree, "passwords.txt")); status(r) != 0xC000011F {
		t.Errorf("a seventeenth open: %#x", status(r))
	}
}

// Every name an intruder sends is looked up in the flat set as it is:
// nothing resolves a path, a stream or a trailing character, and nothing
// panics.
func TestSMB2CreateNamesAreLookedUpAsSent(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)
	for _, name := range []string{
		`..\passwords.txt`, `\passwords.txt`, `x\..\passwords.txt`, "passwords.txt:$DATA", "passwords.txt::$DATA",
		"passwords.txt.", "passwords.txt ", "passwords.txt\x00", "passwords.txt/", "./passwords.txt", ".", "..",
		strings.Repeat("a", 1000), "pаsswords.txt", // a Cyrillic а
	} {
		if r := s.one(openReq(4, tree, name)); status(r) != 0xC0000034 {
			t.Errorf("%q: %#x, want OBJECT_NAME_NOT_FOUND", name, status(r))
		}
	}
	raw := map[string][]byte{
		"an unpaired high surrogate": {0x00, 0xd8, 'a', 0},
		"an unpaired low surrogate":  {'a', 0, 0x00, 0xdc},
		"a surrogate pair":           {0x3d, 0xd8, 0x00, 0xde},
	}
	for what, name := range raw {
		if r := s.one(createRaw(4, tree, name, readAccess, 1, 0)); status(r) != 0xC0000034 {
			t.Errorf("%s: %#x", what, status(r))
		}
	}
	if r := s.one(createRaw(4, tree, []byte("pas"), readAccess, 1, 0)); status(r) != 0xC000000D {
		t.Errorf("a name of odd length: %#x", status(r))
	}
	long := createReq(4, tree, "passwords.txt", readAccess, 1, 0)
	binary.LittleEndian.PutUint16(long[110:], 60000)
	if r := s.one(long); status(r) != 0xC000000D {
		t.Errorf("a name past the message: %#x", status(r))
	}
	if r := s.one(createReq(4, tree, "passwords.txt", readAccess, 1, 0)[:100]); status(r) != 0xC000000D {
		t.Errorf("a truncated CREATE: %#x", status(r))
	}
	if n := len(eventsOf(s.triggers.all(), "write_refused")); n != 0 {
		t.Errorf("%d refusals reported", n)
	}
}

func TestSMB2EveryWriteIsRefusedAndReported(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)
	ipc := s.one(treeConnectReq(4, `\\h\IPC$`))
	ipcTree := le32At(ipc, 36)
	fid := fileIDOf(t, s.one(openReq(5, tree, "passwords.txt")))

	rows := []struct {
		req       []byte
		operation string
		file      string
		share     string
	}{
		{createReq(6, tree, "new.txt", readAccess, 5, 0), "create", "new.txt", "Finance"},
		{createReq(7, tree, "passwords.txt", 0x00010000, 1, 0), "create", "passwords.txt", "Finance"},
		{createReq(8, tree, "passwords.txt", 0x40000000, 1, 0), "create", "passwords.txt", "Finance"},
		{createReq(9, tree, "passwords.txt", readAccess, 1, 0x1000), "create", "passwords.txt", "Finance"},
		{createReq(10, tree, "passwords.txt", 0x00000002, 1, 0), "create", "passwords.txt", "Finance"},
		{createReq(11, tree, "passwords.txt", readAccess, 2, 0), "create", "passwords.txt", "Finance"},
		{createReq(12, ipcTree, "srvsvc", 0x0012019f, 1, 0), "pipe", "srvsvc", "IPC$"},
		{writeReq(13, tree, fid, []byte("overwritten")), "write", "Passwords.txt", "Finance"},
		{setInfoReq(14, tree, fid, 1, 13, []byte{1}), "set_info", "Passwords.txt", "Finance"},
		{lockReq(15, tree, fid), "lock", "Passwords.txt", "Finance"},
		{flushReq(16, tree, fid), "flush", "Passwords.txt", "Finance"},
		{ioctlReq(17, tree, 0x00060194, allOnes), "ioctl", "", "Finance"},
	}
	for i, row := range rows {
		before := len(eventsOf(s.triggers.all(), "write_refused"))
		r := s.one(row.req)
		if status(r) != 0xC0000022 {
			t.Errorf("row %d (%s): status %#x, want ACCESS_DENIED", i, row.operation, status(r))
			continue
		}
		got := eventsOf(s.triggers.all(), "write_refused")
		if len(got) != before+1 {
			t.Errorf("row %d (%s): %d new reports", i, row.operation, len(got)-before)
			continue
		}
		d := got[len(got)-1]
		if d.Severity != "high" || d.Detail["operation"] != row.operation || d.Detail["share"] != row.share ||
			d.Detail["username"] != "alice" || d.Detail["domain"] != "CORP" || d.Detail["source_ip"] == nil {
			t.Errorf("row %d: %+v", i, d)
		}
		if f, _ := d.Detail["file"].(string); f != row.file {
			t.Errorf("row %d: file %q, want %q", i, f, row.file)
		}
		if row.operation == "ioctl" && d.Detail["code"] != "0x00060194" {
			t.Errorf("ioctl code %v", d.Detail["code"])
		}
	}

	r := s.one(readReq(30, tree, fid, 0, 100))
	if status(r) != 0 || !bytes.Equal(r[80:], []byte("hunter2-ish")) {
		t.Errorf("after the writes READ gives %#x % q", status(r), r[64:])
	}

	// Sixteen refusals are reported; the rest are answered and counted.
	for i := len(rows); i < smb2MaxRefusalReports; i++ {
		s.one(writeReq(uint64(40+i), tree, fid, []byte("x")))
	}
	if n := len(eventsOf(s.triggers.all(), "write_refused")); n != smb2MaxRefusalReports {
		t.Fatalf("%d refusals reported, want %d", n, smb2MaxRefusalReports)
	}
	if r := s.one(writeReq(70, tree, fid, []byte("x"))); status(r) != 0xC0000022 {
		t.Errorf("the seventeenth refusal: %#x", status(r))
	}
	if n := len(eventsOf(s.triggers.all(), "write_refused")); n != smb2MaxRefusalReports {
		t.Errorf("the seventeenth refusal was reported: %d", n)
	}
}

func TestSMB2ReadReturnsTheFileAndReportsOnce(t *testing.T) {
	data := make([]byte, 100000)
	for i := range data {
		data[i] = byte(i * 7)
	}
	s := smbSession(t, passwordsShare(map[string]interface{}{
		"name": "backup.bin", "data": base64.StdEncoding.EncodeToString(data), "artifact_of": "k7m2p9q4r8",
	}))
	tree := connectFinance(t, s)
	fid := fileIDOf(t, s.one(openReq(4, tree, "BACKUP.BIN")))

	r := s.one(readReq(5, tree, fid, 0, 65536))
	if status(r) != 0 || r[66] != 0x50 || le32At(r, 68) != 65536 || !bytes.Equal(r[80:], data[:65536]) {
		t.Fatalf("READ(0, 65536): status %#x DataOffset %#x DataLength %d", status(r), r[66], le32At(r, 68))
	}
	if le16At(r, 64) != 17 || le32At(r, 72) != 0 {
		t.Errorf("StructureSize %d DataRemaining %d", le16At(r, 64), le32At(r, 72))
	}
	r = s.one(readReq(6, tree, fid, 65536, 65536))
	if status(r) != 0 || le32At(r, 68) != 34464 || !bytes.Equal(r[80:], data[65536:]) {
		t.Fatalf("READ(65536, 65536): status %#x DataLength %d", status(r), le32At(r, 68))
	}
	if r := s.one(readReq(7, tree, fid, 100000, 1)); status(r) != 0xC0000011 {
		t.Errorf("READ at the end: %#x", status(r))
	}
	r = s.one(readReq(8, tree, fid, 0, 0xFFFFFFFF))
	if status(r) != 0 || le32At(r, 68) != 65536 || len(r) != 80+65536 {
		t.Errorf("READ of 0xFFFFFFFF: status %#x DataLength %d, %d bytes", status(r), le32At(r, 68), len(r))
	}
	if r := s.one(readReq(9, tree, fid, 1<<63, 10)); status(r) != 0xC0000011 {
		t.Errorf("READ at 1<<63: %#x", status(r))
	}
	if r := s.one(readReq(9, tree, fid, ^uint64(0), 0xFFFFFFFF)); status(r) != 0xC0000011 {
		t.Errorf("READ at 2^64-1: %#x", status(r))
	}
	r = s.one(readReq(10, tree, fid, 99999, 0xFFFFFFFF))
	if status(r) != 0 || le32At(r, 68) != 1 || r[80] != data[99999] {
		t.Errorf("READ of the last byte: status %#x DataLength %d", status(r), le32At(r, 68))
	}
	r = s.one(readReq(11, tree, fid, 0, 0))
	if status(r) != 0 || le32At(r, 68) != 0 {
		t.Errorf("READ of 0 bytes: status %#x DataLength %d", status(r), le32At(r, 68))
	}

	reads := eventsOf(s.triggers.all(), "file_read")
	if len(reads) != 1 {
		t.Fatalf("%d file_read reports, want 1", len(reads))
	}
	d := reads[0]
	if d.Severity != "high" || d.Detail["file"] != "backup.bin" || d.Detail["size"] != 100000 ||
		d.Detail["share"] != "Finance" || d.Detail["username"] != "alice" || d.Detail["domain"] != "CORP" ||
		d.Detail["artifact_of"] != "k7m2p9q4r8" || d.Detail["source_ip"] == nil {
		t.Errorf("file_read %+v", d)
	}

	// A file is reported once per connection, however often it is opened
	// and read: a loop of opens and reads does not flood the spool.
	fid2 := fileIDOf(t, s.one(openReq(12, tree, "backup.bin")))
	s.one(readReq(13, tree, fid2, 0, 10))
	if n := len(eventsOf(s.triggers.all(), "file_read")); n != 1 {
		t.Errorf("a second open of the file: %d file_read reports, want 1", n)
	}
	// Another file is reported on its own, without artifact_of.
	pw := fileIDOf(t, s.one(openReq(14, tree, "passwords.txt")))
	s.one(readReq(15, tree, pw, 0, 10))
	reads = eventsOf(s.triggers.all(), "file_read")
	if len(reads) != 2 || reads[1].Detail["file"] != "Passwords.txt" || reads[1].Detail["size"] != 11 {
		t.Fatalf("reads %+v", reads)
	}
	if _, ok := reads[1].Detail["artifact_of"]; ok {
		t.Error("artifact_of on a file that is no artifact")
	}

	root := fileIDOf(t, s.one(createReq(16, tree, "", readAccess, 1, 0x01)))
	if r := s.one(readReq(17, tree, root, 0, 10)); status(r) != 0xC0000010 {
		t.Errorf("READ on the root: %#x", status(r))
	}
}

func TestSMB2CloseAndUnknownHandles(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)
	fid := fileIDOf(t, s.one(openReq(4, tree, "passwords.txt")))

	r := s.one(closeReq(5, tree, fid, 1))
	if status(r) != 0 || len(r) != 64+60 || le16At(r, 64) != 60 || le16At(r, 66) != 1 {
		t.Fatalf("CLOSE: status %#x, %d bytes, StructureSize %d, Flags %d", status(r), len(r), le16At(r, 64), le16At(r, 66))
	}
	if le64At(r, 112) != 11 || le64At(r, 104) != 4096 || le32At(r, 120) != 0x20 || le64At(r, 88) != smbFileTime(passwordsModified) {
		t.Errorf("CLOSE attributes: % x", r[64:])
	}
	if r := s.one(closeReq(6, tree, fid, 0)); status(r) != 0xC0000128 {
		t.Errorf("CLOSE again: %#x", status(r))
	}
	if r := s.one(readReq(7, tree, fid, 0, 1)); status(r) != 0xC0000128 {
		t.Errorf("READ after CLOSE: %#x", status(r))
	}

	fid = fileIDOf(t, s.one(openReq(8, tree, "passwords.txt")))
	r = s.one(closeReq(9, tree, fid, 0))
	if status(r) != 0 || len(r) != 64+60 || !bytes.Equal(r[72:124], make([]byte, 52)) {
		t.Errorf("CLOSE without POSTQUERY: status %#x % x", status(r), r[64:])
	}

	var made [16]byte
	copy(made[:], "not-a-handle-123")
	for name, req := range map[string][]byte{
		"READ":  readReq(10, tree, made, 0, 1),
		"CLOSE": closeReq(10, tree, made, 0),
		"WRITE": writeReq(10, tree, made, []byte("x")),
		"FLUSH": flushReq(10, tree, made),
		"LOCK":  lockReq(10, tree, made),
		"SET":   setInfoReq(10, tree, made, 1, 13, []byte{1}),
		// all ones in a command that is not related names nothing
		"READ ff…ff": readReq(10, tree, allOnes, 0, 1),
	} {
		if r := s.one(req); status(r) != 0xC0000128 {
			t.Errorf("%s on an unknown handle: %#x", name, status(r))
		}
	}
	if n := len(eventsOf(s.triggers.all(), "write_refused")); n != 0 {
		t.Errorf("%d refusals reported for handles that name nothing", n)
	}
}

// After authentication the session, tree and file ids a request names must
// be the connection's own (MS-SMB2 3.3.5.2.9) (MS-SMB2 3.3.5.2.11).
func TestSMB2IDsMustBeTheConnections(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)
	other := s.one(treeConnectReq(4, `\\h\Finance`))
	otherTree := le32At(other, 36)
	fid := fileIDOf(t, s.one(openReq(5, tree, "passwords.txt")))

	wrongSession := readReq(6, tree, fid, 0, 1)
	binary.LittleEndian.PutUint64(wrongSession[40:48], testSessionID+1)
	if r := s.one(wrongSession); status(r) != 0xC0000203 {
		t.Errorf("another SessionId: %#x", status(r))
	}
	zeroSession := treeConnectReq(6, `\\h\Finance`)
	binary.LittleEndian.PutUint64(zeroSession[40:48], 0)
	if r := s.one(zeroSession); status(r) != 0xC0000203 {
		t.Errorf("SessionId 0 on TREE_CONNECT: %#x", status(r))
	}
	if r := s.one(readReq(7, 99, fid, 0, 1)); status(r) != 0xC00000C9 {
		t.Errorf("an unknown TreeId: %#x", status(r))
	}
	if r := s.one(openReq(7, 0, "passwords.txt")); status(r) != 0xC00000C9 {
		t.Errorf("TreeId 0: %#x", status(r))
	}
	if r := s.one(readReq(8, otherTree, fid, 0, 1)); status(r) != 0xC0000128 {
		t.Errorf("a handle of another tree: %#x", status(r))
	}
	// ECHO needs no session; with one named it must be the connection's.
	echo := fourByteReq(0x000d, 9, 0)
	binary.LittleEndian.PutUint64(echo[40:48], 0)
	if r := s.one(echo); status(r) != 0 || !bytes.Equal(r[64:], []byte{4, 0, 0, 0}) {
		t.Errorf("ECHO: %#x % x", status(r), r[64:])
	}
	binary.LittleEndian.PutUint64(echo[40:48], 77)
	if r := s.one(echo); status(r) != 0xC0000203 {
		t.Errorf("ECHO with another session: %#x", status(r))
	}
	// A related command first in its frame has nothing to relate to.
	if r := s.one(related(readReq(10, tree, fid, 0, 1), 80)); status(r) != 0xC000000D {
		t.Errorf("a related first command: %#x", status(r))
	}
	// A related CREATE after a TREE_CONNECT runs on the new tree.
	rs := s.do(treeConnectReq(11, `\\h\Finance`), related(openReq(12, 0, "passwords.txt"), 0))
	if len(rs) != 2 || status(rs[0]) != 0 || status(rs[1]) != 0 {
		t.Fatalf("TREE_CONNECT + related CREATE: %d responses", len(rs))
	}
	if newTree := le32At(rs[0], 36); le32At(rs[1], 36) != newTree || le64At(rs[1], 40) != testSessionID {
		t.Errorf("the related CREATE's response names tree %d session %#x, want %d", le32At(rs[1], 36), le64At(rs[1], 40), newTree)
	}
}

func TestSMB2CompoundRelatedCommandsShareTheCreatedHandle(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)

	rs := s.do(openReq(10, tree, "passwords.txt"),
		related(readReq(11, tree, [16]byte{}, 0, 4096), 80),
		related(closeReq(12, tree, [16]byte{}, 0), 72))
	if len(rs) != 3 {
		t.Fatalf("%d responses, want 3", len(rs))
	}
	for i, r := range rs {
		if status(r) != 0 || le64At(r, 24) != uint64(10+i) {
			t.Errorf("response %d: status %#x MessageId %d", i, status(r), le64At(r, 24))
		}
		next := le32At(r, 20)
		if i < 2 && (next == 0 || next%8 != 0) || i == 2 && next != 0 {
			t.Errorf("response %d: NextCommand %d", i, next)
		}
		if want := []uint32{1, 5, 5}[i]; le32At(r, 16) != want {
			t.Errorf("response %d: Flags %#x, want %#x", i, le32At(r, 16), want)
		}
		if le32At(r, 36) != tree || le64At(r, 40) != testSessionID {
			t.Errorf("response %d: TreeId %d SessionId %#x", i, le32At(r, 36), le64At(r, 40))
		}
	}
	if n := le32At(rs[1], 68); n != 11 || !bytes.Equal(rs[1][80:80+n], []byte("hunter2-ish")) {
		t.Errorf("the related READ gave % q", rs[1][64:])
	}

	rs = s.do(openReq(13, tree, "missing"),
		related(readReq(14, tree, [16]byte{}, 0, 4096), 80),
		related(closeReq(15, tree, [16]byte{}, 0), 72))
	if len(rs) != 3 {
		t.Fatalf("%d responses, want 3", len(rs))
	}
	for i, r := range rs {
		if status(r) != 0xC0000034 {
			t.Errorf("missing, response %d: %#x", i, status(r))
		}
	}

	// An unrelated second command is served on its own.
	fid := fileIDOf(t, s.one(openReq(16, tree, "passwords.txt")))
	rs = s.do(openReq(17, tree, "missing"), readReq(18, tree, fid, 0, 4))
	if len(rs) != 2 || status(rs[0]) != 0xC0000034 || status(rs[1]) != 0 || !bytes.Equal(rs[1][80:84], []byte("hunt")) {
		t.Fatalf("unrelated pair: %d responses", len(rs))
	}

	bad := func(mutate func([]byte) []byte) {
		t.Helper()
		b := smbSession(t, passwordsShare())
		tr := connectFinance(t, b)
		frame := mutate(chain(openReq(20, tr, "passwords.txt"), related(readReq(21, tr, [16]byte{}, 0, 1), 80)))
		b.send(frame)
		if !b.closedWithoutReply() {
			t.Error("a bad frame was answered")
		}
	}
	for _, next := range []uint32{60, 65, 1 << 20} {
		bad(func(f []byte) []byte { binary.LittleEndian.PutUint32(f[20:24], next); return f })
	}
	bad(func([]byte) []byte {
		var reqs [][]byte
		for i := 0; i < smb2MaxCompound+1; i++ {
			reqs = append(reqs, fourByteReq(0x000d, uint64(30+i), 0))
		}
		return chain(reqs...)
	})
}

func TestSMB2TreeDisconnectAndLogoff(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)
	fid := fileIDOf(t, s.one(openReq(4, tree, "passwords.txt")))
	keep := s.one(treeConnectReq(5, `\\h\Finance`))
	keepTree := le32At(keep, 36)
	kept := fileIDOf(t, s.one(openReq(6, keepTree, "passwords.txt")))

	r := s.one(fourByteReq(0x0004, 7, tree))
	if status(r) != 0 || !bytes.Equal(r[64:], []byte{4, 0, 0, 0}) {
		t.Fatalf("TREE_DISCONNECT: %#x % x", status(r), r[64:])
	}
	if got := le32At(r, 36); got != tree {
		t.Errorf("TREE_DISCONNECT answered for tree %d, want %d", got, tree)
	}
	if r := s.one(readReq(8, keepTree, fid, 0, 1)); status(r) != 0xC0000128 {
		t.Errorf("READ on a disconnected tree's handle: %#x", status(r))
	}
	if r := s.one(readReq(9, tree, fid, 0, 1)); status(r) != 0xC00000C9 {
		t.Errorf("the disconnected TreeId: %#x", status(r))
	}
	if r := s.one(fourByteReq(0x0004, 10, tree)); status(r) != 0xC00000C9 {
		t.Errorf("TREE_DISCONNECT again: %#x", status(r))
	}
	if r := s.one(readReq(11, keepTree, kept, 0, 4)); status(r) != 0 {
		t.Errorf("the other tree's handle: %#x", status(r))
	}

	r = s.one(fourByteReq(0x0002, 12, 0))
	if status(r) != 0 || !bytes.Equal(r[64:], []byte{4, 0, 0, 0}) {
		t.Fatalf("LOGOFF: %#x % x", status(r), r[64:])
	}
	for name, req := range map[string][]byte{
		"READ":         readReq(13, keepTree, kept, 0, 4),
		"TREE_CONNECT": treeConnectReq(13, `\\h\Finance`),
		"LOGOFF":       fourByteReq(0x0002, 13, 0),
	} {
		if r := s.one(req); status(r) != 0xC0000203 {
			t.Errorf("%s after LOGOFF: %#x", name, status(r))
		}
	}
}

// CANCEL gets no reply; CHANGE_NOTIFY and OPLOCK_BREAK are refused
// unreported.
func TestSMB2CancelNotifyAndOplockBreak(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)
	rs := s.do(fourByteReq(0x000c, 4, tree), fourByteReq(0x000d, 5, 0))
	if len(rs) != 1 || le16At(rs[0], 12) != 0x000d {
		t.Fatalf("CANCEL + ECHO: %d responses", len(rs))
	}
	for _, cmd := range []uint16{0x000f, 0x0012} {
		if r := s.one(smb2Req(cmd, 6, testSessionID, tree, make([]byte, 32))); status(r) != 0xC00000BB {
			t.Errorf("command %#x: %#x", cmd, status(r))
		}
	}
	if n := len(s.triggers.all()); n != 3 {
		t.Errorf("%d reports", n)
	}
}

// One connection reports at most 16 tree connects; the rest are served and
// counted in its summary line.
func TestSMB2TreeConnectReportsAreCapped(t *testing.T) {
	logs := captureLogSafe(t)
	s := smbSession(t, passwordsShare())
	for i := 0; i < smb2MaxTreeConnectReports+4; i++ {
		s.one(treeConnectReq(uint64(3+i), `\\h\C$`))
	}
	if n := len(eventsOf(s.triggers.all(), "tree_connect")); n != smb2MaxTreeConnectReports {
		t.Errorf("%d tree_connect reports, want %d", n, smb2MaxTreeConnectReports)
	}
	s.close()
	if line := logs.line("commands: "); !strings.Contains(line, "tree connects not reported: 4") {
		t.Errorf("summary %q", line)
	}
	got := eventsOf(s.triggers.all(), "refusals_truncated")
	if len(got) != 1 || got[0].Severity != "medium" || got[0].Detail["tree_connects"] != 4 ||
		got[0].Detail["refusals"] != 0 || got[0].Detail["source_ip"] == nil {
		t.Errorf("refusals_truncated %+v", got)
	}
}

// Refusals and tree connects that went unreported are counted in one
// refusals_truncated report when the connection ends.
func TestSMB2UnreportedRefusalsAreCountedOnce(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)
	fid := fileIDOf(t, s.one(openReq(4, tree, "passwords.txt")))
	for i := 0; i < smb2MaxRefusalReports+2; i++ {
		s.one(writeReq(uint64(5+i), tree, fid, []byte("x")))
	}
	// With the Finance connect above: two over the cap.
	for i := 0; i < smb2MaxTreeConnectReports+1; i++ {
		s.one(treeConnectReq(uint64(30+i), `\\h\C$`))
	}
	if n := len(eventsOf(s.triggers.all(), "refusals_truncated")); n != 0 {
		t.Fatalf("%d refusals_truncated before the connection ended", n)
	}
	s.close()
	got := eventsOf(s.triggers.all(), "refusals_truncated")
	if len(got) != 1 || got[0].Detail["refusals"] != 2 || got[0].Detail["tree_connects"] != 2 {
		t.Errorf("refusals_truncated %+v", got)
	}

	// Nothing unreported: no report.
	s = smbSession(t, passwordsShare())
	tree = connectFinance(t, s)
	s.one(createReq(4, tree, "new.txt", readAccess, 5, 0))
	s.close()
	if n := len(eventsOf(s.triggers.all(), "refusals_truncated")); n != 0 {
		t.Errorf("%d refusals_truncated with every refusal reported", n)
	}
}

// A related chain stops after a command that left it no handle; a command
// that fails on a valid handle passes the handle on, so a related CLOSE
// still closes it (as Windows and Samba do).
func TestSMB2AFailedCommandOnAHandleDoesNotStopTheChain(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)
	for i := 0; i < smb2MaxOpens+1; i++ {
		id := uint64(10 + 3*i)
		rs := s.do(openReq(id, tree, "passwords.txt"),
			related(readReq(id+1, tree, [16]byte{}, 1000, 10), 80),
			related(closeReq(id+2, tree, [16]byte{}, 0), 72))
		if len(rs) != 3 || status(rs[0]) != 0 || status(rs[1]) != 0xC0000011 || status(rs[2]) != 0 {
			t.Fatalf("frame %d: %d responses, statuses %#x %#x %#x", i, len(rs), status(rs[0]), status(rs[1]), status(rs[2]))
		}
	}
	if r := s.one(openReq(100, tree, "passwords.txt")); status(r) != 0 {
		t.Errorf("an open after 17 chains with a failed READ: %#x", status(r))
	}

	// A refused WRITE on the handle passes it on too.
	rs := s.do(openReq(101, tree, "passwords.txt"),
		related(writeReq(102, tree, [16]byte{}, []byte("x")), 80),
		related(closeReq(103, tree, [16]byte{}, 0), 72))
	if len(rs) != 3 || status(rs[1]) != 0xC0000022 || status(rs[2]) != 0 {
		t.Errorf("CREATE + refused WRITE + CLOSE: statuses %#x %#x", status(rs[1]), status(rs[2]))
	}
	// A failed CREATE fails the related commands after it with its status.
	rs = s.do(openReq(104, tree, "missing"),
		related(readReq(105, tree, [16]byte{}, 0, 10), 80),
		related(closeReq(106, tree, [16]byte{}, 0), 72))
	if len(rs) != 3 || status(rs[1]) != 0xC0000034 || status(rs[2]) != 0xC0000034 {
		t.Errorf("failed CREATE chain: statuses %#x %#x", status(rs[1]), status(rs[2]))
	}
}

// A CANCEL in a chain is not the command the next related one relates to.
func TestSMB2ACancelInAChainIsNotThePreviousCommand(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)
	rs := s.do(openReq(10, tree, "passwords.txt"),
		fourByteReq(0x000c, 11, tree),
		related(readReq(12, tree, [16]byte{}, 0, 4), 80))
	if len(rs) != 2 || status(rs[0]) != 0 || status(rs[1]) != 0 || !bytes.Equal(rs[1][80:84], []byte("hunt")) {
		t.Fatalf("CREATE + CANCEL + related READ: %d responses", len(rs))
	}
}

// A CreateDisposition past FILE_OVERWRITE_IF (5) is a malformed request,
// not a write.
func TestSMB2AnUnknownDispositionIsInvalid(t *testing.T) {
	s := smbSession(t, passwordsShare())
	tree := connectFinance(t, s)
	for _, d := range []uint32{6, 0xFFFFFFFF} {
		if r := s.one(createReq(4, tree, "passwords.txt", readAccess, d, 0)); status(r) != 0xC000000D {
			t.Errorf("disposition %#x: %#x", d, status(r))
		}
	}
	if n := len(eventsOf(s.triggers.all(), "write_refused")); n != 0 {
		t.Errorf("%d refusals reported", n)
	}
}

func TestSMBFileTimeAndDecoyIndex(t *testing.T) {
	if got := smbFileTime(time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC)); got != 0 {
		t.Errorf("1601: %d", got)
	}
	if got := smbFileTime(time.Unix(0, 0)); got != 116444736000000000 {
		t.Errorf("the Unix epoch: %d", got)
	}
	if got := smbFileTime(passwordsModified); got != binary.LittleEndian.Uint64(filetime(passwordsModified)) {
		t.Errorf("smbFileTime and filetime disagree: %d", got)
	}
	a, b := seedOf(1), seedOf(2)
	if decoyIndex(a, "x.txt") != decoyIndex(a, "x.txt") || decoyIndex(a, "x.txt") == decoyIndex(a, "y.txt") ||
		decoyIndex(a, "x.txt") == decoyIndex(b, "x.txt") || decoyIndex(a, "x.txt") == 0 {
		t.Error("decoyIndex is not stable per identity and name")
	}
}

// A new sensor set closes the connections the previous one accepted.
func TestASensorRestartEndsOpenSessions(t *testing.T) {
	captureLogSafe(t)
	registerFunc(t, "test_smb_restart", SMBSensor{}.Start)
	port := freePort(t)
	spec := func(file string) []SensorSpec {
		return []SensorSpec{{ID: "s1", Kind: "test_smb_restart", Enabled: true, Config: map[string]interface{}{
			"port": float64(port), "share": "Finance", "files": []interface{}{map[string]interface{}{"name": file, "text": "x"}},
		}}}
	}
	negotiate := func(c net.Conn) error {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(netbiosFrame(smb2NegotiateReq(0, 0x0210))); err != nil {
			return err
		}
		head := make([]byte, 4)
		if _, err := io.ReadFull(c, head); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, int(head[1])<<16|int(head[2])<<8|int(head[3])))
		return err
	}
	dialSensor := func() net.Conn {
		t.Helper()
		var c net.Conn
		waitFor(t, 2*time.Second, "the sensor to listen", func() bool {
			var err error
			c, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
			return err == nil
		})
		t.Cleanup(func() { c.Close() })
		return c
	}

	StartAll(spec("a.txt"), discardTriggers)
	first := dialSensor()
	if err := negotiate(first); err != nil {
		t.Fatalf("first NEGOTIATE: %v", err)
	}

	StartAll(spec("b.txt"), discardTriggers)
	_ = first.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	_, err := first.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("the first connection is still served")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("the first connection was left open after %s", time.Since(start))
	}

	second := dialSensor()
	if err := negotiate(second); err != nil {
		t.Fatalf("NEGOTIATE on the new sensor: %v", err)
	}
	if st := States(); len(st) != 1 || st[0].Panics != 0 || st[0].State != "running" {
		t.Errorf("States() = %+v", st)
	}
}

// A connection that ends with credentials it did not report reports their
// count once.
func TestSMB2UnreportedCredentialsAreCountedOnce(t *testing.T) {
	fixSMBIDs(t)
	frames := [][]byte{smb2NegotiateReq(0, 0x0210)}
	for i := uint64(0); i < 5; i++ {
		frames = append(frames,
			smb2SessionSetupReq(1+2*i, 0, spnegoNegTokenInit(ntlmNegotiateMessage())),
			smb2SessionSetupReq(2+2*i, testSessionID, spnegoNegTokenResp(ntlmv2Authenticate())))
	}
	for _, cfg := range []smbConfig{shareConfig(), {}} {
		var triggers triggerLog
		runSMB(t, cfg, triggers.report, frames...)
		got := eventsOf(triggers.all(), "credentials_truncated")
		if cfg.Share == "" {
			// Without a share the first logon is refused and the
			// connection closed: nothing goes unreported.
			if len(got) != 0 {
				t.Errorf("without a share: %+v", got)
			}
			continue
		}
		if len(got) != 1 || got[0].Detail["count"] != 2 || got[0].Severity != "medium" || got[0].Detail["source_ip"] == nil {
			t.Errorf("credentials_truncated %+v", got)
		}
	}
	// Three or fewer: no count.
	var triggers triggerLog
	runSMB(t, shareConfig(), triggers.report, frames[:7]...)
	if n := countEvents(triggers.all(), "credentials_truncated"); n != 0 {
		t.Errorf("%d credentials_truncated after three logons", n)
	}
}

// The cracking line leaves out responses over maxHashcatResponse bytes and
// names over maxHashcatName.
func TestReportableHashcatLineBounds(t *testing.T) {
	v2 := func(nt int, user, domain string) *ntlmAuth {
		return &ntlmAuth{Username: user, Domain: domain, LmResponse: make([]byte, 24), NtlmResponse: make([]byte, nt)}
	}
	for _, c := range []struct {
		name string
		auth *ntlmAuth
		want bool
	}{
		{"NT 4096", v2(maxHashcatResponse, "alice", "CORP"), true},
		{"NT 4097", v2(maxHashcatResponse+1, "alice", "CORP"), false},
		{"LM 4097", &ntlmAuth{Username: "alice", Domain: "CORP", LmResponse: make([]byte, maxHashcatResponse+1), NtlmResponse: make([]byte, 60)}, false},
		{"user 256", v2(60, strings.Repeat("u", maxHashcatName), "CORP"), true},
		{"user 257", v2(60, strings.Repeat("u", maxHashcatName+1), "CORP"), false},
		{"domain 257", v2(60, "alice", strings.Repeat("d", maxHashcatName+1)), false},
	} {
		if got := reportableHashcatLine(c.auth) != ""; got != c.want {
			t.Errorf("%s: a line: %v, want %v", c.name, got, c.want)
		}
	}
}

// bigShare serves backup.bin, a 256 KiB token file (the largest a token's
// file may be).
func bigShare() (smbConfig, []byte) {
	data := make([]byte, 256<<10)
	for i := range data {
		data[i] = byte(i * 7)
	}
	return passwordsShare(map[string]interface{}{
		"name": "backup.bin", "data": base64.StdEncoding.EncodeToString(data), "artifact_of": "k7m2p9q4r8",
	}), data
}

// sixteenReads is a compound frame of 16 READs of 64 KiB of fid.
func sixteenReads(tree uint32, fid [16]byte) []byte {
	var reqs [][]byte
	for i := 0; i < smb2MaxCompound; i++ {
		reqs = append(reqs, readReq(uint64(10+i), tree, fid, uint64(i%4)*smb2MaxRead, smb2MaxRead))
	}
	return chain(reqs...)
}

// The READs of one compound frame serve at most smb2MaxRead bytes
// together: a READ past that answers STATUS_INSUFFICIENT_RESOURCES, and
// the next frame has the whole amount again.
func TestSMB2CompoundReadsShareOneReadsWorth(t *testing.T) {
	cfg, data := bigShare()
	s := smbSession(t, cfg)
	tree := connectFinance(t, s)
	fid := fileIDOf(t, s.one(openReq(4, tree, "backup.bin")))
	for round := 0; round < 2; round++ {
		s.send(sixteenReads(tree, fid))
		frame, err := s.recv()
		if err != nil {
			t.Fatal(err)
		}
		rs := smb2Commands(t, frame)
		if len(rs) != smb2MaxCompound {
			t.Fatalf("%d responses", len(rs))
		}
		if status(rs[0]) != 0 || le32At(rs[0], 68) != smb2MaxRead || !bytes.Equal(rs[0][80:], data[:smb2MaxRead]) {
			t.Errorf("round %d: the first READ: %#x, %d bytes", round, status(rs[0]), le32At(rs[0], 68))
		}
		for i, r := range rs[1:] {
			if status(r) != statusInsufficientResources || le64At(r, 24) != uint64(11+i) {
				t.Errorf("round %d: READ %d: %#x, message id %d", round, i+2, status(r), le64At(r, 24))
			}
		}
	}
	// Two READs of 32 KiB fit together; a third does not.
	half := uint32(smb2MaxRead / 2)
	rs := s.do(readReq(40, tree, fid, 0, half), readReq(41, tree, fid, uint64(half), half), readReq(42, tree, fid, 0, 1))
	if status(rs[0]) != 0 || status(rs[1]) != 0 || !bytes.Equal(rs[1][80:], data[half:2*half]) || status(rs[2]) != statusInsufficientResources {
		t.Errorf("32 KiB twice, then 1 byte: %#x %#x %#x", status(rs[0]), status(rs[1]), status(rs[2]))
	}
	if n := len(eventsOf(s.triggers.all(), "file_read")); n != 1 {
		t.Errorf("%d file_read reports", n)
	}
}

// 128 connections, each sent a frame of 16 READs of 64 KiB and reading
// none of the answers: the heap they hold stays under 64 MiB (it was
// about 470 MiB, each READ's bytes copied several times).
func TestSMB2CompoundReadsHeapIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("128 connections")
	}
	cfg, _ := bigShare()
	const conns = maxSensorConns
	sessions := make([]*smbTestSession, conns)
	fids := make([][16]byte, conns)
	trees := make([]uint32, conns)
	for i := range sessions {
		sessions[i] = smbSession(t, cfg)
		trees[i] = connectFinance(t, sessions[i])
		fids[i] = fileIDOf(t, sessions[i].one(openReq(4, trees[i], "backup.bin")))
	}
	var before, held runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i, s := range sessions {
		s.send(sixteenReads(trees[i], fids[i]))
	}
	// Each handler reads its frame (a 150 ms wait for more), answers,
	// and blocks writing to a client that does not read.
	time.Sleep(time.Second)
	runtime.GC()
	runtime.ReadMemStats(&held)
	grown := int64(held.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("128 connections × 16 READs: the heap grew %.1f MiB (%d → %d bytes), %.1f MiB allocated",
		float64(grown)/(1<<20), before.HeapAlloc, held.HeapAlloc, float64(held.TotalAlloc-before.TotalAlloc)/(1<<20))
	if grown > 64<<20 {
		t.Errorf("the heap grew %.1f MiB, over 64 MiB", float64(grown)/(1<<20))
	}
	for _, s := range sessions {
		if _, err := s.recv(); err != nil {
			t.Fatal(err)
		}
	}
}
