// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"time"
)

func queryDirReq(msgID uint64, tree uint32, fid [16]byte, class, flags byte, pattern string, outLen uint32) []byte {
	return queryDirRaw(msgID, tree, fid, class, flags, utf16Encode(pattern), outLen)
}

func queryDirRaw(msgID uint64, tree uint32, fid [16]byte, class, flags byte, pattern []byte, outLen uint32) []byte {
	body := make([]byte, 32)
	binary.LittleEndian.PutUint16(body[0:], 33)
	body[2], body[3] = class, flags
	copy(body[8:24], fid[:])
	binary.LittleEndian.PutUint16(body[24:], 96)
	binary.LittleEndian.PutUint16(body[26:], uint16(len(pattern)))
	binary.LittleEndian.PutUint32(body[28:], outLen)
	buf := pattern
	if len(buf) == 0 {
		buf = []byte{0}
	}
	return smb2Req(0x000e, msgID, testSessionID, tree, append(body, buf...))
}

func queryInfoReq(msgID uint64, tree uint32, fid [16]byte, infoType, class byte, outLen uint32) []byte {
	body := make([]byte, 41)
	binary.LittleEndian.PutUint16(body[0:], 41)
	body[2], body[3] = infoType, class
	binary.LittleEndian.PutUint32(body[4:], outLen)
	binary.LittleEndian.PutUint16(body[8:], 104)
	copy(body[24:40], fid[:])
	return smb2Req(0x0010, msgID, testSessionID, tree, body)
}

// outputOf is a QUERY_DIRECTORY or QUERY_INFO response's output buffer.
func outputOf(t *testing.T, r []byte) []byte {
	t.Helper()
	if len(r) < 72 || le16At(r, 64) != 9 {
		t.Fatalf("not a query response: status %#x, % x", status(r), r[64:])
	}
	off, n := int(le16At(r, 66)), int(le32At(r, 68))
	if off != 72 || off+n > len(r) {
		t.Fatalf("output %d+%d in a %d-byte response", off, n, len(r))
	}
	return r[off : off+n]
}

// dirEntries walks a listing by NextEntryOffset.
func dirEntries(t *testing.T, out []byte) [][]byte {
	t.Helper()
	var es [][]byte
	for off := 0; ; {
		if off+4 > len(out) {
			t.Fatalf("an entry at %d of %d bytes", off, len(out))
		}
		next := int(le32At(out, off))
		if next == 0 {
			return append(es, out[off:])
		}
		if next%8 != 0 || off+next > len(out) {
			t.Fatalf("NextEntryOffset %d at %d of %d", next, off, len(out))
		}
		es = append(es, out[off:off+next])
		off += next
	}
}

// entryName is an entry's name for a class whose name is at nameAt and
// whose FileNameLength is at lenAt.
func entryName(t *testing.T, e []byte, lenAt, nameAt int) string {
	t.Helper()
	n := int(le32At(e, lenAt))
	if nameAt+n > len(e) {
		t.Fatalf("a name of %d bytes at %d in a %d-byte entry", n, nameAt, len(e))
	}
	s, _ := decodeUTF16(e[nameAt : nameAt+n])
	return s
}

func names25(t *testing.T, r []byte) []string {
	t.Helper()
	var out []string
	for _, e := range dirEntries(t, outputOf(t, r)) {
		out = append(out, entryName(t, e, 60, 104))
	}
	return out
}

func listingShare() smbConfig {
	data := make([]byte, 20000)
	return smbConfig{Share: "Finance", seed: listingSeed, FS: ParseDecoyFiles(map[string]interface{}{
		"agent_id": "agt_test",
		"files": []interface{}{
			map[string]interface{}{"name": "notes.txt", "text": "hello notes"},
			map[string]interface{}{"name": "Q3-forecast.docx", "data": base64.StdEncoding.EncodeToString(data)},
		},
	})}
}

// listingSeed is listingShare's seed.
var listingSeed = seedOf(5)

func testIdentity() Identity {
	return Resolve(map[string]interface{}{"agent_hostname": "testhost", "agent_id": "agt_test"}, "smb")
}

func openRoot(t *testing.T, s *smbTestSession, tree uint32) [16]byte {
	t.Helper()
	return fileIDOf(t, s.one(createReq(90, tree, "", readAccess, 1, 0x01)))
}

func TestSMB2ListingThenNoMoreFilesThenRestart(t *testing.T) {
	s := smbSession(t, listingShare())
	tree := connectFinance(t, s)
	root := openRoot(t, s, tree)
	all := []string{".", "..", "notes.txt", "Q3-forecast.docx"}

	r := s.one(queryDirReq(5, tree, root, 0x25, 0, "*", 65536))
	if status(r) != 0 {
		t.Fatalf("call 1: %#x", status(r))
	}
	if got := names25(t, r); strings.Join(got, "|") != strings.Join(all, "|") {
		t.Fatalf("call 1 lists %q", got)
	}
	es := dirEntries(t, outputOf(t, r))
	e := es[2]
	if le64At(e, 40) != 11 || le64At(e, 48) != 4096 || le32At(e, 56) != 0x20 || le32At(e, 60) != 18 {
		t.Errorf("notes.txt: EndOfFile %d AllocationSize %d attributes %#x FileNameLength %d",
			le64At(e, 40), le64At(e, 48), le32At(e, 56), le32At(e, 60))
	}
	if !bytes.Equal(e[104:122], utf16Encode("notes.txt")) || le64At(e, 96) != decoyIndex(listingSeed, "notes.txt") {
		t.Errorf("notes.txt: name % x FileId %#x", e[104:122], le64At(e, 96))
	}
	if le32At(e, 0) != 128 || le32At(e, 4) != 0 || e[68] != 0 || !bytes.Equal(e[70:94], make([]byte, 24)) {
		t.Errorf("notes.txt: NextEntryOffset %d FileIndex %d ShortName % x", le32At(e, 0), le32At(e, 4), e[68:94])
	}
	modified, _ := testIdentityFile(t, "notes.txt")
	if le64At(e, 24) != smbFileTime(modified) {
		t.Errorf("notes.txt LastWriteTime %#x", le64At(e, 24))
	}
	for _, dot := range es[:2] {
		if le32At(dot, 56) != 0x10 || le64At(dot, 40) != 0 {
			t.Errorf("%q: attributes %#x size %d", entryName(t, dot, 60, 104), le32At(dot, 56), le64At(dot, 40))
		}
	}
	if le32At(es[3], 0) != 0 {
		t.Errorf("the last NextEntryOffset %d", le32At(es[3], 0))
	}

	if r := s.one(queryDirReq(6, tree, root, 0x25, 0, "*", 65536)); status(r) != 0x80000006 {
		t.Errorf("call 2: %#x", status(r))
	}
	for i, flags := range []byte{0x01, 0x10} {
		r := s.one(queryDirReq(uint64(7+i), tree, root, 0x25, flags, "*", 65536))
		if status(r) != 0 || strings.Join(names25(t, r), "|") != strings.Join(all, "|") {
			t.Errorf("flags %#x: %#x", flags, status(r))
		}
	}
	if r := s.one(queryDirReq(9, tree, root, 0x25, 0, "*", 65536)); status(r) != 0x80000006 {
		t.Errorf("call 5: %#x", status(r))
	}
	// SMB2_INDEX_SPECIFIED is ignored, as Windows does: the scan goes on.
	r = s.one(queryDirReq(10, tree, root, 0x25, 0x04, "*", 65536))
	if status(r) != 0x80000006 {
		t.Errorf("INDEX_SPECIFIED: %#x", status(r))
	}

	listed := eventsOf(s.triggers.all(), "share_listed")
	if len(listed) != 1 {
		t.Fatalf("%d share_listed reports", len(listed))
	}
	d := listed[0]
	if d.Severity != "medium" || d.Detail["share"] != "Finance" || d.Detail["username"] != "alice" ||
		d.Detail["domain"] != "CORP" || d.Detail["source_ip"] == nil ||
		strings.Join(stringsOf(d.Detail["files"]), ",") != "notes.txt,Q3-forecast.docx" {
		t.Errorf("share_listed %+v", d)
	}
	// Another handle, another listing: still one report.
	other := openRoot(t, s, tree)
	s.one(queryDirReq(11, tree, other, 0x25, 0, "*", 65536))
	if n := len(eventsOf(s.triggers.all(), "share_listed")); n != 1 {
		t.Errorf("%d share_listed reports after a second listing", n)
	}
}

// testIdentityFile is the modified time listingShare gives name.
func testIdentityFile(t *testing.T, name string) (time.Time, bool) {
	t.Helper()
	f, ok := listingShare().FS.Lookup(name)
	return f.Modified, ok
}

func TestSMB2ListingPatternsClassesAndBuffers(t *testing.T) {
	s := smbSession(t, listingShare())
	tree := connectFinance(t, s)
	list := func(pattern string, class, flags byte, outLen uint32) []byte {
		t.Helper()
		root := openRoot(t, s, tree)
		r := s.one(queryDirReq(5, tree, root, class, flags, pattern, outLen))
		s.one(closeReq(6, tree, root, 0))
		return r
	}
	for pattern, want := range map[string]string{
		"notes.txt": "notes.txt", "NOTES.TXT": "notes.txt", "*.docx": "Q3-forecast.docx", "n?tes.txt": "notes.txt",
		"*.*": ".|..|notes.txt|Q3-forecast.docx", "": ".|..|notes.txt|Q3-forecast.docx", ".": ".",
		`notes"txt`: "notes.txt", "notes.tx>": "notes.txt", "<.docx": "Q3-forecast.docx", "q3*": "Q3-forecast.docx",
	} {
		r := list(pattern, 0x25, 0, 65536)
		if status(r) != 0 {
			t.Errorf("%q: %#x", pattern, status(r))
			continue
		}
		if got := strings.Join(names25(t, r), "|"); got != want {
			t.Errorf("%q lists %q, want %q", pattern, got, want)
		}
	}
	for _, pattern := range []string{"zzz*", `..\notes.txt`, "notes.txt\x00", "*.doc"} {
		if r := list(pattern, 0x25, 0, 65536); status(r) != 0xC000000F {
			t.Errorf("%q: %#x, want NO_SUCH_FILE", pattern, status(r))
		}
	}

	for class, nameAt := range map[byte]int{0x03: 94, 0x02: 68, 0x26: 80, 0x01: 64, 0x0c: 12, 0x25: 104} {
		r := list("*", class, 0, 65536)
		if status(r) != 0 {
			t.Errorf("class %#x: %#x", class, status(r))
			continue
		}
		es := dirEntries(t, outputOf(t, r))
		lenAt := 60
		if class == 0x0c {
			lenAt = 8
		}
		if len(es) != 4 || entryName(t, es[2], lenAt, nameAt) != "notes.txt" {
			t.Errorf("class %#x: %d entries", class, len(es))
		}
		if class == 0x26 && le64At(es[2], 72) != decoyIndex(listingSeed, "notes.txt") {
			t.Errorf("class 0x26: FileId %#x", le64At(es[2], 72))
		}
	}
	if r := list("*", 0x99, 0, 65536); status(r) != 0xC0000003 {
		t.Errorf("class 0x99: %#x", status(r))
	}

	// One entry a call, then the end.
	root := openRoot(t, s, tree)
	for i, want := range []string{".", "..", "notes.txt", "Q3-forecast.docx"} {
		r := s.one(queryDirReq(uint64(10+i), tree, root, 0x25, 0x02, "*", 65536))
		if got := names25(t, r); status(r) != 0 || len(got) != 1 || got[0] != want {
			t.Errorf("single entry %d: %#x %q", i, status(r), got)
		}
	}
	if r := s.one(queryDirReq(14, tree, root, 0x25, 0x02, "*", 65536)); status(r) != 0x80000006 {
		t.Errorf("after the single entries: %#x", status(r))
	}
	s.one(closeReq(15, tree, root, 0))

	// A buffer of 150 bytes holds one entry a call; the scan goes on.
	root = openRoot(t, s, tree)
	for i, want := range []string{".", "..", "notes.txt", "Q3-forecast.docx"} {
		r := s.one(queryDirReq(uint64(20+i), tree, root, 0x25, 0, "*", 150))
		if got := names25(t, r); status(r) != 0 || len(got) != 1 || got[0] != want || len(outputOf(t, r)) > 150 {
			t.Errorf("150 bytes, call %d: %#x %q", i, status(r), got)
		}
	}
	s.one(closeReq(25, tree, root, 0))

	if r := list("*", 0x25, 0, 50); status(r) != 0xC0000004 {
		t.Errorf("50 bytes: %#x", status(r))
	}
	if r := list("*", 0x25, 0, 103); status(r) != 0xC0000004 {
		t.Errorf("103 bytes: %#x", status(r))
	}
	// The fixed part fits, the name does not: the entry with the part of
	// its name that fits, and BUFFER_OVERFLOW (MS-FSA 2.1.5.6.3).
	r := list("notes.txt", 0x25, 0, 108)
	if status(r) != 0x80000005 {
		t.Fatalf("108 bytes: %#x", status(r))
	}
	if out := outputOf(t, r); len(out) != 108 || le32At(out, 60) != 18 || !bytes.Equal(out[104:108], utf16Encode("no")) {
		t.Errorf("108 bytes: % x", out)
	}
	// An odd buffer: the name is cut on a character boundary, so 105
	// bytes give the fixed part alone and 109 two characters.
	for outLen, chars := range map[uint32]int{105: 0, 106: 1, 109: 2} {
		r := list("notes.txt", 0x25, 0, outLen)
		out := outputOf(t, r)
		if status(r) != 0x80000005 || len(out) != 104+2*chars || le32At(out, 60) != 18 ||
			!bytes.Equal(out[104:], utf16Encode("notes.txt")[:2*chars]) {
			t.Errorf("%d bytes: %#x % x", outLen, status(r), out[100:])
		}
	}
	if r := list("*", 0x25, 0, 65537); status(r) != 0xC000000D {
		t.Errorf("65537 bytes: %#x", status(r))
	}

	fid := fileIDOf(t, s.one(openReq(30, tree, "notes.txt")))
	if r := s.one(queryDirReq(31, tree, fid, 0x25, 0, "*", 65536)); status(r) != 0xC000000D {
		t.Errorf("on a file handle: %#x", status(r))
	}
	s.one(closeReq(32, tree, fid, 0))
	root = openRoot(t, s, tree)
	if r := s.one(queryDirRaw(33, tree, root, 0x25, 0, make([]byte, 512), 65536)); status(r) != 0xC000000D {
		t.Errorf("FileNameLength 512: %#x", status(r))
	}
	// An empty pattern whose offset is past the message: the offset of no
	// bytes is not read (a fuzzer's find).
	far := queryDirRaw(33, tree, root, 0x25, 0x01, nil, 65536)
	binary.LittleEndian.PutUint16(far[88:], 0xffff)
	if r := s.one(far); status(r) != 0 || len(names25(t, r)) != 4 {
		t.Errorf("an empty pattern at offset 0xffff: %#x", status(r))
	}
	if r := s.one(queryDirRaw(33, tree, root, 0x25, 0, []byte{'*'}, 65536)); status(r) != 0xC000000D {
		t.Errorf("a pattern of odd length: %#x", status(r))
	}
	for _, pattern := range []string{strings.Repeat("*", 255), strings.Repeat("*a", 127) + "b", strings.Repeat("<>", 127)} {
		start := time.Now()
		r := s.one(queryDirReq(34, tree, root, 0x25, 0x01, pattern, 65536))
		if d := time.Since(start); d > 100*time.Millisecond {
			t.Errorf("a pattern of %d characters took %s", len(pattern), d)
		}
		if st := status(r); st != 0 && st != 0xC000000F {
			t.Errorf("a pattern of %d characters: %#x", len(pattern), st)
		}
	}
	if n := len(eventsOf(s.triggers.all(), "share_listed")); n != 1 {
		t.Errorf("%d share_listed reports", n)
	}
}

func TestSMBNameMatching(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{
		{"*", "notes.txt", true}, {"*", ".", true}, {"*.*", "..", true}, {"*.*", "README", false},
		{"*.txt", "notes.txt", true}, {"*.txt", "notes.txt.bak", false}, {"*.TXT", "notes.txt", true},
		{"?otes.txt", "notes.txt", true}, {"?otes.txt", "otes.txt", false}, {"notes.tx?", "notes.tx", false},
		{"<.txt", "a.b.txt", true}, {"<.txt", "a.txt", true}, {"<", "a.b", false}, {"<", "ab", true},
		{"a>>>.txt", "a.txt", true}, {"a>>>.txt", "abcd.txt", true}, {"a>>>.txt", "abcde.txt", false},
		{`a"txt`, "a.txt", true}, {`a"`, "a", true}, {`a"`, "ab", false},
		{"", "x", false}, {"x", "", false}, {"**", "", true},
		{strings.Repeat("*a", 127) + "b", strings.Repeat("a", 64), false},
		{"ü*", "ü.txt", true}, {"Ü*", "ü.txt", false},
	} {
		if got := smbMatch(c.pattern, c.name); got != c.want {
			t.Errorf("smbMatch(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}

func TestSMB2QueryInfo(t *testing.T) {
	s := smbSession(t, listingShare())
	tree := connectFinance(t, s)
	fid := fileIDOf(t, s.one(openReq(4, tree, "notes.txt")))
	root := openRoot(t, s, tree)
	id := testIdentity()
	q := func(fid [16]byte, infoType, class byte, outLen uint32) []byte {
		t.Helper()
		return s.one(queryInfoReq(5, tree, fid, infoType, class, outLen))
	}
	out := func(r []byte) []byte { t.Helper(); return outputOf(t, r) }

	if o := out(q(fid, 1, 5, 1024)); len(o) != 24 || le64At(o, 8) != 11 || le64At(o, 0) != 4096 || le32At(o, 16) != 1 || o[21] != 0 {
		t.Errorf("1/5: % x", o)
	}
	if o := out(q(root, 1, 5, 1024)); len(o) != 24 || o[21] != 1 {
		t.Errorf("1/5 on the root: % x", o)
	}
	modified, _ := testIdentityFile(t, "notes.txt")
	if o := out(q(fid, 1, 4, 1024)); len(o) != 40 || le64At(o, 16) != smbFileTime(modified) || le32At(o, 32) != 0x20 {
		t.Errorf("1/4: % x", o)
	}
	o := out(q(fid, 1, 18, 1024))
	if len(o) != 100+20 || le32At(o, 96) != 20 || !bytes.Equal(o[100:], utf16Encode(`\notes.txt`)) {
		t.Errorf("1/18: % x", o)
	}
	if le64At(o, 0+16) != smbFileTime(modified) || le64At(o, 48) != 11 || le64At(o, 64) != decoyIndex(listingSeed, "notes.txt") ||
		le32At(o, 76) != 0x001200A9 {
		t.Errorf("1/18 fields: % x", o[:100])
	}
	if o := out(q(root, 1, 18, 1024)); le32At(o, 96) != 2 || !bytes.Equal(o[100:], utf16Encode(`\`)) || o[61] != 1 {
		t.Errorf("1/18 on the root: % x", o)
	}
	if o := out(q(fid, 1, 34, 1024)); len(o) != 56 || le64At(o, 40) != 11 || le32At(o, 48) != 0x20 {
		t.Errorf("1/34: % x", o)
	}
	if o := out(q(fid, 1, 6, 1024)); len(o) != 8 || le64At(o, 0) != decoyIndex(listingSeed, "notes.txt") {
		t.Errorf("1/6: % x", o)
	}
	if o := out(q(fid, 1, 7, 1024)); !bytes.Equal(o, []byte{0, 0, 0, 0}) {
		t.Errorf("1/7: % x", o)
	}
	if o := out(q(fid, 1, 35, 1024)); !bytes.Equal(o, []byte{0x20, 0, 0, 0, 0, 0, 0, 0}) {
		t.Errorf("1/35: % x", o)
	}
	// FileStreamInformation: the unnamed data stream of a file; none for
	// a directory.
	if o := out(q(fid, 1, 22, 1024)); len(o) != 38 || le32At(o, 4) != 14 || le64At(o, 8) != 11 || le64At(o, 16) != 4096 ||
		!bytes.Equal(o[24:], utf16Encode("::$DATA")) {
		t.Errorf("1/22: % x", o)
	}
	if r := q(root, 1, 22, 1024); status(r) != 0 || len(out(r)) != 0 {
		t.Errorf("1/22 on the root: %#x", status(r))
	}
	// Below sizeof(FILE_STREAM_INFORMATION), 32, the size is wrong
	// whatever the streams (MS-FSA 2.1.5.12.29): a directory, which has
	// none, too. From 32 bytes a directory's answer is empty, and a file's
	// one stream, which needs 38, does not fit and is left out whole.
	for _, c := range []struct {
		fid    [16]byte
		outLen uint32
		want   uint32
	}{{fid, 30, 0xC0000004}, {root, 30, 0xC0000004}, {root, 0, 0xC0000004}, {root, 31, 0xC0000004},
		{root, 32, 0}, {fid, 32, 0x80000005}, {fid, 37, 0x80000005}} {
		if r := q(c.fid, 1, 22, c.outLen); status(r) != c.want || status(r)&0xC0000000 != 0xC0000000 && len(out(r)) != 0 {
			t.Errorf("1/22 in %d bytes: %#x, want %#x", c.outLen, status(r), c.want)
		}
	}

	if o := out(q(root, 2, 5, 1024)); le32At(o, 0) != 0x00E700FF || le32At(o, 4) != 255 || le32At(o, 8) != 8 || !bytes.Equal(o[12:], utf16Encode("NTFS")) {
		t.Errorf("2/5: % x", o)
	}
	o3, o7 := out(q(root, 2, 3, 1024)), out(q(root, 2, 7, 1024))
	total := le64At(o3, 0)
	vol := smbVolumeOf(listingSeed)
	if total != vol.total || le64At(o3, 8) != vol.free {
		t.Errorf("2/3 %d/%d, want the seed's %d/%d", total, le64At(o3, 8), vol.total, vol.free)
	}
	if len(o3) != 24 || le64At(o3, 8) >= total || le32At(o3, 16) != 8 || le32At(o3, 20) != 512 {
		t.Errorf("2/3: % x", o3)
	}
	if len(o7) != 32 || le64At(o7, 0) != total || le64At(o7, 8) != le64At(o3, 8) || le64At(o7, 16) != le64At(o3, 8) ||
		le32At(o7, 24) != 8 || le32At(o7, 28) != 512 {
		t.Errorf("2/7: % x", o7)
	}
	// FileFsVolumeInformation: the seed's creation time and serial, no
	// label, object ids supported; at least BlockAlign(18, 8) = 24 bytes
	// asked (MS-FSA 2.1.5.13.1).
	label := utf16Encode(vol.label)
	o = out(q(root, 2, 1, 1024))
	if len(o) != 18+len(label) || le64At(o, 0) != smbFileTime(vol.created) || le32At(o, 8) != vol.serial ||
		le32At(o, 12) != uint32(len(label)) || o[16] != 1 || o[17] != 0 || !bytes.Equal(o[18:], label) {
		t.Errorf("2/1: % x", o)
	}
	if le32At(o, 8) == binary.LittleEndian.Uint32(id.GUID[4:8]) {
		t.Error("the serial is GUID[4:8]")
	}
	if r := q(root, 2, 1, 23); status(r) != 0xC0000004 {
		t.Errorf("2/1 in 23 bytes: %#x", status(r))
	}
	// The label's bytes that fit, as the file system copies them
	// (MS-FSA 2.1.5.13.1).
	if r := q(root, 2, 1, 25); status(r) != 0x80000005 || !bytes.Equal(out(r), o[:25]) {
		t.Errorf("2/1 in 25 bytes: %#x", status(r))
	}
	if o := out(q(root, 2, 4, 1024)); !bytes.Equal(o, []byte{7, 0, 0, 0, 0x20, 0, 0, 0}) {
		t.Errorf("2/4: % x", o)
	}

	// 2/5 in 14 bytes: the fixed part and one character of the name.
	fsHead := []byte{0xff, 0, 0xe7, 0, 0xff, 0, 0, 0, 8, 0, 0, 0}
	r := q(root, 2, 5, 14)
	if status(r) != 0x80000005 || !bytes.Equal(out(r), append(fsHead, 'N', 0)) {
		t.Errorf("2/5 in 14 bytes: %#x % x", status(r), r[64:])
	}
	// 2/5 in 13 bytes: the bytes that fit, half a character too, as the
	// file system copies them (MS-FSA 2.1.5.13.5).
	if r := q(root, 2, 5, 13); status(r) != 0x80000005 || !bytes.Equal(out(r), append(fsHead, 'N')) {
		t.Errorf("2/5 in 13 bytes: %#x % x", status(r), r[64:])
	}
	// FileAllInformation needs BlockAlign(100 + 2, 8) = 104 bytes
	// (MS-FSA 2.1.5.12.3); its name is cut on a character boundary.
	for outLen, want := range map[uint32]int{103: -1, 104: 104, 105: 104, 107: 106, 119: 118, 120: 120} {
		r := q(fid, 1, 18, outLen)
		switch {
		case want < 0 && status(r) != 0xC0000004:
			t.Errorf("1/18 in %d bytes: %#x", outLen, status(r))
		case want == 120 && (status(r) != 0 || len(out(r)) != 120):
			t.Errorf("1/18 in %d bytes: %#x", outLen, status(r))
		case want > 0 && want < 120 && (status(r) != 0x80000005 || len(out(r)) != want || le32At(out(r), 96) != 20):
			t.Errorf("1/18 in %d bytes: %#x, %d bytes", outLen, status(r), len(out(r)))
		}
	}
	// FileAlternateNameInformation checks the size first
	// (MS-FSA 2.1.5.12.4).
	if r := q(fid, 1, 21, 7); status(r) != 0xC0000004 {
		t.Errorf("1/21 in 7 bytes: %#x", status(r))
	}
	if r := q(fid, 1, 21, 8); status(r) != 0xC0000034 {
		t.Errorf("1/21 in 8 bytes: %#x", status(r))
	}

	for _, c := range []struct {
		infoType, class byte
		outLen          uint32
		want            uint32
	}{
		{1, 99, 1024, 0xC0000003}, {2, 99, 1024, 0xC0000003}, {3, 0, 1024, 0xC00000BB}, {4, 0, 1024, 0xC00000BB},
		{1, 5, 4, 0xC0000004}, {1, 18, 101, 0xC0000004}, {2, 7, 31, 0xC0000004}, {1, 5, 0, 0xC0000004},
		{1, 5, 65537, 0xC000000D}, {9, 1, 1024, 0xC000000D},
	} {
		if r := q(fid, c.infoType, c.class, c.outLen); status(r) != c.want {
			t.Errorf("%d/%d in %d bytes: %#x, want %#x", c.infoType, c.class, c.outLen, status(r), c.want)
		}
	}
	var made [16]byte
	if r := q(made, 1, 5, 1024); status(r) != 0xC0000128 {
		t.Errorf("an unknown handle: %#x", status(r))
	}
	if n := len(s.triggers.all()); n != 3 {
		t.Errorf("%d reports, want the three of the session", n)
	}

	// A failed QUERY_INFO passes its handle on: a related CLOSE closes it.
	rs := s.do(openReq(40, tree, "notes.txt"),
		related(queryInfoReq(41, tree, [16]byte{}, 1, 99, 1024), 88),
		related(closeReq(42, tree, [16]byte{}, 0), 72))
	if len(rs) != 3 || status(rs[1]) != 0xC0000003 || status(rs[2]) != 0 {
		t.Errorf("CREATE + failed QUERY_INFO + CLOSE: %#x %#x", status(rs[1]), status(rs[2]))
	}
}

// A server whose highest dialect is 2.1 does not know
// FSCTL_VALIDATE_NEGOTIATE_INFO, which only SMB 3 servers handle
// (MS-SMB2 3.3.5.15.12): Windows Server 2008 R2 answers STATUS_FILE_CLOSED.
// It is counted with the refused IOCTLs, and reported with them only in
// the connection's medium refusals_truncated. DFS referrals on IPC$ get
// what a server that is not DFS-capable answers.
func TestSMB2ValidateNegotiateIsUnknownToA21Server(t *testing.T) {
	s := smbSession(t, listingShare())
	tree := connectFinance(t, s)
	for i, fid := range [][16]byte{allOnes, {}} {
		r := s.one(ioctlReq(uint64(5+i), tree, 0x00140204, fid))
		if status(r) != 0xC0000128 || le16At(r, 64) != 9 {
			t.Errorf("VALIDATE_NEGOTIATE_INFO: %#x % x", status(r), r[64:])
		}
	}
	ipc := le32At(s.one(treeConnectReq(7, `\\h\IPC$`)), 36)
	for _, code := range []uint32{0x00060194, 0x000601B0} {
		if r := s.one(ioctlReq(8, ipc, code, allOnes)); status(r) != 0xC000019C {
			t.Errorf("DFS %#x on IPC$: %#x", code, status(r))
		}
	}
	if n := len(eventsOf(s.triggers.all(), "write_refused")); n != 0 {
		t.Errorf("%d refusals reported", n)
	}
	s.close()
	got := eventsOf(s.triggers.all(), "refusals_truncated")
	if len(got) != 1 || got[0].Severity != "medium" || got[0].Detail["refusals"] != 2 {
		t.Errorf("refusals_truncated %+v", got)
	}
}

func TestSMBFixtureFromSmbclient(t *testing.T) {
	fixture, err := os.ReadFile(smbFixtureLsGetPut)
	if err != nil {
		t.Fatal(err)
	}
	fixSMBIDs(t)
	var triggers triggerLog
	conn := newScriptConn(fixture)
	id := Resolve(map[string]interface{}{"agent_hostname": "testhost", "agent_id": "agt_test"}, "smb")
	handleSMBConn(conn, "tok", id, smbclientShare(), triggers.report)
	rs := netbiosReplies(t, conn.Written())
	if len(rs) < 8 {
		t.Fatalf("%d reply frames", len(rs))
	}
	for i, f := range rs {
		for _, r := range smb2Commands(t, f) {
			switch st := status(r); st {
			case 0, 0xC0000016, 0x80000006, 0xC0000022:
			default:
				t.Errorf("frame %d, command %#x: status %#x", i, le16At(r, 12), st)
			}
		}
	}
	all := triggers.all()
	if d := eventsOf(all, "ntlm_credentials"); len(d) != 1 || d[0].Detail["username"] != "alice" {
		t.Errorf("credentials %+v", d)
	}
	if d := eventsOf(all, "share_listed"); len(d) != 1 || strings.Join(stringsOf(d[0].Detail["files"]), ",") != "notes.txt,Q3-forecast.docx" {
		t.Errorf("share_listed %+v", d)
	}
	if d := eventsOf(all, "file_read"); len(d) != 1 || d[0].Detail["file"] != "notes.txt" {
		t.Errorf("file_read %+v", d)
	}
	if d := eventsOf(all, "write_refused"); len(d) != 1 || d[0].Detail["file"] != "up.txt" {
		t.Errorf("write_refused %+v", d)
	}
	// The READ gave the configured bytes.
	if !bytes.Contains(conn.Written(), []byte("hello from notes\n")) {
		t.Error("notes.txt's content is not in the replies")
	}
}
