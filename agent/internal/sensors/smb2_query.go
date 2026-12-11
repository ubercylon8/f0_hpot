// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"encoding/binary"
	"fmt"
	"log"
	"sort"
	"time"
)

// Listing the share and describing its files: QUERY_DIRECTORY and
// QUERY_INFO (MS-SMB2 2.2.33 to 2.2.38), with the information classes of
// MS-FSCC section 2.4 and 2.5 a Windows file server answers. Every reply
// fits the client's OutputBufferLength, which is at most smb2MaxTransact.

const (
	statusNoMoreFiles      = 0x80000006
	statusBufferOverflow   = 0x80000005
	statusNoSuchFile       = 0xC000000F
	statusInfoLengthMismat = 0xC0000004
	statusInvalidInfoClass = 0xC0000003
	statusNotFound         = 0xC0000225

	smb2MaxTransact = 65536 // the MaxTransactSize NEGOTIATE announces
	smb2MaxPattern  = 510   // bytes of a QUERY_DIRECTORY pattern: 255 characters

	// QUERY_DIRECTORY Flags (MS-SMB2 2.2.33).
	smb2RestartScans      = 0x01
	smb2ReturnSingleEntry = 0x02
	smb2Reopen            = 0x10
)

// smbDirClass is where a directory information class (MS-FSCC 2.4) puts
// its fields: the name at nameAt, FileNameLength at lenAt, the 64-bit
// file id at idAt (0: none). names: FileNamesInformation, whose head is
// only NextEntryOffset, FileIndex and FileNameLength.
type smbDirClass struct {
	nameAt, lenAt, idAt int
	names               bool
}

var smbDirClasses = map[byte]smbDirClass{
	0x01: {nameAt: 64, lenAt: 60},             // FileDirectoryInformation
	0x02: {nameAt: 68, lenAt: 60},             // FileFullDirectoryInformation
	0x03: {nameAt: 94, lenAt: 60},             // FileBothDirectoryInformation
	0x25: {nameAt: 104, lenAt: 60, idAt: 96},  // FileIdBothDirectoryInformation
	0x26: {nameAt: 80, lenAt: 60, idAt: 72},   // FileIdFullDirectoryInformation
	0x0c: {nameAt: 12, lenAt: 8, names: true}, // FileNamesInformation
}

// smbDirEntry is one name a listing of the root shows.
type smbDirEntry struct {
	name string
	dir  bool
	file DecoyFile
}

// dirEntries are what the root lists: "." and "..", as a share whose root
// is a folder lists them, since only a volume's root directory omits them
// (MS-FSA 2.1.5.6.3); then the files in the order NTFS keeps them, by
// their names in upper case.
func (c *smb2Conn) dirEntries() []smbDirEntry {
	files := c.cfg.FS.Files()
	sort.SliceStable(files, func(i, j int) bool { return asciiUpper(files[i].Name) < asciiUpper(files[j].Name) })
	out := []smbDirEntry{{name: ".", dir: true}, {name: "..", dir: true}}
	for _, f := range files {
		out = append(out, smbDirEntry{name: f.Name, file: f})
	}
	return out
}

func asciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}

// entryAttributes are a listed entry's modified time, size, allocation
// and attributes, as CREATE gives them for an open of it.
func (c *smb2Conn) entryAttributes(e smbDirEntry) (time.Time, uint64, uint64, uint32) {
	if e.dir {
		return c.rootModified(), 0, 0, smbAttributeDir
	}
	size := uint64(len(e.file.Data))
	return e.file.Modified, size, smbAllocation(size), smbAttributeArchive
}

func smbAllocation(size uint64) uint64 {
	return (size + smbAllocationQuantum - 1) / smbAllocationQuantum * smbAllocationQuantum
}

// entryIndex is a listed entry's 64-bit file id.
func (c *smb2Conn) entryIndex(e smbDirEntry) uint64 {
	if e.name == "." {
		return decoyIndex(c.id, "")
	}
	return decoyIndex(c.id, e.name)
}

// queryDirectory answers a QUERY_DIRECTORY (MS-SMB2 2.2.33, 2.2.34):
// FileInformationClass at 66, Flags at 67, FileId at 72, FileNameOffset
// at 88, FileNameLength at 90, OutputBufferLength at 92. The scan follows
// the file system's rules (MS-FSA 2.1.5.6.3): the pattern is kept from the
// handle's first query (or a restart that names one), entries are added
// while they fit, the first with as much of its name as fits and
// BUFFER_OVERFLOW when its name does not. SMB2_INDEX_SPECIFIED is
// ignored, as Windows ignores it.
func (c *smb2Conn) queryDirectory(req smb2Request, prev *smb2Result, tree *smb2Tree) smb2Result {
	m := req.Msg
	if len(m) < 96 {
		return smb2Result{Status: statusInvalidParameter}
	}
	o, st := c.open(req, 72, prev)
	if st != 0 {
		return smb2Result{Status: st}
	}
	res := smb2Result{FileID: o.id, HasFile: true}
	fail := func(status uint32) smb2Result { res.Status = status; return res }

	class, flags := m[66], m[67]
	off, n := int(binary.LittleEndian.Uint16(m[88:])), int(binary.LittleEndian.Uint16(m[90:]))
	outLen := binary.LittleEndian.Uint32(m[92:])
	if !o.dir {
		return fail(statusInvalidParameter)
	}
	if outLen > smb2MaxTransact || n > smb2MaxPattern || n > 0 && (off < smb2HeaderSize || off+n > len(m)) {
		return fail(statusInvalidParameter)
	}
	// An empty pattern names no bytes: its offset is not looked at, so
	// it is not used to slice the message either.
	pattern := ""
	if n > 0 {
		var ok bool
		if pattern, ok = decodeUTF16(m[off : off+n]); !ok {
			return fail(statusInvalidParameter)
		}
	}
	layout, ok := smbDirClasses[class]
	if !ok {
		c.unserved(fmt.Sprintf("QUERY_DIRECTORY %d", class))
		return fail(statusInvalidInfoClass)
	}
	if outLen < uint32(layout.nameAt) {
		return fail(statusInfoLengthMismat)
	}

	restart := flags&(smb2RestartScans|smb2Reopen) != 0
	fromTop := !o.scanned || restart
	if !o.scanned || restart && pattern != "" {
		o.pattern = pattern
		if o.pattern == "" {
			o.pattern = "*"
		}
	}
	if fromTop {
		o.next = 0
	}
	o.scanned = true

	entries := c.dirEntries()
	var out []byte
	last, count := -1, 0
	status := uint32(0)
	for ; o.next < len(entries); o.next++ {
		e := entries[o.next]
		if !smbMatch(o.pattern, e.name) {
			continue
		}
		if count == 1 && flags&smb2ReturnSingleEntry != 0 {
			break
		}
		name := utf16Encode(e.name)
		start := (len(out) + 7) &^ 7
		if count > 0 && start+layout.nameAt+len(name) > int(outLen) {
			break
		}
		if start+layout.nameAt+len(name) > int(outLen) {
			// The first entry, whose name does not fit: the part of it
			// that does (MS-FSA 2.1.5.6.3), whole characters only.
			name = name[:(int(outLen)-start-layout.nameAt)&^1]
			status = statusBufferOverflow
		}
		for len(out) < start {
			out = append(out, 0)
		}
		if last >= 0 {
			binary.LittleEndian.PutUint32(out[last:], uint32(start-last))
		}
		out = append(out, c.dirEntry(layout, e, len(utf16Encode(e.name)))...)
		out = append(out, name...)
		last = start
		count++
		if status != 0 {
			o.next++
			break
		}
	}
	if count == 0 {
		if fromTop {
			return fail(statusNoSuchFile)
		}
		return fail(statusNoMoreFiles)
	}
	c.reportListing(tree, o.pattern)
	res.Status = status
	res.Body = smb2QueryBody(out)
	return res
}

// dirEntry is the fixed part of a listed entry in a class's layout;
// nameLen is the whole name's length in bytes.
func (c *smb2Conn) dirEntry(layout smbDirClass, e smbDirEntry, nameLen int) []byte {
	b := make([]byte, layout.nameAt)
	binary.LittleEndian.PutUint32(b[layout.lenAt:], uint32(nameLen))
	if layout.names {
		return b
	}
	modified, size, alloc, attrs := c.entryAttributes(e)
	ft := smbFileTime(modified)
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(b[8+8*i:], ft)
	}
	binary.LittleEndian.PutUint64(b[40:], size)
	binary.LittleEndian.PutUint64(b[48:], alloc)
	binary.LittleEndian.PutUint32(b[56:], attrs)
	if layout.idAt > 0 {
		binary.LittleEndian.PutUint64(b[layout.idAt:], c.entryIndex(e))
	}
	return b
}

// smb2QueryBody is a QUERY_DIRECTORY or QUERY_INFO response body
// (MS-SMB2 2.2.34, 2.2.38): StructureSize 9, the output at offset 72.
func smb2QueryBody(out []byte) []byte {
	b := make([]byte, 8, 8+len(out))
	binary.LittleEndian.PutUint16(b[0:], 9)
	binary.LittleEndian.PutUint16(b[2:], smb2HeaderSize+8)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(out)))
	return append(b, out...)
}

// reportListing reports the connection's first listing of the share:
// share_listed, with the names of the files its pattern matches.
func (c *smb2Conn) reportListing(tree *smb2Tree, pattern string) {
	if c.share.listed {
		return
	}
	c.share.listed = true
	var files []string
	for _, e := range c.dirEntries() {
		if !e.dir && smbMatch(pattern, e.name) {
			files = append(files, e.name)
		}
	}
	detail := map[string]interface{}{
		"event":     "share_listed",
		"share":     c.shareName(tree),
		"files":     files,
		"username":  c.user,
		"domain":    c.domain,
		"source_ip": c.ip,
	}
	if pattern != "*" {
		detail["pattern"] = reportName(pattern)
	}
	log.Printf("[smb] share listed share=%q files=%d user=%q from %s", c.shareName(tree), len(files), c.user, c.ip)
	c.report(Trigger{Sensor: "smb", TokenID: c.tokenID, Severity: "medium", Detail: detail, SeenAt: time.Now().UTC()})
}

// smbMatch reports whether name matches a Windows file name pattern
// (MS-FSA 2.1.4.4): * any run of characters, ? any one, and the DOS forms
// < (any run up to the name's last dot), > (any one, or none before a
// dot or the end) and " (a dot, or none at the end). Letters match
// ignoring ASCII case. It runs the pattern as a set of positions over the
// name, so its time is the product of the two lengths whatever the
// pattern: no backtracking.
func smbMatch(pattern, name string) bool {
	p := []rune(pattern)
	s := []rune(name)
	lastDot := -1
	for i, r := range s {
		if r == '.' {
			lastDot = i
		}
	}
	cur := make([]bool, len(p)+1)
	next := make([]bool, len(p)+1)
	// closure adds what each position reaches without consuming the
	// character at i.
	closure := func(set []bool, i int) {
		for j := 0; j < len(p); j++ {
			if !set[j] {
				continue
			}
			switch p[j] {
			case '*', '<':
				set[j+1] = true
			case '>':
				if i == len(s) || s[i] == '.' {
					set[j+1] = true
				}
			case '"':
				if i == len(s) {
					set[j+1] = true
				}
			}
		}
	}
	cur[0] = true
	closure(cur, 0)
	for i, r := range s {
		for j := range next {
			next[j] = false
		}
		for j := 0; j < len(p); j++ {
			if !cur[j] {
				continue
			}
			switch pc := p[j]; pc {
			case '*':
				next[j] = true
			case '<':
				if lastDot < 0 || i < lastDot {
					next[j] = true
				}
			case '?':
				next[j+1] = true
			case '>':
				if r != '.' {
					next[j+1] = true
				}
			case '"':
				if r == '.' {
					next[j+1] = true
				}
			default:
				if foldASCII(pc) == foldASCII(r) {
					next[j+1] = true
				}
			}
		}
		closure(next, i+1)
		cur, next = next, cur
	}
	return cur[len(p)]
}

func foldASCII(r rune) rune {
	if 'A' <= r && r <= 'Z' {
		return r + ('a' - 'A')
	}
	return r
}

// The volume a share's files live on, derived from the identity so that
// no two honeypots report the same disk.
const (
	smbVolumeMinUnits    = 26214400 // 100 GiB in 4 KiB units
	smbSectorsPerUnit    = 8
	smbBytesPerSector    = 512
	smbFSAttributes      = 0x00000007 // case-sensitive search, case preserved, Unicode on disk
	smbFSMaxNameLength   = 255
	smbDeviceDisk        = 7    // FILE_DEVICE_DISK
	smbDeviceIsMounted   = 0x20 // FILE_DEVICE_IS_MOUNTED
	smbAllInfoNameAt     = 100  // FileAllInformation's FileName
	smbFileAccessGranted = smbReadOnlyAccess
)

// smbVolumeUnits is the volume's size and free space in 4 KiB units: 100
// to 200 GiB, 20 to 69 per cent of it free.
func smbVolumeUnits(id Identity) (total, free uint64) {
	total = smbVolumeMinUnits + uint64(binary.LittleEndian.Uint32(id.GUID[8:12]))%smbVolumeMinUnits
	free = total * (20 + uint64(id.GUID[12])%50) / 100
	return total, free
}

// smbVolumeCreated is when the volume was formatted: one to three years
// before the decoy epoch, stable per sensor, so before any file on it.
func (c *smb2Conn) smbVolumeCreated() time.Time {
	days := 365 + int(binary.LittleEndian.Uint16(c.id.GUID[13:15]))%730
	return currentDecoyEpoch().AddDate(0, 0, -days)
}

// smbInfo is a QUERY_INFO answer: the data, and how much of it is the
// fixed part a reply must hold whole. whole: the variable part is entries
// that are returned whole or not at all.
type smbInfo struct {
	data  []byte
	fixed int
	whole bool
}

// queryInfo answers a QUERY_INFO (MS-SMB2 2.2.37, 2.2.38): InfoType at 66,
// FileInfoClass at 67, OutputBufferLength at 68, FileId at 88. A buffer
// too small for the fixed part is STATUS_INFO_LENGTH_MISMATCH and one too
// small for the rest STATUS_BUFFER_OVERFLOW with what fits
// (MS-SMB2 3.3.5.20). Nothing here is reported.
func (c *smb2Conn) queryInfo(req smb2Request, prev *smb2Result) smb2Result {
	m := req.Msg
	if len(m) < 104 {
		return smb2Result{Status: statusInvalidParameter}
	}
	o, st := c.open(req, 88, prev)
	if st != 0 {
		return smb2Result{Status: st}
	}
	res := smb2Result{FileID: o.id, HasFile: true}
	infoType, class := m[66], m[67]
	outLen := binary.LittleEndian.Uint32(m[68:])
	if outLen > smb2MaxTransact {
		res.Status = statusInvalidParameter
		return res
	}
	var info smbInfo
	switch infoType {
	case 1:
		info, st = c.fileInfo(o, class)
	case 2:
		info, st = c.fsInfo(class)
	case 3, 4: // security, quota
		st = statusNotSupported
	default:
		st = statusInvalidParameter
	}
	if st != 0 {
		if st == statusInvalidInfoClass || st == statusNotSupported {
			c.unserved(fmt.Sprintf("QUERY_INFO %d/%d", infoType, class))
		}
		res.Status = st
		return res
	}
	if outLen == 0 || int(outLen) < info.fixed {
		res.Status = statusInfoLengthMismat
		return res
	}
	data := info.data
	if len(data) > int(outLen) {
		res.Status = statusBufferOverflow
		// Entries are returned whole or not at all; a name, as much of
		// it as fits, whole characters only.
		keep := 0
		if !info.whole {
			keep = info.fixed + (int(outLen)-info.fixed)&^1
		}
		data = data[:keep]
	}
	res.Body = smb2QueryBody(data)
	return res
}

// openAttributes are an open's modified time, size, allocation and
// attributes.
func (c *smb2Conn) openAttributes(o *smb2Open) (time.Time, uint64, uint64, uint32) {
	if o.dir {
		return c.entryAttributes(smbDirEntry{dir: true})
	}
	return c.entryAttributes(smbDirEntry{file: o.file})
}

// fileInfo is a file information class (MS-FSCC 2.4) for an open.
func (c *smb2Conn) fileInfo(o *smb2Open, class byte) (smbInfo, uint32) {
	modified, size, alloc, attrs := c.openAttributes(o)
	basic := make([]byte, 40)
	ft := smbFileTime(modified)
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(basic[8*i:], ft)
	}
	binary.LittleEndian.PutUint32(basic[32:], attrs)
	standard := make([]byte, 24)
	binary.LittleEndian.PutUint64(standard[0:], alloc)
	binary.LittleEndian.PutUint64(standard[8:], size)
	binary.LittleEndian.PutUint32(standard[16:], 1) // NumberOfLinks
	if o.dir {
		standard[21] = 1
	}
	internal := binary.LittleEndian.AppendUint64(nil, decoyIndex(c.id, o.file.Name))

	fixed := func(b []byte) (smbInfo, uint32) { return smbInfo{data: b, fixed: len(b)}, 0 }
	switch class {
	case 4: // FileBasicInformation
		return fixed(basic)
	case 5: // FileStandardInformation
		return fixed(standard)
	case 6: // FileInternalInformation
		return fixed(internal)
	case 7: // FileEaInformation
		return fixed(make([]byte, 4))
	case 18: // FileAllInformation
		name := utf16Encode(`\` + o.file.Name)
		b := append(append(append([]byte(nil), basic...), standard...), internal...)
		b = append(b, 0, 0, 0, 0) // EaSize
		b = binary.LittleEndian.AppendUint32(b, smbFileAccessGranted)
		b = append(b, make([]byte, 16)...) // CurrentByteOffset, Mode, AlignmentRequirement
		b = binary.LittleEndian.AppendUint32(b, uint32(len(name)))
		return smbInfo{data: append(b, name...), fixed: smbAllInfoNameAt}, 0
	case 21: // FileAlternateNameInformation: an NTFS volume without 8.3
		// names, which is why listings carry no short names
		return smbInfo{}, statusObjectNameNotFound
	case 22: // FileStreamInformation: the unnamed data stream; a directory has none
		if o.dir {
			return smbInfo{fixed: 24, whole: true}, 0
		}
		name := utf16Encode("::$DATA")
		b := make([]byte, 24, 24+len(name))
		binary.LittleEndian.PutUint32(b[4:], uint32(len(name)))
		binary.LittleEndian.PutUint64(b[8:], size)
		binary.LittleEndian.PutUint64(b[16:], alloc)
		return smbInfo{data: append(b, name...), fixed: 24, whole: true}, 0
	case 34: // FileNetworkOpenInformation
		b := append(append([]byte(nil), basic[:32]...), standard[:16]...)
		b = binary.LittleEndian.AppendUint32(b, attrs)
		return fixed(append(b, 0, 0, 0, 0))
	case 35: // FileAttributeTagInformation
		return fixed(binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, attrs), 0))
	}
	return smbInfo{}, statusInvalidInfoClass
}

// fsInfo is a file system information class (MS-FSCC 2.5).
func (c *smb2Conn) fsInfo(class byte) (smbInfo, uint32) {
	total, free := smbVolumeUnits(c.id)
	fixed := func(b []byte) (smbInfo, uint32) { return smbInfo{data: b, fixed: len(b)}, 0 }
	switch class {
	case 1: // FileFsVolumeInformation: no label
		b := binary.LittleEndian.AppendUint64(nil, smbFileTime(c.smbVolumeCreated()))
		b = append(b, c.id.GUID[4:8]...) // VolumeSerialNumber
		return fixed(append(b, 0, 0, 0, 0, 0, 0))
	case 3: // FileFsSizeInformation
		b := binary.LittleEndian.AppendUint64(nil, total)
		b = binary.LittleEndian.AppendUint64(b, free)
		b = binary.LittleEndian.AppendUint32(b, smbSectorsPerUnit)
		return fixed(binary.LittleEndian.AppendUint32(b, smbBytesPerSector))
	case 4: // FileFsDeviceInformation
		b := binary.LittleEndian.AppendUint32(nil, smbDeviceDisk)
		return fixed(binary.LittleEndian.AppendUint32(b, smbDeviceIsMounted))
	case 5: // FileFsAttributeInformation
		name := utf16Encode("NTFS")
		b := binary.LittleEndian.AppendUint32(nil, smbFSAttributes)
		b = binary.LittleEndian.AppendUint32(b, smbFSMaxNameLength)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(name)))
		return smbInfo{data: append(b, name...), fixed: 12}, 0
	case 7: // FileFsFullSizeInformation
		b := binary.LittleEndian.AppendUint64(nil, total)
		b = binary.LittleEndian.AppendUint64(b, free)
		b = binary.LittleEndian.AppendUint64(b, free)
		b = binary.LittleEndian.AppendUint32(b, smbSectorsPerUnit)
		return fixed(binary.LittleEndian.AppendUint32(b, smbBytesPerSector))
	}
	return smbInfo{}, statusInvalidInfoClass
}
