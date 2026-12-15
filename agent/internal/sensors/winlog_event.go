// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"encoding/xml"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/f0rt1ka/f0-deception-agent/internal/winevt"
)

// The XML of one Security event, as the Windows event log renders it. Its
// values carry text a client chose (the account name typed at a Kerberos
// or NTLM logon, the workstation name), so it is read as hostile: bounded,
// every field cut, nothing in it run or put in a query.

// winlogNamespace is the namespace of a rendered event.
const winlogNamespace = "http://schemas.microsoft.com/win/2004/08/events/event"

// maxWinlogField is the most bytes kept of any value read from an event.
const maxWinlogField = 256

// winlogEvent is what the sensor reads of one event.
type winlogEvent struct {
	EventID  int
	RecordID uint64
	Time     time.Time
	// SystemTime is TimeCreated@SystemTime as logged; Time is zero when it
	// is not an RFC 3339 time.
	SystemTime string
	Computer   string
	Data       winlogData
}

// winlogData holds the EventData fields the sensor reads; the others are
// ignored. A field the event does not carry is "".
type winlogData struct {
	TargetUserName       string
	TargetDomainName     string
	ServiceName          string
	Status               string
	SubStatus            string
	PreAuthType          string
	TicketEncryptionType string
	IpAddress            string
	IpPort               string
	LogonType            string
	WorkstationName      string
	Workstation          string // 4776's
}

// field returns the field named name and its bit in a set of fields, or
// nil for a name the sensor does not read.
func (d *winlogData) field(name string) (*string, uint16) {
	switch name {
	case "TargetUserName":
		return &d.TargetUserName, 1 << 0
	case "TargetDomainName":
		return &d.TargetDomainName, 1 << 1
	case "ServiceName":
		return &d.ServiceName, 1 << 2
	case "Status":
		return &d.Status, 1 << 3
	case "SubStatus":
		return &d.SubStatus, 1 << 4
	case "PreAuthType":
		return &d.PreAuthType, 1 << 5
	case "TicketEncryptionType":
		return &d.TicketEncryptionType, 1 << 6
	case "IpAddress":
		return &d.IpAddress, 1 << 7
	case "IpPort":
		return &d.IpPort, 1 << 8
	case "LogonType":
		return &d.LogonType, 1 << 9
	case "WorkstationName":
		return &d.WorkstationName, 1 << 10
	case "Workstation":
		return &d.Workstation, 1 << 11
	}
	return nil, 0
}

// parseWinlogEvent reads one rendered event: System/EventID,
// System/EventRecordID, System/TimeCreated@SystemTime, System/Computer and
// the EventData/Data values the sensor uses, each cut to maxWinlogField
// bytes. Unknown elements are ignored. It is false for anything else: more
// than winevt.MaxEventXML bytes, XML that does not parse (a DOCTYPE, an
// entity it does not know, a truncated document), a root that is not an
// Event of the event namespace, or an event without its id or record id.
// An event whose time is missing or not an RFC 3339 time is read with a
// zero Time (SystemTime keeps what was logged).
func parseWinlogEvent(raw []byte) (winlogEvent, bool) {
	if len(raw) > winevt.MaxEventXML {
		return winlogEvent{}, false
	}
	return parseWinlogSafe(xmlSafe(raw))
}

// winlogText is the element whose text is being read.
type winlogText struct {
	dst   *string
	depth int
	buf   []byte
}

// parseWinlogSafe is parseWinlogEvent over bytes xmlSafe has cleaned.
func parseWinlogSafe(raw []byte) (winlogEvent, bool) {
	var ev winlogEvent
	if len(raw) > winevt.MaxEventXML {
		return ev, false
	}
	d := xml.NewDecoder(bytes.NewReader(raw))
	d.Strict = true
	var (
		depth             int
		rooted, closed    bool
		section           string // the child of Event being read
		eventID, recordID string
		systemTime        string
		text              winlogText
		seen              uint16 // the Data fields read
	)
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return ev, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if text.dst != nil && depth > text.depth {
				// A value holding an element is not one the log writes:
				// the field is left empty.
				text = winlogText{}
			}
			if depth == 1 {
				if rooted || t.Name.Space != winlogNamespace || t.Name.Local != "Event" {
					return ev, false
				}
				rooted = true
				continue
			}
			if t.Name.Space != winlogNamespace {
				if depth == 2 {
					section = ""
				}
				continue
			}
			switch depth {
			case 2:
				section = t.Name.Local
			case 3:
				text = winlogText{}
				switch {
				case section == "System" && t.Name.Local == "EventID":
					text = winlogText{dst: &eventID, depth: depth}
				case section == "System" && t.Name.Local == "EventRecordID":
					text = winlogText{dst: &recordID, depth: depth}
				case section == "System" && t.Name.Local == "Computer":
					text = winlogText{dst: &ev.Computer, depth: depth}
				case section == "System" && t.Name.Local == "TimeCreated":
					for _, a := range t.Attr {
						if a.Name.Space == "" && a.Name.Local == "SystemTime" {
							systemTime = a.Value
						}
					}
				case section == "EventData" && t.Name.Local == "Data":
					for _, a := range t.Attr {
						if a.Name.Space != "" || a.Name.Local != "Name" {
							continue
						}
						// The first value under a name is the one read.
						if dst, bit := ev.Data.field(a.Value); dst != nil && seen&bit == 0 {
							seen |= bit
							text = winlogText{dst: dst, depth: depth}
						}
					}
				}
			}
		case xml.EndElement:
			if text.dst != nil && depth == text.depth {
				*text.dst = string(text.buf)
				text = winlogText{}
			}
			if depth == 2 {
				section = ""
			}
			depth--
			if depth == 0 {
				closed = true
			}
		case xml.CharData:
			if text.dst != nil && depth == text.depth {
				text.buf = appendCut(text.buf, t, maxWinlogField)
			}
		case xml.Directive:
			// A DOCTYPE: an event has none.
			return ev, false
		}
	}
	if !rooted || !closed {
		return ev, false
	}
	id, err := strconv.ParseUint(strings.TrimSpace(eventID), 10, 16)
	if err != nil {
		return ev, false
	}
	rec, err := strconv.ParseUint(strings.TrimSpace(recordID), 10, 64)
	if err != nil {
		return ev, false
	}
	ev.EventID, ev.RecordID = int(id), rec
	ev.SystemTime = truncateUTF8(strings.TrimSpace(systemTime), maxWinlogField)
	if at, err := time.Parse(time.RFC3339Nano, ev.SystemTime); err == nil {
		ev.Time = at.UTC()
	}
	return ev, true
}

// appendCut appends to dst as much of b as fits in n bytes in all,
// without splitting a character.
func appendCut(dst, b []byte, n int) []byte {
	room := n - len(dst)
	if room <= 0 {
		return dst
	}
	if len(b) <= room {
		return append(dst, b...)
	}
	for room > 0 && !utf8.RuneStart(b[room]) {
		room--
	}
	return append(dst, b[:room]...)
}

// xmlSafe returns raw with what XML 1.0 refuses as a character, and what
// the decoder would refuse with it, shown as '?': a byte that is not part
// of a UTF-8 character, a character outside XML's range (C0 controls other
// than tab, line feed and carriage return, surrogates, U+FFFE, U+FFFF),
// and a character reference (&#1; &#xD800;) to one. The event log writes
// what a client typed as it was typed, so a control character in a
// workstation name would otherwise make the whole event unreadable, and
// the event unreported. When raw has none of these it is returned as it
// is, without a copy.
func xmlSafe(raw []byte) []byte {
	i := xmlUnsafeAt(raw)
	if i < 0 {
		return raw
	}
	out := make([]byte, 0, len(raw))
	for i >= 0 {
		// raw[:i] is clean; what starts at i is replaced.
		out = append(out, raw[:i]...)
		out = append(out, '?')
		raw = raw[i+xmlUnsafeLen(raw[i:]):]
		i = xmlUnsafeAt(raw)
	}
	return append(out, raw...)
}

// xmlUnsafeAt is the offset of the first sequence xmlSafe
// replaces in b, or -1.
func xmlUnsafeAt(b []byte) int {
	for i := 0; i < len(b); {
		c := b[i]
		if c < utf8.RuneSelf {
			if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
				return i
			}
			if c == '&' && i+1 < len(b) && b[i+1] == '#' {
				if n, ok := badCharRef(b[i:]); ok && n > 0 {
					return i
				}
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if (r == utf8.RuneError && size == 1) || !xmlChar(r) {
			return i
		}
		i += size
	}
	return -1
}

// xmlUnsafeLen is the length of the sequence xmlUnsafeAt found at the
// start of b.
func xmlUnsafeLen(b []byte) int {
	if b[0] == '&' {
		if n, ok := badCharRef(b); ok && n > 0 {
			return n
		}
	}
	if b[0] < utf8.RuneSelf {
		return 1
	}
	r, size := utf8.DecodeRune(b)
	if r == utf8.RuneError && size == 1 {
		return 1
	}
	return size
}

// badCharRef says whether b starts with a complete character reference
// (&#n; or &#xh;) to a character XML refuses, and its length.
func badCharRef(b []byte) (int, bool) {
	const maxRef = 12 // "&#x" + 8 hex digits + ";"
	if len(b) < 4 || b[0] != '&' || b[1] != '#' {
		return 0, false
	}
	base, i := 10, 2
	if b[2] == 'x' {
		base, i = 16, 3
	}
	start := i
	for i < len(b) && i < maxRef && b[i] != ';' {
		i++
	}
	if i >= len(b) || b[i] != ';' || i == start {
		return 0, false
	}
	n, err := strconv.ParseUint(string(b[start:i]), base, 32)
	if err != nil {
		// Not a number the decoder reads as a character: it refuses or
		// keeps it as text by its own rules.
		return 0, false
	}
	if n > utf8.MaxRune || !xmlChar(rune(n)) {
		return i + 1, true
	}
	return 0, false
}

// xmlChar is XML 1.0's Char production.
func xmlChar(r rune) bool {
	return r == 0x09 || r == 0x0A || r == 0x0D ||
		r >= 0x20 && r <= 0xD7FF ||
		r >= 0xE000 && r <= 0xFFFD ||
		r >= 0x10000 && r <= 0x10FFFF
}
