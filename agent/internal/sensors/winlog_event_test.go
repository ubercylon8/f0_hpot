// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/winevt"
)

// The fixtures in testdata/winlog are written from Microsoft's
// documentation of events 4768, 4769, 4771, 4625 and 4624 (field names as
// documented; names, addresses and the domain fictional).

func winlogFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "winlog", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// winlogFixtureNames lists the fixtures that are events.
func winlogFixtureNames(t testing.TB) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join("testdata", "winlog", "4*.xml"))
	if err != nil || len(m) == 0 {
		t.Fatalf("no winlog fixtures (%v)", err)
	}
	names := make([]string, 0, len(m))
	for _, p := range m {
		names = append(names, filepath.Base(p))
	}
	return names
}

// withData returns the fixture with the value of the Data named name
// replaced by value (written as is, so it may carry markup).
func withData(t testing.TB, xmlDoc []byte, name, value string) []byte {
	t.Helper()
	open := []byte(`<Data Name="` + name + `">`)
	i := bytes.Index(xmlDoc, open)
	if i < 0 {
		t.Fatalf("no Data %s", name)
	}
	j := bytes.Index(xmlDoc[i:], []byte("</Data>"))
	out := append([]byte{}, xmlDoc[:i+len(open)]...)
	out = append(out, value...)
	return append(out, xmlDoc[i+j:]...)
}

// withRecordID returns the fixture with another EventRecordID.
func withRecordID(t testing.TB, xmlDoc []byte, id string) []byte {
	t.Helper()
	i := bytes.Index(xmlDoc, []byte("<EventRecordID>"))
	j := bytes.Index(xmlDoc, []byte("</EventRecordID>"))
	if i < 0 || j < i {
		t.Fatal("no EventRecordID")
	}
	out := append([]byte{}, xmlDoc[:i+len("<EventRecordID>")]...)
	out = append(out, id...)
	return append(out, xmlDoc[j:]...)
}

func TestWinlogParsesEveryFixture(t *testing.T) {
	want := map[string]struct {
		id     int
		record uint64
		name   string
	}{
		"4768-preauth0.xml":   {4768, 100201, "svc_backup"},
		"4768-preauth2.xml":   {4768, 100202, "svc_backup"},
		"4768-failed.xml":     {4768, 100203, "svc_backup"},
		"4768-realm.xml":      {4768, 100204, "SVC_SQL@CORP.EXAMPLE.TEST"},
		"4769-rc4.xml":        {4769, 100301, "user01@CORP.EXAMPLE.TEST"},
		"4771.xml":            {4771, 100401, "adm_helpdesk"},
		"4625.xml":            {4625, 100501, "adm_helpdesk"},
		"4625-no-address.xml": {4625, 100502, "adm_helpdesk"},
		"4625-control.xml":    {4625, 100503, "adm_helpdesk"},
		"4624-decoy.xml":      {4624, 100601, "adm_helpdesk"},
		"4624-other.xml":      {4624, 100602, "user01"},
		"4624-ntlm.xml":       {4624, 100603, "svc_backup"},
		"4769-v2.xml":         {4769, 100302, "user01@CORP.EXAMPLE.TEST"},
		"4776-failed.xml":     {4776, 100801, "adm_helpdesk"},
		"4776-ok.xml":         {4776, 100802, "adm_helpdesk"},
	}
	names := winlogFixtureNames(t)
	if len(names) != len(want) {
		t.Fatalf("fixtures %v, want the %d listed here", names, len(want))
	}
	for _, name := range names {
		ev, ok := parseWinlogEvent(winlogFixture(t, name))
		if !ok {
			t.Errorf("%s: not parsed", name)
			continue
		}
		w := want[name]
		if ev.EventID != w.id || ev.RecordID != w.record || ev.Data.TargetUserName != w.name {
			t.Errorf("%s: id %d record %d name %q, want %d %d %q", name, ev.EventID, ev.RecordID, ev.Data.TargetUserName, w.id, w.record, w.name)
		}
		if ev.Computer != "dc01.corp.example.test" {
			t.Errorf("%s: computer %q", name, ev.Computer)
		}
		if ev.Time.IsZero() || ev.Time.Location() != time.UTC {
			t.Errorf("%s: time %v", name, ev.Time)
		}
	}
	ev, _ := parseWinlogEvent(winlogFixture(t, "4768-preauth0.xml"))
	if got := ev.Time.Format(time.RFC3339Nano); got != "2026-12-12T10:15:01.1234567Z" {
		t.Errorf("SystemTime read as %s", got)
	}
	if ev.Data.Status != "0x0" || ev.Data.PreAuthType != "0" || ev.Data.TicketEncryptionType != "0x17" ||
		ev.Data.IpAddress != "::ffff:192.0.2.10" || ev.Data.IpPort != "50123" || ev.Data.ServiceName != "krbtgt" {
		t.Errorf("4768 data %+v", ev.Data)
	}
	ev, _ = parseWinlogEvent(winlogFixture(t, "4776-failed.xml"))
	if ev.Data.Workstation != "WS-EXT10" || ev.Data.Status != "0xc000006a" || ev.SystemTime != "2026-12-12T10:21:00.0000000Z" {
		t.Errorf("4776 data %+v, time %q", ev.Data, ev.SystemTime)
	}
	ev, _ = parseWinlogEvent(winlogFixture(t, "4625.xml"))
	if ev.Data.Status != "0xc000006d" || ev.Data.SubStatus != "0xc000006a" || ev.Data.LogonType != "3" || ev.Data.WorkstationName != "WS-EXT07" {
		t.Errorf("4625 data %+v", ev.Data)
	}
}

func TestWinlogParseRefusesWhatIsNotAnEvent(t *testing.T) {
	good := winlogFixture(t, "4624-decoy.xml")
	ns := `xmlns="` + winlogNamespace + `"`
	cases := map[string][]byte{
		"empty":            nil,
		"truncated":        good[:len(good)/2],
		"truncated at end": good[:len(good)-3],
		"not xml":          []byte("4624 adm_helpdesk"),
		"other root":       bytes.Replace(good, []byte("<Event "), []byte("<Evnt "), 1),
		"other namespace":  bytes.Replace(good, []byte(winlogNamespace), []byte("urn:example:other"), 1),
		"two roots":        append(append([]byte{}, good...), good...),
		"no record id":     bytes.Replace(good, []byte("EventRecordID>"), []byte("RecordNumber>"), 2),
		"bad record id":    withRecordID(t, good, "12x"),
		"bad event id":     bytes.Replace(good, []byte("<EventID>4624"), []byte("<EventID>99999"), 1),
		"unknown entity":   withData(t, good, "TargetUserName", "adm&nbsp;helpdesk"),
		"utf-16 declared":  append([]byte(`<?xml version="1.0" encoding="UTF-16"?>`), good...),
		"doctype":          append([]byte(`<!DOCTYPE Event>`), good...),
		"bare":             []byte(`<Event ` + ns + `></Event>`),
	}
	for name, raw := range cases {
		if _, ok := parseWinlogEvent(raw); ok {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestWinlogParseKeepsAnEventWhoseTimeIsUnreadable(t *testing.T) {
	good := winlogFixture(t, "4624-decoy.xml")
	for name, c := range map[string]struct {
		raw  []byte
		want string
	}{
		"no time":  {bytes.Replace(good, []byte("SystemTime="), []byte("SysTime="), 1), ""},
		"bad time": {bytes.Replace(good, []byte("2026-12-12T10:19:00.0000000Z"), []byte("yesterday"), 1), "yesterday"},
	} {
		ev, ok := parseWinlogEvent(c.raw)
		if !ok {
			t.Errorf("%s: not parsed", name)
			continue
		}
		if !ev.Time.IsZero() || ev.SystemTime != c.want || ev.RecordID != 100601 {
			t.Errorf("%s: time %v, SystemTime %q, record %d", name, ev.Time, ev.SystemTime, ev.RecordID)
		}
	}
}

func TestWinlogParseReadsATimeWithAnOffsetInUTC(t *testing.T) {
	raw := bytes.Replace(winlogFixture(t, "4624-decoy.xml"), []byte("2026-12-12T10:19:00.0000000Z"), []byte("2026-12-12T12:19:00+02:00"), 1)
	ev, ok := parseWinlogEvent(raw)
	if !ok || ev.Time.Location() != time.UTC || !ev.Time.Equal(time.Date(2026, 12, 12, 10, 19, 0, 0, time.UTC)) {
		t.Errorf("time %v", ev.Time)
	}
}

func TestWinlogParseReadsEveryFieldOnce(t *testing.T) {
	// Each field the sensor reads is kept apart from the others, even in an
	// event that carries all of them.
	var data strings.Builder
	names := []string{"TargetUserName", "TargetDomainName", "ServiceName", "Status", "SubStatus", "PreAuthType",
		"TicketEncryptionType", "IpAddress", "IpPort", "LogonType", "WorkstationName", "Workstation"}
	for _, n := range names {
		data.WriteString(`<Data Name="` + n + `">v-` + n + `</Data>`)
	}
	raw := bytes.Replace(winlogFixture(t, "4776-ok.xml"), []byte("<EventData>"), []byte("<EventData>"+data.String()), 1)
	ev, ok := parseWinlogEvent(raw)
	if !ok {
		t.Fatal("not parsed")
	}
	d := ev.Data
	got := []string{d.TargetUserName, d.TargetDomainName, d.ServiceName, d.Status, d.SubStatus, d.PreAuthType,
		d.TicketEncryptionType, d.IpAddress, d.IpPort, d.LogonType, d.WorkstationName, d.Workstation}
	for i, n := range names {
		if got[i] != "v-"+n {
			t.Errorf("%s read as %q", n, got[i])
		}
	}
}

func TestWinlogParseRefusesAnEventOverTheLimit(t *testing.T) {
	good := winlogFixture(t, "4624-decoy.xml")
	big := withData(t, good, "ProcessName", strings.Repeat("A", 70<<10))
	if len(big) <= winevt.MaxEventXML {
		t.Fatalf("the event is %d bytes", len(big))
	}
	if _, ok := parseWinlogEvent(big); ok {
		t.Error("a 70 KiB event was parsed")
	}
	fits := withData(t, good, "ProcessName", strings.Repeat("A", winevt.MaxEventXML-len(good)-16))
	if _, ok := parseWinlogEvent(fits); !ok {
		t.Errorf("an event of %d bytes was refused", len(fits))
	}
}

func TestWinlogParseDoesNotExpandEntities(t *testing.T) {
	raw := winlogFixture(t, "entity-bomb.xml")
	start := time.Now()
	_, ok := parseWinlogEvent(raw)
	if ok {
		t.Error("the entity bomb was parsed")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("the entity bomb took %s", d)
	}
	// Without the DOCTYPE, the undeclared entity is refused all the same.
	body := raw[bytes.Index(raw, []byte("<Event ")):]
	if _, ok := parseWinlogEvent(body); ok {
		t.Error("an undeclared entity was parsed")
	}
}

func TestWinlogParseCutsEveryValue(t *testing.T) {
	good := winlogFixture(t, "4625.xml")
	long := strings.Repeat("é", 300) // two bytes each
	ev, ok := parseWinlogEvent(withData(t, good, "WorkstationName", long))
	if !ok {
		t.Fatal("not parsed")
	}
	if len(ev.Data.WorkstationName) != maxWinlogField || ev.Data.WorkstationName != long[:maxWinlogField] {
		t.Errorf("cut to %d bytes", len(ev.Data.WorkstationName))
	}
	odd := "x" + long
	ev, _ = parseWinlogEvent(withData(t, good, "WorkstationName", odd))
	if len(ev.Data.WorkstationName) != maxWinlogField-1 {
		t.Errorf("a character was split: %d bytes", len(ev.Data.WorkstationName))
	}
	comp := bytes.Replace(good, []byte("dc01.corp.example.test"), []byte(strings.Repeat("d", 1000)), 1)
	ev, _ = parseWinlogEvent(comp)
	if len(ev.Computer) != maxWinlogField {
		t.Errorf("computer of %d bytes", len(ev.Computer))
	}
}

func TestWinlogParseReadsTheFirstValueOfAName(t *testing.T) {
	good := winlogFixture(t, "4624-other.xml")
	twice := bytes.Replace(good, []byte(`<Data Name="TargetUserName">user01</Data>`),
		[]byte(`<Data Name="TargetUserName">user01</Data><Data Name="TargetUserName">adm_helpdesk</Data>`), 1)
	ev, ok := parseWinlogEvent(twice)
	if !ok || ev.Data.TargetUserName != "user01" {
		t.Errorf("read %q", ev.Data.TargetUserName)
	}
	nested := withData(t, good, "TargetUserName", "adm_<b>x</b>helpdesk")
	ev, ok = parseWinlogEvent(nested)
	if !ok || ev.Data.TargetUserName != "" {
		t.Errorf("a value holding an element read as %q", ev.Data.TargetUserName)
	}
}

func TestWinlogParseToleratesWhatXMLRefuses(t *testing.T) {
	ev, ok := parseWinlogEvent(winlogFixture(t, "4625-control.xml"))
	if !ok {
		t.Fatal("an event with control characters in a value was not parsed")
	}
	if want := "WS?EXT?[31m‮X"; ev.Data.WorkstationName != want {
		t.Errorf("workstation %q, want %q", ev.Data.WorkstationName, want)
	}
	good := winlogFixture(t, "4625.xml")
	for value, want := range map[string]string{
		"WS&#1;EXT":         "WS?EXT",
		"WS&#x1b;EXT":       "WS?EXT",
		"WS\x1fEXT":         "WS?EXT", // the last C0 control
		"WS EXT":            "WS EXT", // the first character that is not one
		"WS&#xD800;EXT":     "WS?EXT",
		"WS&#65534;EXT":     "WS?EXT",
		"WS\xff\xfeEXT":     "WS??EXT",
		"WS\xef\xbf\xbeEXT": "WS?EXT", // U+FFFE
		"WS&#x41;EXT":       "WSAEXT",
		"WS&amp;EXT":        "WS&EXT",
	} {
		ev, ok := parseWinlogEvent(withData(t, good, "WorkstationName", value))
		if !ok || ev.Data.WorkstationName != want {
			t.Errorf("%q: %v %q, want %q", value, ok, ev.Data.WorkstationName, want)
		}
	}
}

func TestXMLSafeCopiesOnlyWhenItMust(t *testing.T) {
	good := winlogFixture(t, "4624-decoy.xml")
	if out := xmlSafe(good); &out[0] != &good[0] {
		t.Error("a clean event was copied")
	}
	if n := testing.AllocsPerRun(100, func() { _ = xmlSafe(good) }); n != 0 {
		t.Errorf("xmlSafe allocates %v times on a clean event", n)
	}
}
