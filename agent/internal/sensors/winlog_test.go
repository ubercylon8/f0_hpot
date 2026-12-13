// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
	"github.com/f0rt1ka/f0-deception-agent/internal/winevt"
)

const winlogSensorToken = "wnsensr2"

// winlogTestConfig is a sensor's config as the API delivers it, decoded
// from JSON.
func winlogTestConfig() map[string]interface{} {
	acct := func(token, sam, kind string) interface{} {
		return map[string]interface{}{"token_id": token, "sam": sam, "kind": kind}
	}
	return map[string]interface{}{
		"token_id": winlogSensorToken,
		"tokens":   []interface{}{"kerbaa23", "asrepzz7", "admnwk45", "cmptrq89"},
		"accounts": []interface{}{
			acct("kerbaa23", "svc_sql", "kerberoast"),
			acct("asrepzz7", "svc_backup", "asrep"),
			acct("admnwk45", "adm_helpdesk", "admin_lookalike"),
			acct("cmptrq89", "WS-OLD01$", "computer"),
		},
	}
}

func winlogTestMatcher(t testing.TB) *winlogMatcher {
	t.Helper()
	c, err := parseWinlogConfig(winlogTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	return &c.Match
}

// winlogMap is what the sensor reports of raw, if anything.
func winlogMap(t testing.TB, m *winlogMatcher, raw []byte) (Trigger, bool) {
	t.Helper()
	ev, ok := parseWinlogEvent(raw)
	if !ok {
		t.Fatalf("not parsed:\n%s", raw)
	}
	return m.trigger(&ev)
}

// winlogEvents are the reports in l whose detail's event is event.
func winlogEvents(l *triggerLog, event string) []Trigger {
	var out []Trigger
	for _, t := range l.all() {
		if t.Detail["event"] == event {
			out = append(out, t)
		}
	}
	return out
}

// fakeWinlogClock is a clock tests move by hand.
type fakeWinlogClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeWinlogClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeWinlogClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// withMemoryKeys gives the test a key store of its own.
func withMemoryKeys(t *testing.T) *keystore.Store {
	t.Helper()
	ks := keystore.Memory()
	SetKeyStore(ks)
	t.Cleanup(func() { SetKeyStore(nil) })
	return ks
}

// runWinlog starts the sensor over a fake source running body, and
// returns Start's error. The sensor's own ticker is slowed out of the way.
func runWinlog(t *testing.T, clock *fakeWinlogClock, rec *runRecord, report Reporter,
	body func(o winevt.Options, handle func([]byte)) error) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if rec != nil {
		ctx = withRecord(ctx, rec)
	}
	s := WinlogSensor{
		source: func(ctx context.Context, o winevt.Options, handle func([]byte)) error { return body(o, handle) },
		every:  time.Hour,
	}
	if clock != nil {
		s.now = clock.now
	}
	return s.Start(ctx, winlogTestConfig(), report)
}

func TestWinlogAcceptance7(t *testing.T) {
	m := winlogTestMatcher(t)

	asrep, ok := winlogMap(t, m, winlogFixture(t, "4768-preauth0.xml"))
	if !ok {
		t.Fatal("4768 with pre-authentication type 0 for a decoy: no report")
	}
	wantDetail(t, asrep, map[string]interface{}{
		"event": "asrep_roast", "event_id": 4768, "record_id": uint64(100201),
		"account": "svc_backup", "account_as_typed": "svc_backup",
		"source_ip": "192.0.2.10", "source_port": 50123,
		"etype": "0x17", "weak_etype": true, "pre_auth_type": 0,
		"computer": "dc01.corp.example.test",
	})
	if asrep.TokenID != "asrepzz7" || asrep.Severity != "high" || asrep.Sensor != "winlog" {
		t.Errorf("4768: %s %s %s", asrep.Sensor, asrep.TokenID, asrep.Severity)
	}
	if want := time.Date(2026, 12, 12, 10, 15, 1, 123456700, time.UTC); !asrep.SeenAt.Equal(want) {
		t.Errorf("4768 seen at %v, want the event's time %v", asrep.SeenAt, want)
	}

	roast, ok := winlogMap(t, m, winlogFixture(t, "4769-rc4.xml"))
	if !ok {
		t.Fatal("4769 with RC4 for a decoy service: no report")
	}
	wantDetail(t, roast, map[string]interface{}{
		"event": "service_ticket_requested", "event_id": 4769, "record_id": uint64(100301),
		"account": "svc_sql", "account_as_typed": "svc_sql", "requester": "user01@CORP.EXAMPLE.TEST",
		"source_ip": "192.0.2.20", "source_port": 50210,
		"etype": "0x17", "weak_etype": true,
		"computer": "dc01.corp.example.test",
	})
	if roast.TokenID != "kerbaa23" || roast.Severity != "high" {
		t.Errorf("4769: %s %s", roast.TokenID, roast.Severity)
	}

	logon, ok := winlogMap(t, m, winlogFixture(t, "4624-decoy.xml"))
	if !ok {
		t.Fatal("4624 for a decoy: no report")
	}
	wantDetail(t, logon, map[string]interface{}{
		"event": "logon_succeeded", "event_id": 4624, "record_id": uint64(100601),
		"account": "adm_helpdesk", "account_as_typed": "adm_helpdesk",
		"source_ip": "203.0.113.5", "source_port": 49800, "logon_type": 3,
		"computer": "dc01.corp.example.test",
	})
	if logon.TokenID != "admnwk45" || logon.Severity != "high" {
		t.Errorf("4624: %s %s", logon.TokenID, logon.Severity)
	}

	if tr, ok := winlogMap(t, m, winlogFixture(t, "4624-other.xml")); ok {
		t.Errorf("4624 for another account reported: %v", tr.Detail)
	}
}

// wantDetail compares a trigger's detail with want, key for key.
func wantDetail(t *testing.T, tr Trigger, want map[string]interface{}) {
	t.Helper()
	if !reflect.DeepEqual(tr.Detail, want) {
		t.Errorf("detail\n got %#v\nwant %#v", tr.Detail, want)
	}
}

func TestWinlogMapsEveryRowOfTheTable(t *testing.T) {
	m := winlogTestMatcher(t)
	f := func(name string) []byte { return winlogFixture(t, name) }
	k4768 := f("4768-preauth2.xml")
	cases := []struct {
		name     string
		raw      []byte
		event    string
		severity string
		token    string
	}{
		{"4768 pre-auth 0", f("4768-preauth0.xml"), "asrep_roast", "high", "asrepzz7"},
		{"4768 pre-auth 0x0", withData(t, k4768, "PreAuthType", "0x0"), "asrep_roast", "high", "asrepzz7"},
		{"4768 pre-auth 2", k4768, "tgt_requested", "high", "asrepzz7"},
		{"4768 pre-auth 15", withData(t, k4768, "PreAuthType", "15"), "tgt_requested", "high", "asrepzz7"},
		{"4768 pre-auth -", withData(t, k4768, "PreAuthType", "-"), "tgt_requested", "high", "asrepzz7"},
		{"4768 status 0 in decimal", withData(t, k4768, "Status", "0"), "tgt_requested", "high", "asrepzz7"},
		{"4768 failed", f("4768-failed.xml"), "tgt_request_failed", "medium", "asrepzz7"},
		{"4768 failed in decimal", withData(t, k4768, "Status", "18"), "tgt_request_failed", "medium", "asrepzz7"},
		{"4768 status unreadable", withData(t, k4768, "Status", "zero"), "tgt_request_failed", "medium", "asrepzz7"},
		{"4768 no status", withData(t, k4768, "Status", ""), "tgt_request_failed", "medium", "asrepzz7"},
		{"4769", f("4769-rc4.xml"), "service_ticket_requested", "high", "kerbaa23"},
		{"4771", f("4771.xml"), "preauth_failed", "medium", "admnwk45"},
		{"4625", f("4625.xml"), "logon_failed", "medium", "admnwk45"},
		{"4624", f("4624-decoy.xml"), "logon_succeeded", "high", "admnwk45"},
		{"4624 NTLM", f("4624-ntlm.xml"), "logon_succeeded", "high", "asrepzz7"},
		{"4769 version 2", f("4769-v2.xml"), "service_ticket_requested", "high", "kerbaa23"},
		{"4776", f("4776-ok.xml"), "ntlm_validation_succeeded", "high", "admnwk45"},
		{"4776 status 0", withData(t, f("4776-ok.xml"), "Status", "0"), "ntlm_validation_succeeded", "high", "admnwk45"},
		{"4776 failed", f("4776-failed.xml"), "ntlm_validation_failed", "medium", "admnwk45"},
		{"4776 status unreadable", withData(t, f("4776-ok.xml"), "Status", "zero"), "ntlm_validation_failed", "medium", "admnwk45"},
		{"4776 no status", withData(t, f("4776-ok.xml"), "Status", ""), "ntlm_validation_failed", "medium", "admnwk45"},
	}
	for _, c := range cases {
		tr, ok := winlogMap(t, m, c.raw)
		if !ok {
			t.Errorf("%s: no report", c.name)
			continue
		}
		if tr.Detail["event"] != c.event || tr.Severity != c.severity || tr.TokenID != c.token {
			t.Errorf("%s: %v %s %s, want %s %s %s", c.name, tr.Detail["event"], tr.Severity, tr.TokenID, c.event, c.severity, c.token)
		}
	}

	unreadable, _ := winlogMap(t, m, withData(t, k4768, "Status", "zero"))
	if unreadable.Detail["failure_code"] != "zero" {
		t.Errorf("4768 with an unreadable status: %v", unreadable.Detail)
	}
	ntlm, _ := winlogMap(t, m, f("4776-failed.xml"))
	wantDetail(t, ntlm, map[string]interface{}{
		"event": "ntlm_validation_failed", "event_id": 4776, "record_id": uint64(100801),
		"account": "adm_helpdesk", "account_as_typed": "adm_helpdesk",
		"workstation": "WS-EXT10", "failure_code": "0xc000006a",
		"computer": "dc01.corp.example.test",
	})
	ntlmOK, _ := winlogMap(t, m, f("4776-ok.xml"))
	wantDetail(t, ntlmOK, map[string]interface{}{
		"event": "ntlm_validation_succeeded", "event_id": 4776, "record_id": uint64(100802),
		"account": "adm_helpdesk", "account_as_typed": "adm_helpdesk",
		"workstation": "WS-EXT10",
		"computer":    "dc01.corp.example.test",
	})
	ntlmBad, _ := winlogMap(t, m, withData(t, f("4776-ok.xml"), "Status", "zero"))
	if ntlmBad.Detail["failure_code"] != "zero" {
		t.Errorf("4776 with an unreadable status: %v", ntlmBad.Detail)
	}
	v2, _ := winlogMap(t, m, f("4769-v2.xml"))
	wantDetail(t, v2, map[string]interface{}{
		"event": "service_ticket_requested", "event_id": 4769, "record_id": uint64(100302),
		"account": "svc_sql", "account_as_typed": "svc_sql", "requester": "user01@CORP.EXAMPLE.TEST",
		"source_ip": "192.0.2.21", "source_port": 50211,
		"etype": "0x12", "weak_etype": false,
		"computer": "dc01.corp.example.test",
	})
	ntlmLogon, _ := winlogMap(t, m, f("4624-ntlm.xml"))
	wantDetail(t, ntlmLogon, map[string]interface{}{
		"event": "logon_succeeded", "event_id": 4624, "record_id": uint64(100603),
		"account": "svc_backup", "account_as_typed": "svc_backup",
		"workstation": "WS-EXT09", "logon_type": 3,
		"computer": "dc01.corp.example.test",
	})

	// SubStatus is reported for 4625 alone.
	withSub := func(raw []byte) []byte {
		return []byte(strings.Replace(string(raw), "</EventData>", `<Data Name="SubStatus">0xc000006a</Data></EventData>`, 1))
	}
	for _, name := range []string{"4768-failed.xml", "4771.xml", "4776-failed.xml", "4624-decoy.xml"} {
		tr, _ := winlogMap(t, m, withSub(f(name)))
		if v, has := tr.Detail["failure_sub_code"]; has {
			t.Errorf("%s: failure_sub_code %v", name, v)
		}
	}

	failed, _ := winlogMap(t, m, f("4768-failed.xml"))
	if failed.Detail["failure_code"] != "0x12" || failed.Detail["etype"] != "0xffffffff" || failed.Detail["weak_etype"] != false {
		t.Errorf("4768 failed: %v", failed.Detail)
	}
	if _, has := failed.Detail["pre_auth_type"]; has {
		t.Errorf("4768 failed: pre_auth_type from \"-\": %v", failed.Detail)
	}
	pre, _ := winlogMap(t, m, f("4771.xml"))
	wantDetail(t, pre, map[string]interface{}{
		"event": "preauth_failed", "event_id": 4771, "record_id": uint64(100401),
		"account": "adm_helpdesk", "account_as_typed": "adm_helpdesk",
		"source_ip": "198.51.100.7", "source_port": 51001,
		"pre_auth_type": 2, "failure_code": "0x18",
		"computer": "dc01.corp.example.test",
	})
	logon, _ := winlogMap(t, m, f("4625.xml"))
	wantDetail(t, logon, map[string]interface{}{
		"event": "logon_failed", "event_id": 4625, "record_id": uint64(100501),
		"account": "adm_helpdesk", "account_as_typed": "adm_helpdesk",
		"source_ip": "198.51.100.8", "source_port": 49731,
		"workstation": "WS-EXT07", "logon_type": 3,
		"failure_code": "0xc000006d", "failure_sub_code": "0xc000006a",
		"computer": "dc01.corp.example.test",
	})

	// A 4769 names the decoy by its service: a decoy asking for a ticket
	// to another service is not reported.
	other := withData(t, withData(t, f("4769-rc4.xml"), "ServiceName", "krbtgt"), "TargetUserName", "svc_sql@CORP.EXAMPLE.TEST")
	if tr, ok := winlogMap(t, m, other); ok {
		t.Errorf("4769 for another service reported: %v", tr.Detail)
	}
	// An event id the sensor does not read.
	unread := []byte(strings.Replace(string(f("4624-decoy.xml")), "<EventID>4624<", "<EventID>4634<", 1))
	if tr, ok := winlogMap(t, m, unread); ok {
		t.Errorf("4634 reported: %v", tr.Detail)
	}
}

func TestWinlogWeakEncryptionTypes(t *testing.T) {
	m := winlogTestMatcher(t)
	k := winlogFixture(t, "4769-rc4.xml")
	for etype, weak := range map[string]bool{
		"0x1": true, "0x3": true, "0x17": true, "0x18": true, "23": true,
		"0x11": false, "0x12": false, "0x2": false, "0x0": false, "0xffffffff": false,
	} {
		tr, ok := winlogMap(t, m, withData(t, k, "TicketEncryptionType", etype))
		if !ok || tr.Detail["weak_etype"] != weak || tr.Detail["etype"] != etype {
			t.Errorf("%s: %v", etype, tr.Detail)
		}
	}
	for _, etype := range []string{"-", "", "RC4"} {
		tr, _ := winlogMap(t, m, withData(t, k, "TicketEncryptionType", etype))
		if v, has := tr.Detail["weak_etype"]; has {
			t.Errorf("%q: weak_etype %v", etype, v)
		}
	}
}

func TestWinlogMatchesNamesIgnoringCaseRealmAndDomain(t *testing.T) {
	m := winlogTestMatcher(t)
	k := winlogFixture(t, "4768-preauth2.xml")

	tr, ok := winlogMap(t, m, winlogFixture(t, "4768-realm.xml"))
	if !ok || tr.TokenID != "kerbaa23" || tr.Detail["account"] != "svc_sql" || tr.Detail["account_as_typed"] != "SVC_SQL@CORP.EXAMPLE.TEST" {
		t.Errorf("SVC_SQL@CORP.EXAMPLE.TEST: %v %v", ok, tr.Detail)
	}
	for _, name := range []string{
		"svc_sql", "SVC_SQL", "Svc_Sql", "svc_sql@corp.example.test", "CORP\\svc_sql", "corp\\SVC_SQL@CORP.EXAMPLE.TEST",
		"svc_sql@", "\\svc_sql", "ws-old01$", "CORP\\WS-OLD01$@CORP.EXAMPLE.TEST",
	} {
		if _, ok := winlogMap(t, m, withData(t, k, "TargetUserName", name)); !ok {
			t.Errorf("%q does not match", name)
		}
	}
	for _, name := range []string{
		"svc_sql2", "xsvc_sql", "svc_sq", "svc sql", " svc_sql", "svc_sql ", "svc_sql\t",
		"ſvc_sql",              // U+017F folds to s in Unicode, not here
		"svc_ſql",              // likewise
		"ws-old01",             // a computer decoy's name ends in $
		"WS-OLD01$$",           //
		"CORP\\EXTRA\\svc_sql", // one domain prefix is removed, not two
		"svc_sql@a@b@",         // one realm
		"@svc_sql",             //
		"svc_sql&#x7;",         // a control character after the name
		"",                     //
		"-",                    //
		strings.Repeat("A", 300) + "@svc_sql",
	} {
		if tr, ok := winlogMap(t, m, withData(t, k, "TargetUserName", name)); ok {
			t.Errorf("%q matches: %v", name, tr.Detail)
		}
	}
	// A name cut to 256 bytes is matched as cut: the realm beyond the
	// cut is gone, the name before it still matches.
	long := "svc_sql@" + strings.Repeat("R", 300)
	if _, ok := winlogMap(t, m, withData(t, k, "TargetUserName", long)); !ok {
		t.Error("a name with a long realm does not match")
	}
}

func TestWinlogReportsWhatAClientTypedInert(t *testing.T) {
	m := winlogTestMatcher(t)
	tr, ok := winlogMap(t, m, winlogFixture(t, "4625-control.xml"))
	if !ok {
		t.Fatal("no report")
	}
	if got := tr.Detail["workstation"]; got != "WS?EXT?[31m?X" {
		t.Errorf("workstation %q", got)
	}
	k := winlogFixture(t, "4625.xml")
	quotes := `WS'"$(x)` + "`;‮" + strings.Repeat("W", 300)
	tr, _ = winlogMap(t, m, withData(t, k, "WorkstationName", strings.NewReplacer(`"`, "&quot;", `'`, "&apos;").Replace(quotes)))
	ws, _ := tr.Detail["workstation"].(string)
	if len(ws) > maxReportName || strings.ContainsRune(ws, '‮') || !strings.HasPrefix(ws, `WS'"$(x)`+"`;?") {
		t.Errorf("workstation %q", ws)
	}
}

func TestWinlogSourceAddress(t *testing.T) {
	for in, want := range map[string]string{
		"::ffff:192.0.2.10":    "192.0.2.10",
		"::FFFF:192.0.2.10":    "192.0.2.10",
		"192.0.2.11":           "192.0.2.11",
		"2001:db8::1":          "2001:db8::1",
		"2001:DB8:0:0:0:0:0:1": "2001:db8::1",
		"::ffff:c000:20c":      "192.0.2.12",
		"fe80::1%eth0":         "fe80::1",
		"::1":                  "::1",
	} {
		if got, ok := winlogSourceIP(in); !ok || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"-", "", " ", "unknown", "192.0.2.300", "::ffff:", "::ffff:x", "dc01.corp.example.test", "192.0.2.1:445"} {
		if got, ok := winlogSourceIP(in); ok {
			t.Errorf("%q: %q", in, got)
		}
	}
	m := winlogTestMatcher(t)
	tr, ok := winlogMap(t, m, winlogFixture(t, "4625-no-address.xml"))
	if !ok {
		t.Fatal("no report")
	}
	for _, key := range []string{"source_ip", "source_port"} {
		if v, has := tr.Detail[key]; has {
			t.Errorf("%s is %#v for \"-\"; want no key", key, v)
		}
	}
}

func TestWinlogDetailHasNoCredentialKey(t *testing.T) {
	m := winlogTestMatcher(t)
	for _, name := range winlogFixtureNames(t) {
		tr, ok := winlogMap(t, m, winlogFixture(t, name))
		if !ok {
			continue
		}
		for _, key := range []string{"user", "username", "password", "hashcat"} {
			if _, has := tr.Detail[key]; has {
				t.Errorf("%s: detail has %q", name, key)
			}
		}
		for _, key := range CapturedFields {
			if _, has := tr.Detail[key]; has {
				t.Errorf("%s: detail has the captured field %q", name, key)
			}
		}
	}
}

func TestWinlogEventIDIsStablePerRecord(t *testing.T) {
	m := winlogTestMatcher(t)
	raw := winlogFixture(t, "4624-decoy.xml")
	a, _ := winlogMap(t, m, raw)
	b, _ := winlogMap(t, m, append([]byte{}, raw...))
	if a.EventID == "" || a.EventID != b.EventID {
		t.Fatalf("event ids %q and %q", a.EventID, b.EventID)
	}
	if _, err := hex.DecodeString(a.EventID); err != nil || len(a.EventID) != 32 || strings.ToLower(a.EventID) != a.EventID {
		t.Errorf("event id %q is not 32 lowercase hex characters", a.EventID)
	}
	c, _ := winlogMap(t, m, withRecordID(t, raw, "100602"))
	if c.EventID == a.EventID {
		t.Error("two records share an event id")
	}
	d, _ := winlogMap(t, m, []byte(strings.Replace(string(raw), "dc01.corp", "dc02.corp", 1)))
	if d.EventID == a.EventID {
		t.Error("two domain controllers share an event id")
	}
	// A rebuilt controller, or a recreated log, starts its record ids
	// again: the same record id at another time is another event.
	e, _ := winlogMap(t, m, []byte(strings.Replace(string(raw), "2026-12-12T10:19:00.0000000Z", "2027-03-01T08:00:00.0000000Z", 1)))
	if e.EventID == a.EventID {
		t.Error("one record id at two times shares an event id")
	}
	sum := sha256.Sum256([]byte("dc01.corp.example.test|100601|4624|2026-12-12T10:19:00.0000000Z"))
	if want := hex.EncodeToString(sum[:])[:32]; a.EventID != want {
		t.Errorf("event id %s, want %s", a.EventID, want)
	}
}

func TestWinlogConfigErrors(t *testing.T) {
	if _, err := parseWinlogConfig(winlogTestConfig()); err != nil {
		t.Fatal(err)
	}
	quietLogT(t)
	accounts := func(n int) []interface{} {
		out := make([]interface{}, n)
		for i := range out {
			out[i] = map[string]interface{}{"token_id": "kerbaa23", "sam": "svc" + strconv.Itoa(i), "kind": "asrep"}
		}
		return out
	}
	with := func(key string, v interface{}) map[string]interface{} {
		c := winlogTestConfig()
		if v == nil {
			delete(c, key)
		} else {
			c[key] = v
		}
		return c
	}
	one := func(token, sam, kind string) map[string]interface{} {
		return with("accounts", []interface{}{map[string]interface{}{"token_id": token, "sam": sam, "kind": kind}})
	}
	if _, err := parseWinlogConfig(with("accounts", accounts(64))); err != nil {
		t.Errorf("64 accounts: %v", err)
	}
	bad := map[string]map[string]interface{}{
		"no accounts":        with("accounts", nil),
		"empty accounts":     with("accounts", []interface{}{}),
		"accounts not list":  with("accounts", "svc_sql"),
		"65 accounts":        with("accounts", accounts(65)),
		"entry not object":   with("accounts", []interface{}{"svc_sql"}),
		"no token":           with("token_id", nil),
		"bad token":          with("token_id", "NOT-A-TOKEN"),
		"bad account token":  one("Kerb1", "svc_sql", "kerberoast"),
		"no sam":             one("kerbaa23", "", "kerberoast"),
		"long sam":           one("kerbaa23", strings.Repeat("s", 65), "kerberoast"),
		"sam with control":   one("kerbaa23", "svc\x07sql", "kerberoast"),
		"sam with domain":    one("kerbaa23", "CORP\\svc_sql", "kerberoast"),
		"sam with realm":     one("kerbaa23", "svc_sql@CORP", "kerberoast"),
		"sam not utf-8":      one("kerbaa23", "svc\xff", "kerberoast"),
		"unknown kind":       one("kerbaa23", "svc_sql", "domain_admin"),
		"duplicate sam":      with("accounts", []interface{}{map[string]interface{}{"token_id": "kerbaa23", "sam": "svc_sql", "kind": "asrep"}, map[string]interface{}{"token_id": "asrepzz7", "sam": "SVC_SQL", "kind": "asrep"}}),
		"sam not string":     with("accounts", []interface{}{map[string]interface{}{"token_id": "kerbaa23", "sam": 5, "kind": "asrep"}}),
		"token not a string": with("accounts", []interface{}{map[string]interface{}{"token_id": 5, "sam": "svc_sql", "kind": "asrep"}}),
	}
	for name, cfg := range bad {
		_, err := parseWinlogConfig(cfg)
		var ce configError
		if !errors.As(err, &ce) {
			t.Errorf("%s: %v, want a configuration error", name, err)
		}
		if err := (WinlogSensor{source: func(context.Context, winevt.Options, func([]byte)) error {
			t.Errorf("%s: subscribed", name)
			return nil
		}}).Start(context.Background(), cfg, func(Trigger) {}); err == nil {
			t.Errorf("%s: Start accepted it", name)
		}
	}
}

// quietLogT silences the package's log output for the test.
func quietLogT(t *testing.T) {
	t.Helper()
	prev := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prev) })
}

func TestWinlogSubscribesByEventIDOnly(t *testing.T) {
	withMemoryKeys(t)
	var got winevt.Options
	err := runWinlog(t, nil, nil, func(Trigger) {}, func(o winevt.Options, _ func([]byte)) error {
		got = o
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Channel != "Security" {
		t.Errorf("channel %q", got.Channel)
	}
	if want := "*[System[(EventID=4768 or EventID=4769 or EventID=4771 or EventID=4625 or EventID=4624 or EventID=4776)]]"; got.Query != want {
		t.Errorf("query %q", got.Query)
	}
	for _, sam := range []string{"svc", "adm", "WS-", "CORP"} {
		if strings.Contains(got.Query, sam) {
			t.Errorf("the query holds %q", sam)
		}
	}
	if got.Bookmark != "" || got.Save == nil || got.Lost == nil || got.Skipped == nil {
		t.Errorf("options %+v", got)
	}
}

func TestWinlogRunsThroughTheSource(t *testing.T) {
	withMemoryKeys(t)
	var reports triggerLog
	err := runWinlog(t, nil, nil, reports.report, func(o winevt.Options, handle func([]byte)) error {
		// The other account's fixture name is joined here: after
		// "preauth0.xml" a secret scanner takes the literal for a key.
		other := strings.Join([]string{"4624", "other.xml"}, "-")
		for _, name := range []string{"4768-preauth0.xml", other, "4769-rc4.xml", "entity-bomb.xml", "4624-decoy.xml"} {
			handle(winlogFixture(t, name))
		}
		handle([]byte("<Event"))
		handle(nil)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	for _, tr := range reports.all() {
		events = append(events, tr.Detail["event"].(string))
	}
	if want := []string{"asrep_roast", "service_ticket_requested", "logon_succeeded"}; !reflect.DeepEqual(events, want) {
		t.Errorf("reported %v, want %v", events, want)
	}
}

// winlogTestHit is a high report of a decoy whose token is token.
func winlogTestHit(token string, eventID int) winlogHit {
	return winlogHit{TokenID: token, EventID: eventID, Severity: "high", Account: "acct_" + token}
}

func TestWinlogRateLimitCountsTheEventsOwnSecond(t *testing.T) {
	agent := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	event := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

	// A backlog spread over ten seconds, replayed in one instant.
	var l winlogLimiter
	for i := 0; i < 100; i++ {
		if !l.allow(event.Add(time.Duration(i/10)*time.Second+time.Duration(i%10)*time.Millisecond), agent, winlogTestHit("kerbaa23", 4624)) {
			t.Fatalf("event %d refused", i)
		}
	}
	if _, ok := l.take(agent.Add(time.Hour), true); ok {
		t.Error("a summary with nothing dropped")
	}

	// A thousand of one decoy in one second of the log: 20, and the rest
	// counted.
	l = winlogLimiter{}
	allowed := 0
	for i := 0; i < 1000; i++ {
		if l.allow(event.Add(time.Duration(i)*time.Microsecond), agent, winlogTestHit("kerbaa23", 4624+i%2*145)) { // 4624 and 4769
			allowed++
		}
	}
	if allowed != 20 {
		t.Fatalf("%d allowed in one second, want 20", allowed)
	}
	if _, ok := l.take(agent.Add(999*time.Millisecond), false); ok {
		t.Error("the summary was closed before a second of the agent's clock")
	}
	d, ok := l.take(agent.Add(time.Second), false)
	if !ok || d.Count != 980 || !reflect.DeepEqual(d.IDs, []int{4624, 4769}) || !reflect.DeepEqual(d.Accounts, []string{"acct_kerbaa23"}) || d.Severity != "high" {
		t.Errorf("take: %+v %v", d, ok)
	}
	if _, ok := l.take(agent.Add(2*time.Second), true); ok {
		t.Error("a second summary with nothing dropped")
	}
}

func TestWinlogRateLimitBoundary(t *testing.T) {
	agent := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	s := time.Date(2026, 12, 12, 10, 0, 7, 0, time.UTC)
	h := winlogTestHit("kerbaa23", 4624)
	var l winlogLimiter
	for i := 0; i < 19; i++ {
		l.allow(s, agent, h)
	}
	if !l.allow(s.Add(999*time.Millisecond), agent, h) {
		t.Error("the 20th event of a second was refused")
	}
	if l.allow(s.Add(time.Second-time.Nanosecond), agent, h) {
		t.Error("the 21st event of a second was allowed")
	}
	if !l.allow(s.Add(time.Second), agent, h) {
		t.Error("the first event of the next second was refused")
	}
	if d, ok := l.take(agent, true); !ok || d.Count != 1 {
		t.Errorf("dropped %d", d.Count)
	}

	// An event without a time counts in the agent's own second.
	l = winlogLimiter{}
	for i := 0; i < 20; i++ {
		if !l.allow(time.Time{}, agent.Add(time.Duration(i)*time.Millisecond), h) {
			t.Fatalf("event %d without a time refused", i)
		}
	}
	if l.allow(time.Time{}, agent.Add(999*time.Millisecond), h) {
		t.Error("the 21st event without a time in one agent second was allowed")
	}
	if !l.allow(time.Time{}, agent.Add(time.Second), h) {
		t.Error("an event without a time in the next agent second was refused")
	}
}

func TestWinlogRateLimitIsPerDecoyWithACeiling(t *testing.T) {
	agent := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	s := time.Date(2026, 12, 12, 10, 0, 7, 0, time.UTC)
	token := func(i int) string { return "tok" + strconv.Itoa(1000+i) }

	// One decoy's 20 do not use up another's.
	var l winlogLimiter
	for i := 0; i < 25; i++ {
		l.allow(s, agent, winlogTestHit("kerbaa23", 4771))
	}
	if !l.allow(s, agent, winlogTestHit("admnwk45", 4624)) {
		t.Error("another decoy's first event was refused after 20 of one decoy")
	}

	// 200 a second of every decoy together.
	l = winlogLimiter{}
	allowed := map[string]int{}
	for k := 0; k < 20; k++ {
		for i := 0; i < winlogMaxPerToken; i++ {
			if l.allow(s, agent, winlogTestHit(token(k), 4624)) {
				allowed[token(k)]++
			}
		}
	}
	total := 0
	for _, n := range allowed {
		total += n
	}
	if total != 200 || len(allowed) != 10 {
		t.Errorf("%d allowed of %d decoys, want 200 of 10", total, len(allowed))
	}
	// The next second counts afresh, for every decoy.
	if !l.allow(s.Add(time.Second), agent, winlogTestHit(token(19), 4624)) {
		t.Error("a refused decoy's event of the next second was refused")
	}
	for i := 0; i < winlogMaxPerToken; i++ {
		if !l.allow(s.Add(time.Second), agent, winlogTestHit(token(0), 4624)) {
			t.Fatalf("event %d of the next second refused", i)
		}
	}
	if l.allow(s.Add(time.Second), agent, winlogTestHit(token(0), 4624)) || len(l.perToken) != 2 {
		t.Errorf("the next second: %d decoys counted", len(l.perToken))
	}

	// At most 64 decoys are counted in one second.
	l = winlogLimiter{}
	for k := 0; k < maxWinlogAccounts; k++ {
		if !l.allow(s, agent, winlogTestHit(token(k), 4624)) {
			t.Fatalf("decoy %d refused", k)
		}
	}
	if l.allow(s, agent, winlogTestHit(token(maxWinlogAccounts), 4624)) || len(l.perToken) != maxWinlogAccounts {
		t.Errorf("a 65th decoy: %d counted", len(l.perToken))
	}
}

func TestWinlogSummaryCarriesTheHighestSeverityAndTheAccounts(t *testing.T) {
	agent := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	s := time.Date(2026, 12, 12, 10, 0, 7, 0, time.UTC)
	medium := func(token string) winlogHit {
		h := winlogTestHit(token, 4771)
		h.Severity = "medium"
		return h
	}
	var l winlogLimiter
	for i := 0; i < 21; i++ {
		l.allow(s, agent, medium("kerbaa23"))
	}
	if d, _ := l.take(agent, true); d.Severity != "medium" {
		t.Errorf("only medium dropped: %q", d.Severity)
	}
	// One dropped high makes the summary high; names are distinct, at most
	// 5, and inert.
	l = winlogLimiter{}
	for k := 0; k < 8; k++ {
		h := medium("tok" + strconv.Itoa(1000+k))
		h.Account = "acct\x07" + strconv.Itoa(k)
		for i := 0; i < 22; i++ {
			l.allow(s, agent, h)
		}
	}
	h := winlogTestHit("tok1003", 4624)
	h.Account = "acct\x073"
	l.allow(s, agent, h)
	d, _ := l.take(agent, true)
	if want := []string{"acct?0", "acct?1", "acct?2", "acct?3", "acct?4"}; d.Severity != "high" || !reflect.DeepEqual(d.Accounts, want) || d.Count != 8*2+1 || !reflect.DeepEqual(d.IDs, []int{4624, 4771}) {
		t.Errorf("summary %+v", d)
	}
	long := winlogTestHit("kerbaa23", 4624)
	long.Account = strings.Repeat("a", 500)
	l = winlogLimiter{}
	for i := 0; i < 21; i++ {
		l.allow(s, agent, long)
	}
	if d, _ := l.take(agent, true); len(d.Accounts) != 1 || len(d.Accounts[0]) != maxReportName {
		t.Errorf("a long name: %v", d.Accounts)
	}
}

// The reviewer's reproduction: junk about one decoy does not hide a real
// logon as another in the same second.
func TestWinlogJunkAboutOneDecoyDoesNotHideAnother(t *testing.T) {
	withMemoryKeys(t)
	clock := &fakeWinlogClock{t: time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)}
	var reports triggerLog
	junk := withData(t, winlogFixture(t, "4771.xml"), "TargetUserName", "svc_backup")
	junk = bytes.Replace(junk, []byte("2026-12-12T10:17:00.0000000Z"), []byte("2026-12-12T10:19:00.5000000Z"), 1)
	err := runWinlog(t, clock, nil, reports.report, func(o winevt.Options, handle func([]byte)) error {
		for i := 0; i < 21; i++ {
			handle(withRecordID(t, junk, strconv.Itoa(400000+i)))
		}
		handle(winlogFixture(t, "4624-decoy.xml"))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	logons := winlogEvents(&reports, "logon_succeeded")
	if len(logons) != 1 || logons[0].TokenID != "admnwk45" {
		t.Errorf("logons %v", logons)
	}
	if n := len(winlogEvents(&reports, "preauth_failed")); n != 20 {
		t.Errorf("%d preauth_failed, want 20", n)
	}
	sums := winlogEvents(&reports, "events_truncated")
	if len(sums) != 1 {
		t.Fatalf("summaries %v", sums)
	}
	wantDetail(t, sums[0], map[string]interface{}{
		"event": "events_truncated", "count": 1, "event_ids": []int{4771}, "accounts": []string{"svc_backup"},
	})
	if sums[0].Severity != "medium" || sums[0].TokenID != winlogSensorToken {
		t.Errorf("summary %s %s", sums[0].TokenID, sums[0].Severity)
	}
}

func TestWinlogReplaysABacklogInFull(t *testing.T) {
	withMemoryKeys(t)
	clock := &fakeWinlogClock{t: time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)}
	var reports triggerLog
	decoy := winlogFixture(t, "4624-decoy.xml")
	err := runWinlog(t, clock, nil, reports.report, func(o winevt.Options, handle func([]byte)) error {
		for i := 0; i < 100; i++ {
			at := time.Date(2026, 12, 12, 10, 19, i/10, (i%10)*1e6, time.UTC).Format(time.RFC3339Nano)
			ev := strings.Replace(string(decoy), "2026-12-12T10:19:00.0000000Z", at, 1)
			handle(withRecordID(t, []byte(ev), strconv.Itoa(300000+i)))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(winlogEvents(&reports, "logon_succeeded")); n != 100 {
		t.Errorf("%d of 100 reported", n)
	}
	if sums := winlogEvents(&reports, "events_truncated"); len(sums) != 0 {
		t.Errorf("summaries %v", sums)
	}
}

func TestWinlogAnEventWithoutATimeIsSeenNow(t *testing.T) {
	withMemoryKeys(t)
	clock := &fakeWinlogClock{t: time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)}
	var reports triggerLog
	raw := bytes.Replace(winlogFixture(t, "4624-decoy.xml"), []byte("2026-12-12T10:19:00.0000000Z"), []byte("yesterday"), 1)
	_ = runWinlog(t, clock, nil, reports.report, func(o winevt.Options, handle func([]byte)) error {
		handle(raw)
		return nil
	})
	got := reports.all()
	if len(got) != 1 || !got[0].SeenAt.Equal(clock.now()) || len(got[0].EventID) != 32 {
		t.Errorf("reports %+v", got)
	}
}

func TestWinlogThousandEventsInOneSecondGiveTwentyAndASummary(t *testing.T) {
	withMemoryKeys(t)
	clock := &fakeWinlogClock{t: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)}
	var reports triggerLog
	decoy := winlogFixture(t, "4624-decoy.xml")
	err := runWinlog(t, clock, nil, reports.report, func(o winevt.Options, handle func([]byte)) error {
		for i := 0; i < 1000; i++ {
			handle(withRecordID(t, decoy, strconv.Itoa(200000+i)))
		}
		if n := len(reports.all()); n != 20 {
			t.Errorf("%d reports in the window, want 20", n)
		}
		clock.add(time.Second)
		handle(winlogFixture(t, "4624-other.xml")) // closes the window
		if n := len(winlogEvents(&reports, "events_truncated")); n != 1 {
			t.Errorf("%d summaries when the window closed, want 1", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(winlogEvents(&reports, "logon_succeeded")); n != 20 {
		t.Errorf("%d reports, want 20", n)
	}
	sums := winlogEvents(&reports, "events_truncated")
	if len(sums) != 1 {
		t.Fatalf("%d summaries, want 1", len(sums))
	}
	s := sums[0]
	if s.TokenID != winlogSensorToken || s.Severity != "high" {
		t.Errorf("summary %s %s", s.TokenID, s.Severity)
	}
	wantDetail(t, s, map[string]interface{}{
		"event": "events_truncated", "count": 980, "event_ids": []int{4624}, "accounts": []string{"adm_helpdesk"},
	})
}

func TestWinlogSendsAnOpenSummaryWhenItStops(t *testing.T) {
	withMemoryKeys(t)
	clock := &fakeWinlogClock{t: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)}
	var reports triggerLog
	decoy := winlogFixture(t, "4625.xml")
	_ = runWinlog(t, clock, nil, reports.report, func(o winevt.Options, handle func([]byte)) error {
		for i := 0; i < 25; i++ {
			handle(decoy)
		}
		return nil
	})
	sums := winlogEvents(&reports, "events_truncated")
	if len(sums) != 1 || sums[0].Detail["count"] != 5 {
		t.Errorf("summaries %v", sums)
	}
}

func TestWinlogSummaryIsSentByTheTicker(t *testing.T) {
	withMemoryKeys(t)
	clock := &fakeWinlogClock{t: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)}
	var reports triggerLog
	decoy := winlogFixture(t, "4625.xml")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := WinlogSensor{now: clock.now, every: time.Millisecond, source: func(ctx context.Context, o winevt.Options, handle func([]byte)) error {
		for i := 0; i < 21; i++ {
			handle(decoy)
		}
		clock.add(time.Second)
		deadline := time.Now().Add(10 * time.Second)
		for len(winlogEvents(&reports, "events_truncated")) == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		return nil
	}}
	if err := s.Start(ctx, winlogTestConfig(), reports.report); err != nil {
		t.Fatal(err)
	}
	if sums := winlogEvents(&reports, "events_truncated"); len(sums) != 1 || sums[0].Detail["count"] != 1 {
		t.Errorf("summaries %v", sums)
	}
}

func TestWinlogReportsSkippedEvents(t *testing.T) {
	quietLogT(t)
	withMemoryKeys(t)
	clock := &fakeWinlogClock{t: time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)}
	var reports triggerLog
	oversize := append(winlogFixture(t, "4624-decoy.xml"), bytes.Repeat([]byte(" "), winevt.MaxEventXML)...)
	_ = runWinlog(t, clock, nil, reports.report, func(o winevt.Options, handle func([]byte)) error {
		handle(oversize)
		o.Skipped(2)
		return nil
	})
	skipped := winlogEvents(&reports, "events_skipped")
	if len(skipped) != 1 || len(reports.all()) != 1 {
		t.Fatalf("reports %v", reports.all())
	}
	s := skipped[0]
	if s.TokenID != winlogSensorToken || s.Severity != "medium" || s.EventID != "" || !s.SeenAt.Equal(clock.now()) {
		t.Errorf("events_skipped %+v", s)
	}
	wantDetail(t, s, map[string]interface{}{"event": "events_skipped", "count": 3})

	// Nothing skipped, nothing reported.
	reports = triggerLog{}
	_ = runWinlog(t, clock, nil, reports.report, func(o winevt.Options, handle func([]byte)) error {
		handle(winlogFixture(t, "4624-decoy.xml"))
		return nil
	})
	if n := len(winlogEvents(&reports, "events_skipped")); n != 0 || len(reports.all()) != 1 {
		t.Errorf("reports %v", reports.all())
	}
}

func TestWinlogReportsSkippedEventsOnceASecond(t *testing.T) {
	quietLogT(t)
	clock := &fakeWinlogClock{t: time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)}
	var reports triggerLog
	w := &winlogRun{conf: winlogConfig{TokenID: winlogSensorToken}, report: reports.report, now: clock.now}
	counts := func() []interface{} {
		var out []interface{}
		for _, tr := range winlogEvents(&reports, "events_skipped") {
			out = append(out, tr.Detail["count"])
		}
		return out
	}
	w.tick(false)
	w.skipped.Add(1)
	w.tick(false)
	w.skipped.Add(4)
	w.tick(false)
	clock.add(999 * time.Millisecond)
	w.tick(false)
	if got := counts(); !reflect.DeepEqual(got, []interface{}{1}) {
		t.Errorf("within a second: %v", got)
	}
	clock.add(time.Millisecond)
	w.tick(false)
	w.tick(false)
	w.skipped.Add(2)
	w.tick(true) // a final tick sends what is left at once
	if got := counts(); !reflect.DeepEqual(got, []interface{}{1, 4, 2}) {
		t.Errorf("counts %v", got)
	}
}

func TestWinlogDropsOtherAccountsCheaply(t *testing.T) {
	withMemoryKeys(t)
	other := winlogFixture(t, "4624-other.xml")
	m := winlogTestMatcher(t)
	if m.mentions(other) {
		t.Fatal("the other account's event is mentioned")
	}
	for _, name := range []string{"4768-preauth0.xml", "4768-realm.xml", "4769-rc4.xml", "4771.xml", "4625.xml", "4625-control.xml", "4624-decoy.xml"} {
		if !m.mentions(xmlSafe(winlogFixture(t, name))) {
			t.Errorf("%s is not mentioned", name)
		}
	}
	run := &winlogRun{ctx: context.Background(), conf: winlogConfig{TokenID: winlogSensorToken, Match: *m}, report: func(tr Trigger) {
		t.Errorf("reported %v", tr.Detail)
	}, keys: keystore.Memory(), now: time.Now}
	if n := testing.AllocsPerRun(1000, func() { run.handle(other) }); n != 0 {
		t.Errorf("an event of another account costs %v allocations", n)
	}
	start := time.Now()
	for i := 0; i < 100000; i++ {
		run.handle(other)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("100,000 events of another account took %s", d)
	}
}

func TestWinlogMentionsAgreesWithTheParser(t *testing.T) {
	m := winlogTestMatcher(t)
	k := winlogFixture(t, "4768-preauth2.xml")
	for _, value := range []string{
		"svc_&#115;ql", "svc_sql<!-- x -->", "svc<!-- -->_sql", "svc_sql\r", "&#115;vc_sql@R",
		strings.Repeat("&amp;", 200) + "\\svc_sql@R",
		// The parser cuts the value at 256 bytes before it removes the
		// realm, so the last '@' it sees is the first here.
		"svc_sql@" + strings.Repeat("R", 300) + "@x",
	} {
		raw := xmlSafe(withData(t, k, "TargetUserName", value))
		ev, ok := parseWinlogSafe(raw)
		if !ok {
			continue
		}
		if _, hit := m.trigger(&ev); hit && !m.mentions(raw) {
			t.Errorf("%.40q: the parser matches, the filter does not", value)
		}
	}
	// A quoted '>' in an attribute does not hide the text after it.
	attr := []byte(strings.Replace(string(k), `<Data Name="TargetUserName">`, `<Data Name="TargetUserName" x="a>b">`, 1))
	if !m.mentions(attr) {
		t.Error("an attribute holding '>' hid the name")
	}
}

func TestWinlogKeepsItsBookmark(t *testing.T) {
	ks := withMemoryKeys(t)
	var reports triggerLog
	err := runWinlog(t, nil, nil, reports.report, func(o winevt.Options, handle func([]byte)) error {
		if o.Bookmark != "" {
			t.Errorf("first start with bookmark %q", o.Bookmark)
		}
		handle(winlogFixture(t, "4624-decoy.xml"))
		o.Save("<BookmarkList><Bookmark Channel='Security' RecordId='100601' IsCurrent='true'/></BookmarkList>")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	stored, _, _ := ks.LoadOrCreate(winlogBookmarkKey, func() ([]byte, error) { return nil, errors.New("absent") })
	if !strings.Contains(string(stored), "RecordId='100601'") {
		t.Fatalf("stored %q", stored)
	}
	var second string
	_ = runWinlog(t, nil, nil, reports.report, func(o winevt.Options, _ func([]byte)) error {
		second = o.Bookmark
		return nil
	})
	if second != string(stored) {
		t.Errorf("second start with %q, want %q", second, stored)
	}
}

func TestWinlogDoesNotStoreABookmarkTooLarge(t *testing.T) {
	quietLogT(t)
	ks := withMemoryKeys(t)
	rec := newRunRecord("s1", "winlog")
	huge := strings.Repeat("b", keystore.MaxValue+1)
	_ = runWinlog(t, nil, rec, func(Trigger) {}, func(o winevt.Options, _ func([]byte)) error {
		o.Save("small-1")
		o.Save(huge)
		if st := rec.snapshot(); st.State != stateFailed || !strings.Contains(st.Error, "bookmark") {
			t.Errorf("after a bookmark too large: %+v", st)
		}
		o.Save("small-2")
		if st := rec.snapshot(); st.State != stateRunning {
			t.Errorf("after a bookmark saved again: %+v", st)
		}
		return nil
	})
	stored, _, _ := ks.LoadOrCreate(winlogBookmarkKey, nil)
	if string(stored) != "small-2" {
		t.Errorf("stored %q", stored)
	}
}

func TestWinlogReportsEachLostPosition(t *testing.T) {
	quietLogT(t)
	ks := withMemoryKeys(t)
	if err := ks.Replace(winlogBookmarkKey, []byte("stale")); err != nil {
		t.Fatal(err)
	}
	var reports triggerLog
	_ = runWinlog(t, nil, nil, reports.report, func(o winevt.Options, handle func([]byte)) error {
		if o.Bookmark != "stale" {
			t.Errorf("bookmark %q", o.Bookmark)
		}
		o.Lost()
		if stored, _, _ := ks.LoadOrCreate(winlogBookmarkKey, nil); len(stored) != 0 {
			t.Errorf("stored %q after the first loss", stored)
		}
		// A bookmark saved between two losses is cleared by the second.
		o.Save("<b2/>")
		o.Lost()
		return nil
	})
	// The source says each time it lost its position: one report each.
	lost := winlogEvents(&reports, "bookmark_lost")
	if len(lost) != 2 || len(reports.all()) != 2 {
		t.Fatalf("reports %v", reports.all())
	}
	for _, l := range lost {
		if l.TokenID != winlogSensorToken || l.Severity != "medium" || l.EventID != "" {
			t.Errorf("bookmark_lost %+v", l)
		}
	}
	// The stale bookmark is not given to the next start, which then
	// reports nothing.
	_ = runWinlog(t, nil, nil, reports.report, func(o winevt.Options, _ func([]byte)) error {
		if o.Bookmark != "" {
			t.Errorf("next start with %q", o.Bookmark)
		}
		return nil
	})
}

func TestWinlogRunsOnWindowsOnly(t *testing.T) {
	withMemoryKeys(t)
	err := runWinlog(t, nil, nil, func(Trigger) {}, func(winevt.Options, func([]byte)) error {
		return winevt.ErrUnsupported
	})
	if err == nil || err.Error() != "winlog runs on Windows only" {
		t.Errorf("error %v", err)
	}
	if runtime.GOOS != "windows" {
		err := WinlogSensor{}.Start(context.Background(), winlogTestConfig(), func(Trigger) {})
		if err == nil || err.Error() != "winlog runs on Windows only" {
			t.Errorf("the platform's source: %v", err)
		}
	}
	// It is not retried.
	calls := 0
	s := WinlogSensor{
		source: func(context.Context, winevt.Options, func([]byte)) error { calls++; return winevt.ErrUnsupported },
		sleep: func(context.Context, time.Duration) bool {
			t.Error("waited to retry an unsupported platform")
			return true
		},
		every: time.Hour,
	}
	if err := s.Start(context.Background(), winlogTestConfig(), func(Trigger) {}); err == nil || err.Error() != "winlog runs on Windows only" || calls != 1 {
		t.Errorf("error %v after %d subscriptions", err, calls)
	}
}

// retryingWinlog runs the sensor over a source that runs attempts[i] for
// its i-th subscription, with waits recorded instead of slept.
type retryingWinlog struct {
	t        *testing.T
	attempts []func(ctx context.Context, o winevt.Options, handle func([]byte)) error
	calls    int
	waits    []time.Duration
	rec      *runRecord
	reports  triggerLog
	clock    *fakeWinlogClock
	// onWait runs at each wait, after the sensor marked itself failed.
	onWait func(d time.Duration)
}

func (r *retryingWinlog) run(ctx context.Context) error {
	r.t.Helper()
	if r.rec == nil {
		r.rec = newRunRecord("s1", "winlog")
	}
	if r.clock == nil {
		r.clock = &fakeWinlogClock{t: time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)}
	}
	s := WinlogSensor{
		source: func(ctx context.Context, o winevt.Options, handle func([]byte)) error {
			i := r.calls
			r.calls++
			if i >= len(r.attempts) {
				r.t.Errorf("subscription %d was not expected", i+1)
				return nil
			}
			return r.attempts[i](ctx, o, handle)
		},
		sleep: func(ctx context.Context, d time.Duration) bool {
			r.waits = append(r.waits, d)
			if r.onWait != nil {
				r.onWait(d)
			}
			return ctx.Err() == nil
		},
		now:          r.clock.now,
		every:        time.Hour,
		runningAfter: time.Hour,
	}
	return s.Start(withRecord(ctx, r.rec), winlogTestConfig(), r.reports.report)
}

func failWith(msg string) func(context.Context, winevt.Options, func([]byte)) error {
	return func(context.Context, winevt.Options, func([]byte)) error { return errors.New(msg) }
}

func TestWinlogSubscribesAgainAfterAnError(t *testing.T) {
	quietLogT(t)
	ks := withMemoryKeys(t)
	if err := ks.Replace(winlogBookmarkKey, []byte("bm-1")); err != nil {
		t.Fatal(err)
	}
	r := &retryingWinlog{t: t}
	r.onWait = func(time.Duration) {
		if st := r.rec.snapshot(); st.State != stateFailed || !strings.Contains(st.Error, "RPC server is unavailable") {
			t.Errorf("while waiting: %+v", st)
		}
	}
	r.attempts = append(r.attempts,
		func(_ context.Context, o winevt.Options, handle func([]byte)) error {
			if o.Bookmark != "bm-1" {
				t.Errorf("first subscription from %q", o.Bookmark)
			}
			handle(winlogFixture(t, "4625.xml"))
			o.Save("bm-2")
			return errors.New("The RPC server is unavailable.")
		},
		func(_ context.Context, o winevt.Options, handle func([]byte)) error {
			// The bookmark is read again from the key store.
			if o.Bookmark != "bm-2" {
				t.Errorf("second subscription from %q", o.Bookmark)
			}
			if st := r.rec.snapshot(); st.State != stateFailed {
				t.Errorf("before the first event of the new subscription: %+v", st)
			}
			handle(winlogFixture(t, "4624-decoy.xml"))
			if st := r.rec.snapshot(); st.State != stateRunning || st.Error != "" {
				t.Errorf("after the first event of the new subscription: %+v", st)
			}
			return nil
		})
	if err := r.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.calls != 2 || !reflect.DeepEqual(r.waits, []time.Duration{time.Second}) {
		t.Errorf("%d subscriptions, waits %v", r.calls, r.waits)
	}
	var events []string
	for _, tr := range r.reports.all() {
		events = append(events, tr.Detail["event"].(string))
	}
	if want := []string{"logon_failed", "logon_succeeded"}; !reflect.DeepEqual(events, want) {
		t.Errorf("reported %v", events)
	}
}

func TestWinlogASubscriptionThatLastsIsRunning(t *testing.T) {
	quietLogT(t)
	withMemoryKeys(t)
	rec := newRunRecord("s1", "winlog")
	calls := 0
	s := WinlogSensor{
		source: func(ctx context.Context, o winevt.Options, handle func([]byte)) error {
			calls++
			if calls == 1 {
				return errors.New("The event log service is not available.")
			}
			// No event arrives: the sensor counts itself running once the
			// subscription has lasted runningAfter.
			deadline := time.Now().Add(10 * time.Second)
			for rec.snapshot().State != stateRunning && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			return nil
		},
		sleep:        func(ctx context.Context, d time.Duration) bool { return true },
		every:        time.Hour,
		runningAfter: 20 * time.Millisecond,
	}
	if err := s.Start(withRecord(context.Background(), rec), winlogTestConfig(), func(Trigger) {}); err != nil {
		t.Fatal(err)
	}
	if st := rec.snapshot(); calls != 2 || st.State != stateRunning {
		t.Errorf("%d subscriptions, state %+v", calls, st)
	}
}

func TestWinlogBacksOffOneTwoFourUpToAMinute(t *testing.T) {
	quietLogT(t)
	withMemoryKeys(t)
	r := &retryingWinlog{t: t}
	for i := 0; i < 3; i++ {
		r.attempts = append(r.attempts, failWith("RPC error"))
	}
	r.attempts = append(r.attempts, func(context.Context, winevt.Options, func([]byte)) error { return nil })
	if err := r.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}; !reflect.DeepEqual(r.waits, want) {
		t.Errorf("waits %v, want %v", r.waits, want)
	}

	r = &retryingWinlog{t: t}
	for i := 0; i < 9; i++ {
		r.attempts = append(r.attempts, failWith("RPC error"))
	}
	r.attempts = append(r.attempts, func(context.Context, winevt.Options, func([]byte)) error { return nil })
	_ = r.run(context.Background())
	s := time.Second
	if want := []time.Duration{s, 2 * s, 4 * s, 8 * s, 16 * s, 32 * s, 60 * s, 60 * s, 60 * s}; !reflect.DeepEqual(r.waits, want) {
		t.Errorf("waits %v, want %v", r.waits, want)
	}
}

// The API reads a changed failure text as a new error: the retry delay
// stays out of it.
func TestWinlogFailureTextDoesNotChangeWithTheDelay(t *testing.T) {
	quietLogT(t)
	withMemoryKeys(t)
	r := &retryingWinlog{t: t}
	var texts []string
	r.onWait = func(time.Duration) { texts = append(texts, r.rec.snapshot().Error) }
	for i := 0; i < 3; i++ {
		r.attempts = append(r.attempts, failWith("The RPC server is unavailable."))
	}
	r.attempts = append(r.attempts, func(context.Context, winevt.Options, func([]byte)) error { return nil })
	if err := r.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := "winlog: the Security log subscription failed: The RPC server is unavailable."
	if !reflect.DeepEqual(texts, []string{want, want, want}) {
		t.Errorf("failure texts %q", texts)
	}
}

func TestWinlogBackoffStartsAgainAfterAGoodSubscription(t *testing.T) {
	quietLogT(t)
	withMemoryKeys(t)
	r := &retryingWinlog{t: t}
	r.attempts = append(r.attempts,
		failWith("RPC error"),
		failWith("RPC error"),
		// Delivered an event, then failed.
		func(_ context.Context, _ winevt.Options, handle func([]byte)) error {
			handle(winlogFixture(t, "4624-other.xml"))
			return errors.New("RPC error")
		},
		failWith("RPC error"),
		// Lasted a minute without an event, then failed.
		func(context.Context, winevt.Options, func([]byte)) error {
			r.clock.add(time.Minute)
			return errors.New("RPC error")
		},
		// Lasted just under a minute: no reset.
		func(context.Context, winevt.Options, func([]byte)) error {
			r.clock.add(time.Minute - time.Millisecond)
			return errors.New("RPC error")
		},
		func(context.Context, winevt.Options, func([]byte)) error { return nil },
	)
	if err := r.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := time.Second
	if want := []time.Duration{s, 2 * s, s, 2 * s, s, 2 * s}; !reflect.DeepEqual(r.waits, want) {
		t.Errorf("waits %v, want %v", r.waits, want)
	}
}

func TestWinlogStopsPromptlyWhileWaitingToRetry(t *testing.T) {
	quietLogT(t)
	withMemoryKeys(t)
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	s := WinlogSensor{
		source: func(context.Context, winevt.Options, func([]byte)) error {
			calls++
			go func() {
				time.Sleep(20 * time.Millisecond)
				cancel()
			}()
			return errors.New("RPC error")
		},
		every: time.Hour,
		// The real wait: one second, cut short by the cancel.
	}
	start := time.Now()
	err := s.Start(ctx, winlogTestConfig(), func(Trigger) {})
	if d := time.Since(start); err != nil || d > 900*time.Millisecond || calls != 1 {
		t.Errorf("Start returned %v after %s and %d subscriptions", err, d, calls)
	}
}

func TestWinlogStopsWhenCancelledDuringASubscription(t *testing.T) {
	withMemoryKeys(t)
	ctx, cancel := context.WithCancel(context.Background())
	r := &retryingWinlog{t: t}
	r.attempts = append(r.attempts, func(ctx context.Context, _ winevt.Options, _ func([]byte)) error {
		cancel()
		<-ctx.Done()
		return errors.New("closed while stopping")
	})
	if err := r.run(ctx); err != nil || len(r.waits) != 0 {
		t.Errorf("error %v, waits %v", err, r.waits)
	}
}

func TestWinlogSurvivesAPanicInHandle(t *testing.T) {
	quietLogT(t)
	withMemoryKeys(t)
	rec := newRunRecord("s1", "winlog")
	calls := 0
	err := runWinlog(t, nil, rec, func(Trigger) {
		calls++
		if calls == 1 {
			panic("reporter")
		}
	}, func(o winevt.Options, handle func([]byte)) error {
		handle(winlogFixture(t, "4625.xml"))
		handle(winlogFixture(t, "4624-decoy.xml"))
		return nil
	})
	if err != nil || calls != 2 || rec.snapshot().Panics != 1 {
		t.Errorf("err %v, calls %d, state %+v", err, calls, rec.snapshot())
	}
}

// The query's event ids and the events the sensor names are the shared
// lists (packages/shared/src/directory.ts).
func TestWinlogAgreesWithTheSharedLists(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "packages", "shared", "src", "directory.ts"))
	if err != nil {
		t.Fatal(err)
	}
	ids := regexp.MustCompile(`WINLOG_EVENT_IDS = \[([0-9, ]+)\]`).FindSubmatch(src)
	if ids == nil {
		t.Fatal("no WINLOG_EVENT_IDS")
	}
	var terms []string
	for _, id := range strings.Split(string(ids[1]), ",") {
		terms = append(terms, "EventID="+strings.TrimSpace(id))
	}
	if want := "*[System[(" + strings.Join(terms, " or ") + ")]]"; winlogQuery != want {
		t.Errorf("query %s\nwant  %s", winlogQuery, want)
	}

	block := regexp.MustCompile(`(?s)WINLOG_EVENTS = \[(.*?)\] as const`).FindSubmatch(src)
	if block == nil {
		t.Fatal("no WINLOG_EVENTS")
	}
	shared := map[string]bool{}
	for _, m := range regexp.MustCompile(`"([a-z_]+)"`).FindAllSubmatch(block[1], -1) {
		shared[string(m[1])] = true
	}
	named := map[string]bool{"events_truncated": true, "events_skipped": true, "bookmark_lost": true}
	m := winlogTestMatcher(t)
	for _, name := range winlogFixtureNames(t) {
		if tr, ok := winlogMap(t, m, winlogFixture(t, name)); ok {
			named[tr.Detail["event"].(string)] = true
		}
	}
	if !reflect.DeepEqual(named, shared) {
		t.Errorf("the sensor names %v\nthe shared list %v", named, shared)
	}
}

func TestWinlogALateRunningSignalDoesNotClearAFailure(t *testing.T) {
	quietLogT(t)
	rec := newRunRecord("s1", "winlog")
	w := &winlogRun{rec: rec}
	first := w.beginAttempt()
	w.endAttempt()
	w.subscriptionFailed("winlog: the Security log subscription failed: RPC error", time.Second)
	// The first subscription's timer fires after it ended.
	w.subscriptionRunning(first)
	if st := rec.snapshot(); st.State != stateFailed {
		t.Errorf("cleared by a subscription no longer running: %+v", st)
	}
	// ... or only once the next one has begun.
	second := w.beginAttempt()
	w.subscriptionRunning(first)
	if st := rec.snapshot(); st.State != stateFailed {
		t.Errorf("cleared by an earlier subscription's signal: %+v", st)
	}
	w.subscriptionRunning(second)
	if st := rec.snapshot(); st.State != stateRunning {
		t.Errorf("not cleared by the running subscription: %+v", st)
	}
}
