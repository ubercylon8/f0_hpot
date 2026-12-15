// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package sensors

import (
	"context"
	"os/user"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/f0rt1ka/f0-deception-agent/internal/keystore"
	"github.com/f0rt1ka/f0-deception-agent/internal/winevt"
)

// These tests read this machine's real Security log through winevt.Open(),
// so the parser and the mapping meet the XML Windows renders, not only the
// fixtures. They are for a hand run, as an administrator, on an isolated
// Windows machine:
//
//	sensors.test.exe -test.run "^TestWinlog(ReportsARealLogon|IgnoresOtherAccounts)OnThisMachine$" -test.v
//
// They create nothing on the machine and change no setting: the key store
// is in memory. They never log a value read from the log (the machine's
// names must not reach the output), only which keys were present.

// realWinlog is a run of the sensor over the real source.
type realWinlog struct {
	cancel    context.CancelFunc
	done      chan error
	reports   chan Trigger
	delivered atomic.Int64 // events the source handed to the sensor
	keys      *keystore.Store

	mu  sync.Mutex
	raw map[uint64][]byte // the 4624s delivered, by record id, for the id check
}

// startRealWinlog starts the sensor on the real Security log, watching
// sam alone.
func startRealWinlog(t *testing.T, sam string) *realWinlog {
	t.Helper()
	quietLogT(t)
	r := &realWinlog{
		done:    make(chan error, 1),
		reports: make(chan Trigger, 1024),
		keys:    keystore.Memory(),
		raw:     map[uint64][]byte{},
	}
	SetKeyStore(r.keys)
	t.Cleanup(func() { SetKeyStore(nil) })
	real := winevt.Open()
	source := func(ctx context.Context, o winevt.Options, handle func([]byte)) error {
		return real(ctx, o, func(xml []byte) {
			r.delivered.Add(1)
			if ev, ok := parseWinlogEvent(xml); ok && ev.EventID == 4624 {
				r.mu.Lock()
				if len(r.raw) < 1000 {
					r.raw[ev.RecordID] = append([]byte(nil), xml...)
				}
				r.mu.Unlock()
			}
			handle(xml)
		})
	}
	cfg := map[string]interface{}{
		"token_id": winlogSensorToken,
		"accounts": []interface{}{
			map[string]interface{}{"token_id": "admnwk45", "sam": sam, "kind": "admin_lookalike"},
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() {
		r.done <- WinlogSensor{source: source}.Start(ctx, cfg, func(tr Trigger) {
			select {
			case r.reports <- tr:
			default:
			}
		})
	}()
	t.Cleanup(cancel)
	return r
}

// stop cancels the run and returns Start's error; it fails the test if
// Start does not return promptly.
func (r *realWinlog) stop(t *testing.T) error {
	t.Helper()
	r.cancel()
	select {
	case err := <-r.done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Start did not return within 10 s of the cancel")
		return nil
	}
}

// skipIfUnreadable skips when Start ended at once: the Security log could
// not be opened (not an administrator, say).
func (r *realWinlog) skipIfUnreadable(t *testing.T) {
	t.Helper()
	select {
	case err := <-r.done:
		t.Skipf("the Security log cannot be read here: %v", err)
	case <-time.After(2 * time.Second):
	}
}

// thisAccount is the name of the account running the test, without its
// domain or machine prefix.
func thisAccount(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Skipf("the current account is unknown: %v", err)
	}
	name := u.Username
	if i := strings.IndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	if !validWinlogSam(name) {
		t.Skip("the current account's name is not one the sensor accepts")
	}
	return name
}

// inert says whether s holds no control or format character.
func inert(s string) bool {
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func TestWinlogReportsARealLogonOnThisMachine(t *testing.T) {
	sam := thisAccount(t)
	t.Log("waiting up to 30 s for a logon of the account running this test: open another session to this machine now (a network share, a runas, a remote desktop)")
	r := startRealWinlog(t, sam)
	r.skipIfUnreadable(t)

	var got Trigger
	deadline := time.After(30 * time.Second)
wait:
	for {
		select {
		case tr := <-r.reports:
			if tr.Detail["event"] == "logon_succeeded" {
				got = tr
				break wait
			}
		case err := <-r.done:
			t.Fatalf("Start ended while waiting: %v", err)
		case <-deadline:
			t.Skipf("no logon of the account arrived in 30 s (%d events read)", r.delivered.Load())
		}
	}

	keys := make([]string, 0, len(got.Detail))
	for k := range got.Detail {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	t.Logf("detail keys: %s", strings.Join(keys, ", "))
	for _, k := range []string{"source_ip", "logon_type", "workstation"} {
		_, has := got.Detail[k]
		t.Logf("%s present: %v", k, has)
	}

	if got.Detail["event_id"] != 4624 {
		t.Errorf("event_id is not 4624")
	}
	rec, _ := got.Detail["record_id"].(uint64)
	if rec == 0 {
		t.Error("record_id is zero or missing")
	}
	if got.Detail["account"] != sam {
		t.Error("account is not the configured name")
	}
	if got.Sensor != "winlog" || got.TokenID != "admnwk45" || got.Severity != "high" {
		t.Errorf("sensor, token or severity is wrong (severity %s)", got.Severity)
	}
	if got.SeenAt.Location() != time.UTC {
		t.Error("SeenAt is not in UTC")
	}
	if d := time.Since(got.SeenAt); d > 5*time.Minute || d < -5*time.Minute {
		t.Errorf("SeenAt is %s from now", d.Round(time.Second))
	}
	for k, v := range got.Detail {
		if s, ok := v.(string); ok && !inert(s) {
			t.Errorf("detail %s holds a control or format character", k)
		}
	}
	for _, k := range []string{"user", "username", "password", "hashcat"} {
		if _, has := got.Detail[k]; has {
			t.Errorf("detail has a key named %s", k)
		}
	}

	// The event id is set and is the same when the record is read again.
	if len(got.EventID) != 32 {
		t.Errorf("event id of %d characters", len(got.EventID))
	}
	r.mu.Lock()
	raw := r.raw[rec]
	r.mu.Unlock()
	if raw == nil {
		t.Error("the reported record was not among those delivered")
	} else {
		m := winlogTestMatcherFor(t, sam)
		ev, ok := parseWinlogEvent(raw)
		again, hit := m.trigger(&ev)
		if !ok || !hit || again.EventID != got.EventID {
			t.Error("the record read again gives another event id")
		}
	}

	if err := r.stop(t); err != nil {
		t.Errorf("Start returned %v after the cancel", err)
	}
	stored, _, err := r.keys.LoadOrCreate(winlogBookmarkKey, func() ([]byte, error) { return nil, nil })
	if err != nil || len(stored) == 0 {
		t.Errorf("no bookmark was stored (%v)", err)
	}
	t.Logf("%d events read; bookmark of %d bytes stored", r.delivered.Load(), len(stored))
}

func TestWinlogIgnoresOtherAccountsOnThisMachine(t *testing.T) {
	t.Log("watching for 10 s for an account that cannot exist; open a session to this machine meanwhile so events arrive")
	r := startRealWinlog(t, "zz-no-such-acct")
	r.skipIfUnreadable(t)

	deadline := time.After(10 * time.Second)
wait:
	for {
		select {
		case tr := <-r.reports:
			t.Errorf("reported %v (keys only logged)", keysOf(tr.Detail))
		case err := <-r.done:
			t.Fatalf("Start ended while watching: %v", err)
		case <-deadline:
			break wait
		}
	}
	if err := r.stop(t); err != nil {
		t.Errorf("Start returned %v after the cancel", err)
	}
	n := r.delivered.Load()
	t.Logf("%d events read, none reported", n)
	if n == 0 {
		t.Skip("no event arrived in 10 s: nothing was shown")
	}
}

// winlogTestMatcherFor is the matcher of a sensor watching sam alone.
func winlogTestMatcherFor(t *testing.T, sam string) *winlogMatcher {
	t.Helper()
	c, err := parseWinlogConfig(map[string]interface{}{
		"token_id": winlogSensorToken,
		"accounts": []interface{}{map[string]interface{}{"token_id": "admnwk45", "sam": sam, "kind": "admin_lookalike"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &c.Match
}

func keysOf(m map[string]interface{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
