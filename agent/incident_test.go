// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/f0rt1ka/f0-deception-agent/internal/api"
	"github.com/f0rt1ka/f0-deception-agent/internal/sensors"
	"github.com/f0rt1ka/f0-deception-agent/internal/spool"
)

// spoolAndSend puts each trigger through incidentFor and a spool, and
// returns the incidents the spool sends, in order.
func spoolAndSend(t *testing.T, triggers ...sensors.Trigger) []api.Incident {
	t.Helper()
	sp := spool.Memory(sensors.CapturedFields)
	for _, tr := range triggers {
		sp.Put(incidentFor(tr))
	}
	var (
		mu   sync.Mutex
		sent []api.Incident
	)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		sp.Run(ctx, func(inc api.Incident) (api.ReportResult, error) {
			mu.Lock()
			defer mu.Unlock()
			sent = append(sent, inc)
			if len(sent) == len(triggers) {
				cancel()
			}
			return api.ReportResult{Done: true, Status: 201}, nil
		})
	}()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != len(triggers) {
		t.Fatalf("%d of %d incidents sent", len(sent), len(triggers))
	}
	return sent
}

func TestAReportOfOneRecordCarriesTheSameEventIDEachTime(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	record := func() sensors.Trigger {
		return sensors.Trigger{Sensor: "winlog", TokenID: "kerbaa23", Severity: "high", EventID: id,
			Detail: map[string]interface{}{"event": "logon_succeeded"}, SeenAt: time.Now()}
	}
	sent := spoolAndSend(t, record(), record())
	for _, inc := range sent {
		if inc.EventID != id {
			t.Errorf("eventId %q, want the trigger's %q", inc.EventID, id)
		}
	}
}

func TestATriggerWithoutAnEventIDGetsAFreshOne(t *testing.T) {
	hit := func() sensors.Trigger {
		return sensors.Trigger{Sensor: "ssh", TokenID: "sshtok23", Severity: "high",
			Detail: map[string]interface{}{"event": "login_attempt", "source_ip": "192.0.2.7"}, SeenAt: time.Now()}
	}
	if inc := incidentFor(hit()); inc.EventID != "" {
		t.Errorf("incidentFor set eventId %q; the spool draws it", inc.EventID)
	}
	sent := spoolAndSend(t, hit(), hit())
	a, b := sent[0].EventID, sent[1].EventID
	if len(a) != 32 || len(b) != 32 || a == b {
		t.Errorf("event ids %q and %q: want two fresh ones", a, b)
	}
	ev, _ := sent[0].Event.(map[string]interface{})
	detail, _ := ev["detail"].(map[string]interface{})
	if ev["sourceIp"] != "192.0.2.7" || detail["sensor"] != "ssh" || ev["kind"] != "agent" {
		t.Errorf("event %v", ev)
	}
}
