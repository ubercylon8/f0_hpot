// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// heartbeatRecorder answers every heartbeat with reply and keeps the last
// request body.
func heartbeatRecorder(t *testing.T, reply string) (*httptest.Server, *map[string]json.RawMessage) {
	t.Helper()
	var body map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body = nil
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("heartbeat body is not a JSON object: %v", err)
		}
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	return srv, &body
}

func TestHeartbeatSendsSensorStates(t *testing.T) {
	srv, body := heartbeatRecorder(t, `{"poll_interval_seconds":60,"sensors":[],"deployments":[]}`)
	c := New(srv.URL, "agt_x", "fdk_x")

	states := []SensorState{
		{ID: "sns_1", Kind: "ssh", State: "failed", Error: "boom", Panics: 2},
		{Kind: "rdp_banner", State: "running"}, // no id: delivered by an older console
	}
	if _, _, _, err := c.Heartbeat(nil, states); err != nil {
		t.Fatal(err)
	}
	var got []map[string]interface{}
	if err := json.Unmarshal((*body)["sensors"], &got); err != nil {
		t.Fatalf("sensors: %v (body %v)", err, *body)
	}
	want := []map[string]interface{}{{"id": "sns_1", "kind": "ssh", "state": "failed", "error": "boom", "panics": float64(2)}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sensors = %v, want %v", got, want)
	}

	// A running sensor carries no "error" key at all.
	if _, _, _, err := c.Heartbeat(nil, []SensorState{{ID: "sns_2", Kind: "ssh", State: "running"}}); err != nil {
		t.Fatal(err)
	}
	if string((*body)["sensors"]) != `[{"id":"sns_2","kind":"ssh","state":"running","panics":0}]` {
		t.Fatalf("sensors = %s", (*body)["sensors"])
	}

	// With no state left to send, the key is absent.
	for _, none := range [][]SensorState{nil, {{Kind: "ssh", State: "running"}}} {
		if _, _, _, err := c.Heartbeat(nil, none); err != nil {
			t.Fatal(err)
		}
		if _, ok := (*body)["sensors"]; ok {
			t.Fatalf("states %v: body has a sensors key: %s", none, (*body)["sensors"])
		}
	}
}

// The console refuses a heartbeat whose list is over 64 entries, which
// would leave the agent looking silent; the agent never sends more.
func TestHeartbeatSendsAtMost64SensorStates(t *testing.T) {
	srv, body := heartbeatRecorder(t, `{"poll_interval_seconds":60}`)
	states := make([]SensorState, 70)
	for i := range states {
		states[i] = SensorState{ID: fmt.Sprintf("sns_%d", i), Kind: "ssh", State: "running"}
	}
	if _, _, _, err := New(srv.URL, "a", "k").Heartbeat(nil, states); err != nil {
		t.Fatal(err)
	}
	var got []SensorState
	if err := json.Unmarshal((*body)["sensors"], &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, states[:64]) {
		t.Fatalf("sent %d states; want the first 64", len(got))
	}
}

func TestHeartbeatReadsSensorIDs(t *testing.T) {
	srv, _ := heartbeatRecorder(t, `{"poll_interval_seconds":60,"sensors":[`+
		`{"id":"sns_1","kind":"ssh","enabled":true,"config":{"port":2222}},`+
		`{"id":"sns_2","kind":"rdp_banner","enabled":false,"config":{}}]}`)
	_, specs, _, err := New(srv.URL, "a", "k").Heartbeat(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 2 || specs[0].ID != "sns_1" || specs[1].ID != "sns_2" {
		t.Fatalf("specs = %+v; want ids sns_1, sns_2", specs)
	}
	if specs[0].Kind != "ssh" || !specs[0].Enabled || specs[0].Config["port"] != float64(2222) {
		t.Fatalf("spec 0 = %+v", specs[0])
	}
}
