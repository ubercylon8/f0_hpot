// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/f0rt1ka/f0-deception-agent/internal/hostwrite"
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
	if _, err := c.Heartbeat(HeartbeatReport{States: states}); err != nil {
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
	if _, err := c.Heartbeat(HeartbeatReport{States: []SensorState{{ID: "sns_2", Kind: "ssh", State: "running"}}}); err != nil {
		t.Fatal(err)
	}
	if string((*body)["sensors"]) != `[{"id":"sns_2","kind":"ssh","state":"running","panics":0}]` {
		t.Fatalf("sensors = %s", (*body)["sensors"])
	}

	// With no state left to send, the key is absent.
	for _, none := range [][]SensorState{nil, {{Kind: "ssh", State: "running"}}} {
		if _, err := c.Heartbeat(HeartbeatReport{States: none}); err != nil {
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
	if _, err := New(srv.URL, "a", "k").Heartbeat(HeartbeatReport{States: states}); err != nil {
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
	specs, err := sensorsOf(New(srv.URL, "a", "k").Heartbeat(HeartbeatReport{}))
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

// States past the 64th are not sent. The operator is told how many, once
// for each count, not on every heartbeat.
func TestHeartbeatSaysHowManySensorStatesItLeftOut(t *testing.T) {
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	srv, _ := heartbeatRecorder(t, `{"poll_interval_seconds":60}`)
	c := New(srv.URL, "a", "k")
	states := func(n int) []SensorState {
		out := make([]SensorState, n)
		for i := range out {
			out[i] = SensorState{ID: fmt.Sprintf("sns_%d", i), Kind: "ssh", State: "running"}
		}
		return out
	}
	beat := func(n int) string {
		t.Helper()
		buf.Reset()
		if _, err := c.Heartbeat(HeartbeatReport{States: states(n)}); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}

	if got := beat(64); got != "" {
		t.Fatalf("64 states fit: logged %q", got)
	}
	first := beat(70)
	if strings.Count(first, "\n") != 1 || !strings.Contains(first, "6 sensor state") || !strings.Contains(first, "64") {
		t.Fatalf("want one line saying 6 states over 64 were left out, got %q", first)
	}
	if got := beat(70); got != "" {
		t.Fatalf("the same count again is not logged again: %q", got)
	}
	if got := beat(66); !strings.Contains(got, "2 sensor state") {
		t.Fatalf("a new count is logged: %q", got)
	}
	if got := beat(10); got != "" {
		t.Fatalf("nothing left out, nothing logged: %q", got)
	}
	if got := beat(70); !strings.Contains(got, "6 sensor state") {
		t.Fatalf("after a heartbeat that fit, the count is new again: %q", got)
	}
}

// refusingServer answers 400 to a heartbeat that carries sensor states
// (while refuse says so) and 200 otherwise, and keeps every request body.
func refusingServer(t *testing.T, refuse func(sensors json.RawMessage) bool) (*httptest.Server, *[]map[string]json.RawMessage) {
	t.Helper()
	var bodies []map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]json.RawMessage
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("heartbeat body is not a JSON object: %v", err)
		}
		bodies = append(bodies, body)
		w.Header().Set("content-type", "application/json")
		if s, ok := body["sensors"]; ok && refuse(s) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"sensors.0.kind: too long"}`))
			return
		}
		_, _ = w.Write([]byte(`{"poll_interval_seconds":60,"sensors":[{"id":"sns_1","kind":"ssh","enabled":true,"config":{}}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &bodies
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })
	return &buf
}

const refusedLine = "refused this sensor-state report"

// A console that refuses the states (an older console, a field it does not
// take) refuses the whole heartbeat. Sending the same states again on every
// beat would leave the agent without configuration and looking offline.
func TestARefusedSensorStateReportIsNotSentAgainUntilItChanges(t *testing.T) {
	logs := captureLog(t)
	srv, bodies := refusingServer(t, func(json.RawMessage) bool { return true })
	c := New(srv.URL, "a", "k")
	statesA := []SensorState{{ID: "sns_1", Kind: "ssh", State: "running"}}
	statesB := []SensorState{{ID: "sns_1", Kind: "ssh", State: "running", Panics: 1}}

	if _, err := c.Heartbeat(HeartbeatReport{States: statesA}); !errors.Is(err, ErrHeartbeatRefused) {
		t.Fatalf("beat 1: err = %v; want ErrHeartbeatRefused", err)
	}
	if _, ok := (*bodies)[0]["sensors"]; !ok {
		t.Fatal("beat 1 carried no sensors")
	}
	if !strings.Contains(logs.String(), "400: sensors.0.kind: too long") {
		t.Fatalf("the log does not quote the console: %q", logs.String())
	}
	for beat := 2; beat <= 3; beat++ {
		specs, err := sensorsOf(c.Heartbeat(HeartbeatReport{States: statesA}))
		if err != nil {
			t.Fatalf("beat %d: %v", beat, err)
		}
		if len(specs) != 1 {
			t.Fatalf("beat %d: the configuration did not arrive: %+v", beat, specs)
		}
		if _, ok := (*bodies)[beat-1]["sensors"]; ok {
			t.Fatalf("beat %d sent the refused states again", beat)
		}
	}
	if n := strings.Count(logs.String(), refusedLine); n != 1 {
		t.Fatalf("logged the refusal %d times; want once: %q", n, logs.String())
	}

	if _, err := c.Heartbeat(HeartbeatReport{States: statesB}); !errors.Is(err, ErrHeartbeatRefused) {
		t.Fatalf("beat 4: err = %v; want ErrHeartbeatRefused", err)
	}
	if _, ok := (*bodies)[3]["sensors"]; !ok {
		t.Fatal("beat 4: changed states were not sent")
	}
	if n := strings.Count(logs.String(), refusedLine); n != 2 {
		t.Fatalf("logged the refusal %d times; want twice: %q", n, logs.String())
	}
}

func TestAnAcceptedReportClearsTheRefusal(t *testing.T) {
	captureLog(t)
	refuseA := true
	srv, bodies := refusingServer(t, func(json.RawMessage) bool { return refuseA })
	c := New(srv.URL, "a", "k")
	statesA := []SensorState{{ID: "sns_1", Kind: "ssh", State: "running"}}
	statesB := []SensorState{{ID: "sns_1", Kind: "ssh", State: "failed", Error: "boom"}}

	if _, err := c.Heartbeat(HeartbeatReport{States: statesA}); !errors.Is(err, ErrHeartbeatRefused) {
		t.Fatalf("A: err = %v; want ErrHeartbeatRefused", err)
	}
	refuseA = false
	if _, err := c.Heartbeat(HeartbeatReport{States: statesB}); err != nil {
		t.Fatalf("B: %v", err)
	}
	if _, ok := (*bodies)[1]["sensors"]; !ok {
		t.Fatal("B was not sent")
	}
	if _, err := c.Heartbeat(HeartbeatReport{States: statesA}); err != nil {
		t.Fatalf("A again: %v", err)
	}
	if _, ok := (*bodies)[2]["sensors"]; !ok {
		t.Fatal("A again was not sent, though an accepted report came between")
	}
}

func TestA400WithoutSensorStatesIsAPlainFailure(t *testing.T) {
	logs := captureLog(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"agent_id: required"}`))
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "a", "k")
	for i := 0; i < 2; i++ {
		_, err := c.Heartbeat(HeartbeatReport{})
		if err == nil || errors.Is(err, ErrHeartbeatRefused) {
			t.Fatalf("err = %v; want a plain failure", err)
		}
	}
	if strings.Contains(logs.String(), refusedLine) {
		t.Fatalf("logged a refusal of states that were never sent: %q", logs.String())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refusedStates != nil {
		t.Fatalf("remembered %q", c.refusedStates)
	}
}

// The console's message is quoted, cut at 200 bytes.
func TestTheRefusalQuotesAtMost200BytesOfTheMessage(t *testing.T) {
	logs := captureLog(t)
	long := "sensors.0.kind: " + strings.Repeat("m", 5000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"` + long + `"}`))
	}))
	t.Cleanup(srv.Close)
	_, err := New(srv.URL, "a", "k").Heartbeat(HeartbeatReport{States: []SensorState{{ID: "sns_1", Kind: "ssh", State: "running"}}})
	if !errors.Is(err, ErrHeartbeatRefused) {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(logs.String(), strings.Repeat("m", 185)) || !strings.Contains(logs.String(), long[:200]) {
		t.Fatalf("the log quotes %d bytes of the message", strings.Count(logs.String(), "m"))
	}
}

// A 400 whose message does not name the states is not the states' fault:
// they are sent again, and the refusal is logged once while it lasts.
func TestA400ThatDoesNotNameTheStatesDoesNotRefuseThem(t *testing.T) {
	logs := captureLog(t)
	var bodies []map[string]json.RawMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]json.RawMessage
		_ = json.Unmarshal(raw, &body)
		bodies = append(bodies, body)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"deployment_results.0.id: too short; version: too long"}`))
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "a", "k")
	states := []SensorState{{ID: "sns_1", Kind: "ssh", State: "running"}}
	for i := 0; i < 3; i++ {
		_, err := c.Heartbeat(HeartbeatReport{States: states})
		if err == nil || errors.Is(err, ErrHeartbeatRefused) {
			t.Fatalf("beat %d: err = %v; want a plain failure", i+1, err)
		}
		if _, ok := bodies[i]["sensors"]; !ok {
			t.Fatalf("beat %d: the states were not sent", i+1)
		}
	}
	if strings.Contains(logs.String(), refusedLine) {
		t.Fatalf("blamed the states: %q", logs.String())
	}
	if n := strings.Count(logs.String(), "version: too long"); n != 1 {
		t.Fatalf("logged the refusal %d times; want once: %q", n, logs.String())
	}
}

// Which 400s blame the states. A console that names each issue's field
// (`path: message`) blames them only under `sensors`; any other answer,
// including one from a console older than field names, blames them as
// Task 13 did, so the agent still gets its configuration.
func TestWhich400sRefuseTheStates(t *testing.T) {
	long := strings.Repeat("q", 5000)
	cases := []struct {
		name, body string
		refused    bool
	}{
		{"old form, no field names", `{"message":"Too big: expected string to have <=32 characters"}`, true},
		{"old form, one word", `{"message":"Required"}`, true},
		{"no message", `{"statusCode":400}`, true},
		{"malformed body", `not json`, true},
		{"very long message", `{"message":"` + long + `"}`, true},
		{"only decoy_have", `{"message":"decoy_have.0: a sha256 is 64 lowercase hex characters"}`, false},
		{"only other fields", `{"message":"deployment_results.0.id: too short; version: too long"}`, false},
		{"decoy_have and sensors", `{"message":"decoy_have.0: bad; sensors.0.kind: too long"}`, true},
		{"sensors alone", `{"message":"sensors: too many"}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLog(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			c := New(srv.URL, "a", "k")
			_, err := c.Heartbeat(HeartbeatReport{States: []SensorState{{ID: "sns_1", Kind: "ssh", State: "running"}}})
			if errors.Is(err, ErrHeartbeatRefused) != tc.refused {
				t.Fatalf("err = %v; want refused %v", err, tc.refused)
			}
			c.mu.Lock()
			remembered := c.refusedStates != nil
			c.mu.Unlock()
			if remembered != tc.refused {
				t.Fatalf("states remembered as refused: %v; want %v", remembered, tc.refused)
			}
			if strings.Contains(logs.String(), strings.Repeat("q", 201)) {
				t.Fatalf("the log quotes more than 200 bytes of the message")
			}
		})
	}
}

// sensorsOf is the sensor configuration of a heartbeat's answer.
func sensorsOf(a HeartbeatAnswer, err error) ([]SensorSpec, error) { return a.Sensors, err }

// The results of the removals of an earlier answer and the host writer's
// state ride the heartbeat; with nothing to report there is no
// removal_results key, and host_writes goes whenever it is set.
func TestHeartbeatSendsRemovalResultsAndHostWrites(t *testing.T) {
	srv, body := heartbeatRecorder(t, `{"poll_interval_seconds":60}`)
	c := New(srv.URL, "a", "k")
	results := []RemovalResult{
		{ID: "brc_1", Outcome: "removed"},
		{ID: "brc_2", Outcome: "not_ours", Error: "path refused (exists_not_ours): /home/u/notes.txt was present before the agent was asked to write it; left in place"},
	}
	if _, err := c.Heartbeat(HeartbeatReport{Removals: results, HostWrites: &hostwrite.Status{State: "ok", Entries: 3}}); err != nil {
		t.Fatal(err)
	}
	var got []RemovalResult
	if err := json.Unmarshal((*body)["removal_results"], &got); err != nil {
		t.Fatalf("removal_results: %v (body %s)", err, (*body)["removal_results"])
	}
	if !reflect.DeepEqual(got, results) {
		t.Fatalf("removal_results = %+v, want %+v", got, results)
	}
	if !strings.Contains(string((*body)["removal_results"]), `{"id":"brc_1","outcome":"removed"}`) {
		t.Fatalf("a result without an error carries no error key: %s", (*body)["removal_results"])
	}
	if got := string((*body)["host_writes"]); got != `{"state":"ok","entries":3}` {
		t.Fatalf("host_writes = %s", got)
	}

	if _, err := c.Heartbeat(HeartbeatReport{HostWrites: &hostwrite.Status{State: "unreadable", Entries: 0, Error: "the manifest cannot be read"}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := (*body)["removal_results"]; ok {
		t.Fatalf("no result to send, yet removal_results = %s", (*body)["removal_results"])
	}
	if got := string((*body)["host_writes"]); got != `{"state":"unreadable","entries":0,"error":"the manifest cannot be read"}` {
		t.Fatalf("host_writes = %s", got)
	}

	if _, err := c.Heartbeat(HeartbeatReport{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := (*body)["host_writes"]; ok {
		t.Fatal("host_writes sent though none was given")
	}
}

// What a heartbeat carries of the removal results is what the console
// takes: at most 64, each error at most 500 bytes, cut between two runes.
func TestHeartbeatBoundsTheRemovalResults(t *testing.T) {
	srv, body := heartbeatRecorder(t, `{"poll_interval_seconds":60}`)
	results := make([]RemovalResult, 70)
	for i := range results {
		results[i] = RemovalResult{ID: fmt.Sprintf("brc_%d", i), Outcome: "refused", Error: strings.Repeat("a", 499) + "é" + strings.Repeat("b", 100)}
	}
	if _, err := New(srv.URL, "a", "k").Heartbeat(HeartbeatReport{Removals: results}); err != nil {
		t.Fatal(err)
	}
	var got []RemovalResult
	if err := json.Unmarshal((*body)["removal_results"], &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != MaxRemovals || got[0].ID != "brc_0" || got[63].ID != "brc_63" {
		t.Fatalf("sent %d results; want the first %d", len(got), MaxRemovals)
	}
	for _, r := range got {
		if r.Error != strings.Repeat("a", 499) {
			t.Fatalf("error of %d bytes; want it cut before the rune that straddles 500", len(r.Error))
		}
	}
	if len(results[0].Error) != 601 {
		t.Fatal("the caller's results were changed")
	}
}

// At most 64 removals are read from an answer and the rest ignored, as is
// a removal whose id the console could not take back in a result. An
// answer without removals (an older console) has none.
func TestHeartbeatReadsAtMost64Removals(t *testing.T) {
	var removals []Removal
	removals = append(removals, Removal{ID: "", Path: "/home/u/empty-id"}, Removal{ID: strings.Repeat("x", 65), Path: "/home/u/long-id"})
	for i := 0; i < 70; i++ {
		removals = append(removals, Removal{ID: fmt.Sprintf("brc_%d", i), Path: fmt.Sprintf("/home/u/f%d", i)})
	}
	reply, _ := json.Marshal(map[string]interface{}{"poll_interval_seconds": 60, "removals": removals})
	srv, _ := heartbeatRecorder(t, string(reply))
	ans, err := New(srv.URL, "a", "k").Heartbeat(HeartbeatReport{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ans.Removals, removals[2:2+MaxRemovals]) {
		t.Fatalf("read %d removals (%+v ...); want the 64 with an id the console takes", len(ans.Removals), ans.Removals[:1])
	}
	if ans.Interval != 60 {
		t.Fatalf("interval = %d", ans.Interval)
	}

	old, _ := heartbeatRecorder(t, `{"poll_interval_seconds":30,"sensors":[],"deployments":[]}`)
	ans, err = New(old.URL, "a", "k").Heartbeat(HeartbeatReport{})
	if err != nil {
		t.Fatal(err)
	}
	if ans.Removals != nil || ans.Interval != 30 {
		t.Fatalf("an answer without removals gave %+v", ans)
	}
}

// At most 100 deployments are read from an answer: the console takes at
// most 100 results in a heartbeat, and refuses the whole heartbeat over
// that. The rest stay pending on the console and come with a later answer.
func TestHeartbeatReadsAtMost100Deployments(t *testing.T) {
	var deployments []Deployment
	for i := 0; i < 150; i++ {
		deployments = append(deployments, Deployment{ID: fmt.Sprintf("dep_%d", i), Kind: "shortcut", TargetDir: "/home/u", Filename: fmt.Sprintf("f%d.url", i)})
	}
	reply, _ := json.Marshal(map[string]interface{}{"poll_interval_seconds": 60, "deployments": deployments})
	srv, _ := heartbeatRecorder(t, string(reply))
	ans, err := New(srv.URL, "a", "k").Heartbeat(HeartbeatReport{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.Deployments) != MaxDeploymentResults || ans.Deployments[99].ID != "dep_99" {
		t.Fatalf("read %d deployments; want the first %d", len(ans.Deployments), MaxDeploymentResults)
	}
}
