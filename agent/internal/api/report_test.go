// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestReportIncidentOutcomes(t *testing.T) {
	cases := []struct {
		status int
		done   bool
	}{
		{201, true}, {200, true}, {404, true}, {400, true}, {409, true}, {413, true}, {422, true},
		{401, false}, {403, false}, {408, false}, {429, false}, {500, false}, {503, false}, {302, false},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tc.status == 302 {
				w.Header().Set("Location", "/elsewhere")
			}
			w.WriteHeader(tc.status)
		}))
		c := New(srv.URL, "a", "k")
		res, err := c.ReportIncident(Incident{TokenID: "t", Severity: "high", Event: map[string]any{}})
		srv.Close()
		if err != nil {
			t.Fatalf("status %d: unexpected error %v", tc.status, err)
		}
		if res.Done != tc.done || res.Status != tc.status {
			t.Errorf("status %d: got Done=%v Status=%d, want Done=%v", tc.status, res.Done, res.Status, tc.done)
		}
	}
}

func TestReportIncidentRetryAfter(t *testing.T) {
	cases := []struct {
		header string
		want   time.Duration
	}{
		{"7", 7 * time.Second},
		{"", 0},
		{"0", 0},
		{"-3", 0},
		{"soon", 0},
		{"Wed, 21 Oct 2026 07:28:00 GMT", 0},
		{"999999", 5 * time.Minute},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tc.header != "" {
				w.Header().Set("Retry-After", tc.header)
			}
			w.WriteHeader(429)
		}))
		res, err := New(srv.URL, "a", "k").ReportIncident(Incident{TokenID: "t"})
		srv.Close()
		if err != nil || res.Done {
			t.Fatalf("%q: err=%v done=%v", tc.header, err, res.Done)
		}
		if res.RetryAfter != tc.want {
			t.Errorf("%q: RetryAfter=%v want %v", tc.header, res.RetryAfter, tc.want)
		}
	}
}

func TestReportIncidentNetworkError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	res, err := New(url, "a", "k").ReportIncident(Incident{TokenID: "t"})
	if err == nil {
		t.Fatal("expected error")
	}
	if res.Done {
		t.Error("Done must be false on network error")
	}
}

func TestReportIncidentSendsEventID(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		w.WriteHeader(201)
	}))
	defer srv.Close()
	id := NewEventID()
	if _, err := New(srv.URL, "a", "k").ReportIncident(Incident{TokenID: "t", EventID: id}); err != nil {
		t.Fatal(err)
	}
	if got["eventId"] != id {
		t.Errorf("eventId=%v want %v", got["eventId"], id)
	}
}

func TestReportIncidentDoesNotFollowRedirect(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	res, err := New(srv.URL, "a", "k").ReportIncident(Incident{TokenID: "t"})
	if err != nil || res.Done || hit {
		t.Fatalf("err=%v done=%v followed=%v", err, res.Done, hit)
	}
}

func TestNewEventID(t *testing.T) {
	re := regexp.MustCompile(`^[a-f0-9]{32}$`)
	a, b := NewEventID(), NewEventID()
	if !re.MatchString(a) || !re.MatchString(b) {
		t.Fatalf("bad format: %q %q", a, b)
	}
	if a == b {
		t.Error("ids must differ")
	}
}

func TestFallbackEventIDFormatAndUniqueness(t *testing.T) {
	re := regexp.MustCompile(`^[a-f0-9]{32}$`)
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id := fallbackEventID()
		if !re.MatchString(id) || seen[id] {
			t.Fatalf("bad or repeated fallback id %q", id)
		}
		seen[id] = true
	}
}

// A 422 means the token is not assigned to this agent: the console will
// never take the report, so it is final and said once in the log.
func TestA422ReportIsLoggedOnceAndFinal(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"error":"token_not_assigned"}`))
	}))
	defer srv.Close()
	res, err := New(srv.URL, "a", "k").ReportIncident(Incident{TokenID: "t"})
	if err != nil || !res.Done || res.Status != http.StatusUnprocessableEntity {
		t.Fatalf("res=%+v err=%v; want Done with status 422", res, err)
	}
	const line = "report refused by the console (token not assigned to this agent); dropped"
	if n := strings.Count(buf.String(), line); n != 1 {
		t.Fatalf("log holds the refusal line %d time(s); want 1:\n%s", n, buf.String())
	}
}
