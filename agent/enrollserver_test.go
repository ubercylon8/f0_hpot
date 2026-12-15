// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

func TestTheEnrolmentServerIsHTTPSOrLoopback(t *testing.T) {
	for _, c := range []struct {
		url     string
		refused string // a word of the refusal; "" when accepted
	}{
		{"https://console.example.test", ""},
		{"https://console.example.test:8443/f0", ""},
		{"https://192.0.2.1", ""},
		{"HTTPS://console.example.test", ""},
		{"http://127.0.0.1:18080", ""},
		{"http://127.1.2.3", ""},
		{"http://[::1]:8080", ""},
		{"http://localhost:8080", ""},
		{"http://LOCALHOST", ""},
		{"HTTP://127.0.0.1", ""},
		{"http://192.0.2.1", "https"},
		{"http://console.example.test", "https"},
		{"HTTP://console.example.test", "https"},
		{"http://localhost.example.test", "https"},
		{"http://127.0.0.1.example.test", "https"},
		{"http://[::ffff:192.0.2.1]", "https"},
		{"ftp://console.example.test", "https"},
		{"console.example.test", "https"},
		{"https://user:secret@console.example.test", "user name or password"},
		{"http://user@127.0.0.1", "user name or password"},
		{"https://", "host"},
		{"https:///api", "host"},
		{"https://console.example.test\" --install \"x", "quote"},
		{"https://console.example.test/a b", "quote"},
		{"", "empty"},
	} {
		err := checkEnrollServer(c.url)
		switch {
		case c.refused == "" && err != nil:
			t.Errorf("%q refused: %v", c.url, err)
		case c.refused != "" && err == nil:
			t.Errorf("%q accepted; want a refusal saying %q", c.url, c.refused)
		case c.refused != "" && !strings.Contains(err.Error(), c.refused):
			t.Errorf("%q: %v; want it to say %q", c.url, err, c.refused)
		}
		// The refusal names the rule, never the URL: it may carry a user
		// name and password.
		if err != nil && c.url != "" && strings.Contains(err.Error(), c.url) {
			t.Errorf("%q: the refusal repeats the URL: %v", c.url, err)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: the refusal holds the password: %v", c.url, err)
		}
	}
}

// An agent enrolled before the rule keeps running; it says once, at
// start, that its console is reached in clear.
func TestAStoredHTTPServerIsWarnedAboutNotRefused(t *testing.T) {
	for _, c := range []struct {
		url  string
		warn bool
	}{
		{"https://console.example.test", false},
		{"http://127.0.0.1:18080", false},
		{"http://[::1]", false},
		{"http://localhost", false},
		{"http://console.example.test", true},
		{"http://192.0.2.1:8080", true},
		{"http://user:secret@192.0.2.1", true},
	} {
		w := storedServerWarning(c.url)
		if (w != "") != c.warn {
			t.Errorf("%q: warning %q, want one: %v", c.url, w, c.warn)
		}
		if strings.Contains(w, "secret") || strings.Contains(w, "192.0.2.1") || strings.Contains(w, "example.test") {
			t.Errorf("%q: the warning repeats the URL: %q", c.url, w)
		}
	}
}
