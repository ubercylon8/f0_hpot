// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package update

import "testing"

func TestNewerThan(t *testing.T) {
	cases := []struct {
		candidate, running string
		want               bool
	}{
		{"1.10.0", "1.9.9", true},
		{"v1.2.1", "1.2", true},
		{"2", "1.99.99", true},
		{"1.2.0", "1.2.0", false},
		{"v1.2.0", "1.2.0", false},
		{"1.2", "1.2.0", false},
		{"1.2.0", "1.10.0", false},
	}
	for _, tc := range cases {
		got, err := newerThan(tc.candidate, tc.running)
		if err != nil {
			t.Errorf("newerThan(%q, %q): unexpected error %v", tc.candidate, tc.running, err)
			continue
		}
		if got != tc.want {
			t.Errorf("newerThan(%q, %q) = %v, want %v", tc.candidate, tc.running, got, tc.want)
		}
	}

	refused := [][2]string{
		{"dev", "1.0.0"},
		{"1.0.0", "dev"},
		{"1.0.0-rc1", "0.9"},
		{"1.0.0", "v0.1.0-3-gabc1234"},
		{"", "1"},
		{"1..2", "1"},
		{"1.2.3.4.5", "1"},
		{"1.0000000000", "1"},
	}
	for _, tc := range refused {
		got, err := newerThan(tc[0], tc[1])
		if err == nil {
			t.Errorf("newerThan(%q, %q) = %v, want an error", tc[0], tc[1], got)
		}
		if got {
			t.Errorf("newerThan(%q, %q) answered true alongside its error", tc[0], tc[1])
		}
	}
}

// Only one leading "v" is dropped, and only a lowercase one.
func TestNewerThanTakesOneLowercaseV(t *testing.T) {
	for _, v := range []string{"vv1.0", "V1.0", " 1.0", "1.0 ", "+1.0", "1.-0", "1.0."} {
		if _, err := newerThan(v, "0.1"); err == nil {
			t.Errorf("newerThan(%q, \"0.1\") parsed; want an error", v)
		}
	}
	// Nine digits is the most a part may have.
	if got, err := newerThan("999999999", "1"); err != nil || !got {
		t.Errorf("newerThan(\"999999999\", \"1\") = %v, %v; want true, nil", got, err)
	}
}
