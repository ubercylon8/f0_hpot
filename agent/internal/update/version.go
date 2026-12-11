// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package update

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// A release version is one to four dot-separated runs of one to nine
// decimal digits, with at most one leading "v". Nine digits keep every part
// within a uint32.
const (
	maxVersionParts = 4
	maxPartDigits   = 9
)

var errVersion = errors.New("not one to four dot-separated numbers of at most nine digits")

// newerThan reports whether candidate is a strictly higher version than
// running, comparing the dotted parts as numbers; missing parts count as
// zero, so "1.2" and "1.2.0" are equal. If either side does not parse it
// answers false and an error: a build that cannot tell forward from back
// takes no update rather than risk a downgrade.
func newerThan(candidate, running string) (bool, error) {
	c, err := parseVersion(candidate)
	if err != nil {
		return false, err
	}
	r, err := parseVersion(running)
	if err != nil {
		return false, err
	}
	for i := range c {
		if c[i] != r[i] {
			return c[i] > r[i], nil
		}
	}
	return false, nil
}

func parseVersion(s string) ([maxVersionParts]uint32, error) {
	var out [maxVersionParts]uint32
	parts := strings.Split(strings.TrimPrefix(s, "v"), ".")
	if len(parts) > maxVersionParts {
		return out, fmt.Errorf("version %q: %w", s, errVersion)
	}
	for i, p := range parts {
		if len(p) == 0 || len(p) > maxPartDigits || strings.Trim(p, "0123456789") != "" {
			return out, fmt.Errorf("version %q: %w", s, errVersion)
		}
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return out, fmt.Errorf("version %q: %w", s, errVersion)
		}
		out[i] = uint32(n)
	}
	return out, nil
}
