// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// The console an agent enrols with gets the one-time token, and every
// later request the agent key: it is reached over https, or over http only
// on this host's loopback address (127.0.0.0/8, ::1, localhost), where
// nothing crosses a network (a test console, a local proxy). Every
// enrolment checks it, from --enroll or from an enrol file (a package's
// postinstall, the MSI's custom action), before anything is read or sent.
const enrollServerRule = "the console must be reached over https; http is allowed only to this host's loopback address (127.0.0.0/8, ::1 or localhost), so the token and the agent key never cross a network in clear"

// checkEnrollServer refuses a server URL an enrolment must not use. A
// refusal names the rule, never the URL, which may carry a user name and
// password.
func checkEnrollServer(raw string) error {
	if raw == "" {
		return errors.New("the server URL is empty")
	}
	for _, r := range raw {
		if r <= ' ' || r > '~' || strings.ContainsRune("\"'`\\", r) {
			return errors.New("the server URL holds a space, a quote, a backslash, a control or a non-ASCII character")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("the server URL does not parse")
	}
	switch {
	case u.Scheme != "https" && u.Scheme != "http":
		return errors.New("the server URL is not https: " + enrollServerRule)
	case u.Hostname() == "":
		return errors.New("the server URL names no host")
	case u.Scheme == "http" && !isLoopbackHost(u.Hostname()):
		return errors.New("the server URL is http to a host that is not loopback: " + enrollServerRule)
	case u.User != nil:
		return errors.New("the server URL holds a user name or password; give it without")
	}
	return nil
}

// isLoopbackHost reports whether host, a URL's host name, is this host's
// loopback address: localhost, or an IP address in 127.0.0.0/8 or ::1.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// storedServerWarning is the warning an enrolled agent logs once at start
// when it reaches its console over http to a host that is not loopback
// (enrolled before checkEnrollServer); "" otherwise. It keeps running: an
// upgrade must not cut a fleet off. The URL is not repeated.
func storedServerWarning(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || isLoopbackHost(u.Hostname()) {
		return ""
	}
	return "warning: this agent reaches its console over http to a host that is not loopback, so its agent key crosses the network in clear; enrol it again over https (a new enrolment refuses this: " + enrollServerRule + ")"
}
