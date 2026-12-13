// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

// From a parsed event to a report: which events name a decoy account, and
// what is reported of them.

// maxWinlogAccounts is the most decoy accounts one sensor watches
// (WINLOG_MAX_ACCOUNTS in packages/shared).
const maxWinlogAccounts = 64

// maxWinlogSam is the longest decoy account name, in bytes.
const maxWinlogSam = 64

// maxWinlogCode is the most bytes of a code (an encryption type, a status)
// a report carries.
const maxWinlogCode = 16

// winlogAccountKinds are the kinds of ad_account (adAccountKindSchema).
var winlogAccountKinds = map[string]bool{"kerberoast": true, "asrep": true, "admin_lookalike": true, "computer": true}

// winlogAccount is one decoy account the sensor watches.
type winlogAccount struct {
	TokenID string
	Sam     string
	Kind    string
}

// winlogMatcher finds the decoy an event names.
type winlogMatcher struct {
	// byName holds the accounts under their names with ASCII letters
	// folded to lower case.
	byName map[string]winlogAccount
}

// winlogConfig is a winlog sensor's configuration.
type winlogConfig struct {
	TokenID string // the sensor's own token
	Match   winlogMatcher
}

// parseWinlogConfig reads token_id and accounts (1 to 64 entries of
// {token_id, sam, kind}). An entry that is not an object, a token id that
// is not one, a name that is empty, longer than 64 bytes, not text, or
// holding a character no account name holds (a control character, '\\'
// or '@', which the matcher strips), an unknown kind, or one name listed
// twice (letter case ignored) is a configuration error.
func parseWinlogConfig(cfg map[string]interface{}) (winlogConfig, error) {
	var c winlogConfig
	c.TokenID = str(cfg, "token_id", "")
	if !validTokenID(c.TokenID) {
		return c, logAndErr("winlog requires 'token_id', a token id")
	}
	list, _ := cfg["accounts"].([]interface{})
	if len(list) == 0 {
		return c, logAndErr("winlog requires 'accounts': at least one decoy account")
	}
	if len(list) > maxWinlogAccounts {
		return c, logAndErr(fmt.Sprintf("winlog watches at most %d accounts; %d were given", maxWinlogAccounts, len(list)))
	}
	c.Match.byName = make(map[string]winlogAccount, len(list))
	for i, v := range list {
		m, ok := v.(map[string]interface{})
		if !ok {
			return c, logAndErr(fmt.Sprintf("winlog accounts[%d] is not an object", i))
		}
		a := winlogAccount{}
		a.TokenID, _ = m["token_id"].(string)
		a.Sam, _ = m["sam"].(string)
		a.Kind, _ = m["kind"].(string)
		if !validTokenID(a.TokenID) {
			return c, logAndErr(fmt.Sprintf("winlog accounts[%d].token_id is not a token id", i))
		}
		if !validWinlogSam(a.Sam) {
			return c, logAndErr(fmt.Sprintf("winlog accounts[%d].sam is not an account name", i))
		}
		if !winlogAccountKinds[a.Kind] {
			return c, logAndErr(fmt.Sprintf("winlog accounts[%d].kind is not an account kind", i))
		}
		key := string(winlogFold(make([]byte, 0, len(a.Sam)), a.Sam))
		if _, dup := c.Match.byName[key]; dup {
			return c, logAndErr(fmt.Sprintf("winlog accounts[%d].sam names an account listed before", i))
		}
		c.Match.byName[key] = a
	}
	return c, nil
}

// validWinlogSam says whether s can be a decoy account's name.
func validWinlogSam(s string) bool {
	if s == "" || len(s) > maxWinlogSam || !utf8.ValidString(s) || reportText(s, maxWinlogSam) != s {
		return false
	}
	return !strings.ContainsAny(s, "\\@<>&\"'")
}

// winlogFold appends s to dst with the ASCII letters A to Z in lower case.
// Nothing else is folded: account names compare without regard to case,
// and a fold that depends on a locale or on Unicode tables (U+017F, the
// Kelvin sign) would let a different name match.
func winlogFold(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst = append(dst, c)
	}
	return dst
}

// winlogBareName is name without one leading "DOMAIN\" and one trailing
// "@realm".
func winlogBareName(name string) string {
	if i := strings.IndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	if i := strings.LastIndexByte(name, '@'); i >= 0 {
		name = name[:i]
	}
	return name
}

// lookup returns the decoy name names, if any.
func (m *winlogMatcher) lookup(name string) (winlogAccount, bool) {
	bare := winlogBareName(name)
	if bare == "" || len(bare) > maxWinlogSam {
		return winlogAccount{}, false
	}
	var buf [maxWinlogSam]byte
	a, ok := m.byName[string(winlogFold(buf[:0], bare))]
	return a, ok
}

// lookupBytes is lookup over bytes, allocating nothing.
func (m *winlogMatcher) lookupBytes(name []byte) bool {
	if i := bytes.IndexByte(name, '\\'); i >= 0 {
		name = name[i+1:]
	}
	if i := bytes.LastIndexByte(name, '@'); i >= 0 {
		name = name[:i]
	}
	if len(name) == 0 || len(name) > maxWinlogSam {
		return false
	}
	var buf [maxWinlogSam]byte
	for i, c := range name {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	_, ok := m.byName[string(buf[:len(name)])]
	return ok
}

// mentions says whether the event in raw (cleaned by xmlSafe) may name a
// decoy: whether some text between tags, cut as parseWinlogEvent cuts a
// value, is a decoy's name. It reads raw once and allocates nothing, so
// the events of every other account, most of what a domain controller
// logs, are dropped without being parsed. Where it cannot read text as
// the parser would (a reference such as &amp;, a carriage return, a
// comment, a CDATA section, a declaration) it answers true, and the
// parser decides.
func (m *winlogMatcher) mentions(raw []byte) bool {
	if hasMarkupDeclaration(raw) {
		return true
	}
	for i := 0; i < len(raw); {
		if raw[i] == '<' {
			// Skip the tag; a quoted attribute value may hold '>'.
			var quote byte
			j := i + 1
			for ; j < len(raw); j++ {
				c := raw[j]
				switch {
				case quote != 0:
					if c == quote {
						quote = 0
					}
				case c == '"' || c == '\'':
					quote = c
				case c == '>':
					goto end
				}
			}
		end:
			i = j + 1
			continue
		}
		lt := bytes.IndexByte(raw[i:], '<')
		if lt < 0 {
			lt = len(raw)
		} else {
			lt += i
		}
		seg := raw[i:lt]
		i = lt
		if bytes.IndexByte(seg, '&') >= 0 || bytes.IndexByte(seg, '\r') >= 0 {
			return true
		}
		if m.lookupBytes(seg[:cutLen(seg, maxWinlogField)]) {
			return true
		}
	}
	return false
}

// cutLen is the length appendCut keeps of b, alone, in n bytes.
func cutLen(b []byte, n int) int {
	if len(b) <= n {
		return len(b)
	}
	for n > 0 && !utf8.RuneStart(b[n]) {
		n--
	}
	return n
}

// hasMarkupDeclaration says whether raw holds "<!" or "<?": a comment, a
// CDATA section, a DOCTYPE or a processing instruction, none of which a
// rendered event holds.
func hasMarkupDeclaration(raw []byte) bool {
	for i := 0; i+1 < len(raw); i++ {
		if raw[i] == '<' && (raw[i+1] == '!' || raw[i+1] == '?') {
			return true
		}
	}
	return false
}

// winlogNamedField is the field of an event that names the decoy: the
// service for a service ticket, the account otherwise (for 4776, the
// account whose NTLM credentials a domain controller validated: an NTLM
// logon to a member server leaves only that event on the controller). ok is false for an
// event the sensor does not read.
func winlogNamedField(ev *winlogEvent) (string, bool) {
	switch ev.EventID {
	case 4769:
		return ev.Data.ServiceName, true
	case 4768, 4771, 4625, 4624, 4776:
		return ev.Data.TargetUserName, true
	}
	return "", false
}

// trigger is the report of ev, when ev names a decoy.
func (m *winlogMatcher) trigger(ev *winlogEvent) (Trigger, bool) {
	named, ok := winlogNamedField(ev)
	if !ok {
		return Trigger{}, false
	}
	acct, ok := m.lookup(named)
	if !ok {
		return Trigger{}, false
	}
	event, severity := winlogClassify(ev)
	d := ev.Data
	detail := map[string]interface{}{
		"event":            event,
		"event_id":         ev.EventID,
		"record_id":        ev.RecordID,
		"account":          reportName(acct.Sam),
		"account_as_typed": reportName(named),
	}
	if c := reportText(ev.Computer, maxWinlogField); c != "" {
		detail["computer"] = c
	}
	if ip, ok := winlogSourceIP(d.IpAddress); ok {
		detail["source_ip"] = ip
	}
	if p, err := strconv.ParseUint(strings.TrimSpace(d.IpPort), 10, 16); err == nil {
		detail["source_port"] = int(p)
	}
	if ev.EventID == 4769 && winlogPresent(d.TargetUserName) {
		detail["requester"] = reportName(d.TargetUserName)
	}
	if ev.EventID == 4776 && winlogPresent(d.Workstation) {
		detail["workstation"] = reportName(d.Workstation)
	}
	if ev.EventID == 4625 || ev.EventID == 4624 {
		if winlogPresent(d.WorkstationName) {
			detail["workstation"] = reportName(d.WorkstationName)
		}
		if lt, err := strconv.ParseUint(strings.TrimSpace(d.LogonType), 10, 16); err == nil {
			detail["logon_type"] = int(lt)
		}
	}
	if winlogPresent(d.TicketEncryptionType) {
		detail["etype"] = reportText(d.TicketEncryptionType, maxWinlogCode)
		if e, ok := parseWinlogCode(d.TicketEncryptionType); ok {
			detail["weak_etype"] = e == 0x1 || e == 0x3 || e == 0x17 || e == 0x18
		}
	}
	if ev.EventID == 4768 || ev.EventID == 4771 {
		if p, ok := parseWinlogCode(d.PreAuthType); ok && p <= 0xffff {
			detail["pre_auth_type"] = int(p)
		}
	}
	if winlogFailure(d.Status) {
		detail["failure_code"] = reportText(d.Status, maxWinlogCode)
	}
	if ev.EventID == 4625 && winlogFailure(d.SubStatus) {
		detail["failure_sub_code"] = reportText(d.SubStatus, maxWinlogCode)
	}
	return Trigger{
		Sensor:   "winlog",
		TokenID:  acct.TokenID,
		Severity: severity,
		Detail:   detail,
		SeenAt:   ev.Time,
		EventID:  winlogEventID(ev),
	}, true
}

// winlogClassify names the event and its severity (never above high: an
// agent's report is at most high).
func winlogClassify(ev *winlogEvent) (event, severity string) {
	switch ev.EventID {
	case 4768:
		status, ok := parseWinlogCode(ev.Data.Status)
		if !ok || status != 0 {
			return "tgt_request_failed", "medium"
		}
		if p, ok := parseWinlogCode(ev.Data.PreAuthType); ok && p == 0 {
			return "asrep_roast", "high"
		}
		return "tgt_requested", "high"
	case 4769:
		return "service_ticket_requested", "high"
	case 4771:
		return "preauth_failed", "medium"
	case 4625:
		return "logon_failed", "medium"
	case 4776:
		if status, ok := parseWinlogCode(ev.Data.Status); ok && status == 0 {
			return "ntlm_validation_succeeded", "high"
		}
		return "ntlm_validation_failed", "medium"
	default: // 4624
		return "logon_succeeded", "high"
	}
}

// parseWinlogCode reads a code as the log writes it: decimal ("0", "2")
// or hexadecimal with 0x ("0x0", "0x12", "0xC000006A"), at most 32 bits.
func parseWinlogCode(s string) (uint64, bool) {
	s = strings.TrimSpace(s)
	base := 10
	if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		s, base = s[2:], 16
	}
	n, err := strconv.ParseUint(s, base, 32)
	return n, err == nil
}

// winlogPresent says whether a field holds a value: the log writes "-"
// for none.
func winlogPresent(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && s != "-"
}

// winlogFailure says whether a status field holds a failure: a value that
// is not a code of 0.
func winlogFailure(s string) bool {
	if !winlogPresent(s) {
		return false
	}
	n, ok := parseWinlogCode(s)
	return !ok || n != 0
}

// winlogSourceIP is the client address of an IpAddress field: an IP
// literal, an IPv4 address mapped in IPv6 (::ffff:192.0.2.1, in either
// case) given as IPv4, no zone. "-", "" and anything else are no address:
// the key is left out, never "-".
func winlogSourceIP(s string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	return addr.Unmap().WithZone("").String(), true
}

// winlogEventID is a report's event id: the same for every report of one
// record of one domain controller, so a report sent again after a crash is
// a duplicate at the API. The time is part of it because a rebuilt
// controller, or a recreated log, numbers its records from the start
// again. sha-256 of computer|record_id|event_id|SystemTime (as logged),
// the first 32 hex characters.
func winlogEventID(ev *winlogEvent) string {
	sum := sha256.Sum256([]byte(ev.Computer + "|" + strconv.FormatUint(ev.RecordID, 10) + "|" + strconv.Itoa(ev.EventID) + "|" + ev.SystemTime))
	return hex.EncodeToString(sum[:])[:32]
}
