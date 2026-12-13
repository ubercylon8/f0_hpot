// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package spool

import (
	"bytes"
	"encoding/json"
	"sync"
	"unicode/utf16"
)

const (
	// MaxHeldEntries bounds the events whose captured values are held in
	// memory: one per spooled trigger at most.
	MaxHeldEntries = MaxFiles
	// MaxHeldBytes bounds the held values' total size (event ids, field
	// names and values).
	MaxHeldBytes = 4 << 20

	capturedKey = "captured"
)

// heldValues are the captured credentials (sensors.CapturedFields) of the
// triggers waiting to be sent, by event id and field name. They never
// reach the disk: the spool file says only each value's name and length.
// A value is sent with its event, again on every retry, and forgotten when
// the event is done or dropped. A process that exits loses them; the event
// is then sent with its entries marked lost.
type heldValues struct {
	mu         sync.Mutex
	byID       map[string]map[string]string
	bytes      int
	maxEntries int
	maxBytes   int
}

func newHeldValues(entries, bytes int) *heldValues {
	return &heldValues{byID: map[string]map[string]string{}, maxEntries: entries, maxBytes: bytes}
}

func heldSize(id string, values map[string]string) int {
	n := len(id)
	for k, v := range values {
		n += len(k) + len(v)
	}
	return n
}

// hold keeps a copy of values under id, replacing what id held. It reports
// false, and keeps nothing new, when that would pass either bound.
func (h *heldValues) hold(id string, values map[string]string) bool {
	size := heldSize(id, values)
	h.mu.Lock()
	defer h.mu.Unlock()
	entries, was := len(h.byID), 0
	if old, ok := h.byID[id]; ok {
		was = heldSize(id, old)
	} else {
		entries++
	}
	if entries > h.maxEntries || h.bytes-was+size > h.maxBytes {
		return false
	}
	cp := make(map[string]string, len(values))
	for k, v := range values {
		cp[k] = v
	}
	h.byID[id] = cp
	h.bytes += size - was
	return true
}

// take returns a copy of the values held for id. They stay held: a send
// that fails is retried with them, and only forget lets them go.
func (h *heldValues) take(id string) (map[string]string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	values, ok := h.byID[id]
	if !ok {
		return nil, false
	}
	cp := make(map[string]string, len(values))
	for k, v := range values {
		cp[k] = v
	}
	return cp, true
}

// forget drops what id held, if anything.
func (h *heldValues) forget(id string) {
	if id == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if old, ok := h.byID[id]; ok {
		h.bytes -= heldSize(id, old)
		delete(h.byID, id)
	}
}

// capturedLength is a value's length as the API counts it: UTF-16 code
// units (JavaScript's text.length), so a non-ASCII password reads the same
// on both sides.
func capturedLength(v string) int { return len(utf16.Encode([]rune(v))) }

// capturedText is a field's value as the API's vault stores it: a string as
// it is, null as the empty string, anything else as its JSON text.
func capturedText(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(raw)
}

// strip returns a copy of event with each of fields removed from its
// `detail` (a JSON object), the values removed, and `captured` set to one
// {name, length} entry per field removed. An event with none of the fields
// there comes back as it is, with nil values.
func strip(event map[string]interface{}, fields []string) (map[string]interface{}, map[string]string) {
	detail, ok := event["detail"].(map[string]interface{})
	if !ok {
		return event, nil
	}
	var values map[string]string
	var entries []interface{}
	var rest map[string]interface{}
	for _, name := range fields {
		v, has := detail[name]
		if !has {
			continue
		}
		if rest == nil {
			rest = make(map[string]interface{}, len(detail))
			for k, dv := range detail {
				rest[k] = dv
			}
			values = map[string]string{}
		}
		if _, seen := values[name]; seen {
			continue
		}
		delete(rest, name)
		text := capturedText(v)
		values[name] = text
		entries = append(entries, map[string]interface{}{"name": name, "length": capturedLength(text)})
	}
	if rest == nil {
		return event, nil
	}
	out := make(map[string]interface{}, len(event)+1)
	for k, v := range event {
		out[k] = v
	}
	out["detail"] = rest
	out[capturedKey] = entries
	return out, values
}

// markLost sets `lost: true` on every entry of a stripped event's
// `captured`: its values are not held.
func markLost(event map[string]interface{}) {
	entries, _ := event[capturedKey].([]interface{})
	for _, e := range entries {
		if m, ok := e.(map[string]interface{}); ok {
			m["lost"] = true
		}
	}
}

// eventObject is inc.Event as a JSON object the spool may edit: the map a
// sensor built, or any other event read back through JSON (numbers kept
// exact). ok is false for an event that is not an object.
func eventObject(event interface{}) (map[string]interface{}, bool) {
	if m, ok := event.(map[string]interface{}); ok {
		return m, true
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return nil, false
	}
	return decodeObject(raw)
}

func decodeObject(raw []byte) (map[string]interface{}, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]interface{}
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

// entryLength reads an entry's length as written by strip or read back.
func entryLength(v interface{}) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case float64:
		return int(n), n >= 0 && n == float64(int(n))
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil && i >= 0
	}
	return 0, false
}

// restore is the event as it is sent: the values held for it put back in
// its `detail` and `captured` dropped, so the console is sent what a
// release before held values sent. A listed entry whose value is not held
// stays in `captured` marked `lost: true` (an empty value is put back
// empty: there was nothing to lose). An event without `captured` comes
// back as it is; event itself is never changed.
func restore(event map[string]interface{}, values map[string]string, fields []string) map[string]interface{} {
	list, has := event[capturedKey]
	if !has {
		return event
	}
	out := make(map[string]interface{}, len(event))
	for k, v := range event {
		out[k] = v
	}
	delete(out, capturedKey)
	detail, isObject := event["detail"].(map[string]interface{})
	var rest map[string]interface{}
	if isObject {
		rest = make(map[string]interface{}, len(detail)+len(fields))
		for k, v := range detail {
			rest[k] = v
		}
	}
	listed := make(map[string]bool, len(fields))
	for _, f := range fields {
		listed[f] = true
	}
	var lost []interface{}
	entries, _ := list.([]interface{})
	for _, e := range entries {
		m, ok := e.(map[string]interface{})
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		length, ok := entryLength(m["length"])
		if !ok || !listed[name] {
			continue
		}
		listed[name] = false // one entry per name
		if v, held := values[name]; held && rest != nil {
			rest[name] = v
			continue
		}
		if length == 0 && rest != nil {
			rest[name] = ""
			continue
		}
		lost = append(lost, map[string]interface{}{"name": name, "length": length, "lost": true})
	}
	if rest != nil {
		out["detail"] = rest
	}
	if len(lost) > 0 {
		out[capturedKey] = lost
	}
	return out
}
