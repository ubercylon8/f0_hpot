// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"path"
	"sort"
	"strings"
)

// completions are the words Tab may complete word to, sorted: in a
// command's place the commands the shell answers, its builtins and its
// aliases; elsewhere, or for a word with a "/", the names in the virtual
// tree, relative to the working directory, a directory's with "/". Names
// starting with "." only for a word that does. Nothing is looked up on
// the host.
func (e *shellEnv) completions(word string, command bool) []string {
	seen := map[string]bool{}
	var out []string
	add := func(c string) {
		if !seen[c] && len(out) < shellCompleteMax {
			seen[c] = true
			out = append(out, c)
		}
	}
	if command && !strings.Contains(word, "/") {
		for name := range shellCommandTable {
			if strings.HasPrefix(name, word) {
				add(name)
			}
		}
		for name := range shellBuiltin {
			if strings.HasPrefix(name, word) {
				add(name)
			}
		}
		for name := range e.aliases {
			if strings.HasPrefix(name, word) {
				add(name)
			}
		}
		sort.Strings(out)
		return out
	}
	dirPart, base := path.Split(word)
	lookup := dirPart
	switch {
	case lookup == "":
		lookup = "."
	case lookup == "~/" || strings.HasPrefix(lookup, "~/"):
		lookup = e.Home + "/" + lookup[2:]
	}
	abs := e.resolve(lookup)
	entries, isDir, allowed := e.dir(abs)
	if !isDir || !allowed {
		return nil
	}
	if strings.HasPrefix(base, ".") {
		entries = append(e.dotNodes(abs), entries...)
	}
	for _, n := range entries {
		if n.name == "." || n.name == ".." || !strings.HasPrefix(n.name, base) || strings.HasPrefix(n.name, ".") && !strings.HasPrefix(base, ".") {
			continue
		}
		c := dirPart + n.name
		switch {
		case strings.HasPrefix(n.mode, "d"):
			c += "/"
		case strings.HasPrefix(n.mode, "l"):
			if _, linkDir, _ := e.dir(e.resolve(path.Join(abs, n.name))); linkDir {
				c += "/"
			}
		}
		add(c)
	}
	sort.Strings(out)
	return out
}
