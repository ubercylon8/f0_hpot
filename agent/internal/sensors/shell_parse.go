// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"path"
	"sort"
	"strconv"
	"strings"
)

// Reading a command line as bash reads it, as far as the shell goes: lists
// split at ;, &, && and ||; pipelines at |; words with their quotes,
// backslashes, ~, $VARIABLES and globs; redirects. Nothing read is run:
// $(...) and `...` become an empty string, a glob is matched against the
// tree in memory, and a redirect names a stream, never a file.

// shellListItem is one command of a list and the operator before it: "",
// ";", "&", "&&" or "||".
type shellListItem struct {
	text, op string
}

// shellScan walks a command line as bash's lexer does: which bytes are
// inside quotes, $(...), `...`, ( ) and { } groups. at is called for each
// byte outside all of them, with its index; it answers how many bytes it
// took (0 for one) and whether to stop.
func shellScan(line string, at func(i int) (skip int, stop bool)) {
	var quote byte
	depth, braces := 0, 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			}
			continue
		case quote == '"':
			if c == '\\' {
				i++
			} else if c == '"' {
				quote = 0
			}
			continue
		case quote == '`':
			if c == '\\' {
				i++
			} else if c == '`' {
				quote = 0
			}
			continue
		}
		switch c {
		case '\\':
			i++
			continue
		case '\'', '"', '`':
			quote = c
			continue
		case '(':
			depth++
			continue
		case ')':
			if depth > 0 {
				depth--
				continue
			}
		case '{':
			if depth == 0 && shellWordStart(line, i) && (i+1 == len(line) || line[i+1] == ' ' || line[i+1] == '\t') {
				braces++
				continue
			}
		case '}':
			if depth == 0 && braces > 0 && shellWordStart(line, i) {
				braces--
				continue
			}
		}
		if depth > 0 || braces > 0 {
			continue
		}
		skip, stop := at(i)
		if stop {
			return
		}
		i += skip
	}
}

// shellWordStart reports whether line[i] begins a word: at the start, or
// after a blank or an operator.
func shellWordStart(line string, i int) bool {
	return i == 0 || strings.IndexByte(" \t\n;&|(", line[i-1]) >= 0
}

// splitCommandList splits a line into the commands of its lists: at ';',
// '&', '&&', '||' and newlines outside quotes and groups. Each command is
// trimmed, empty ones dropped, and at most shellMaxPerLine kept.
func splitCommandList(line string) []shellListItem {
	return splitCommandListMax(line, shellMaxPerLine)
}

// splitCommandListMax is splitCommandList keeping at most most.
func splitCommandListMax(line string, most int) []shellListItem {
	var out []shellListItem
	start, op := 0, ""
	add := func(end int, next string) {
		if c := strings.TrimSpace(line[start:end]); c != "" {
			out = append(out, shellListItem{text: c, op: op})
		}
		op = next
	}
	shellScan(line, func(i int) (int, bool) {
		if len(out) >= most {
			return 0, true
		}
		c := line[i]
		switch {
		case c == ';' || c == '\n':
			add(i, ";")
			start = i + 1
		case (c == '&' || c == '|') && i+1 < len(line) && line[i+1] == c:
			add(i, string([]byte{c, c}))
			start = i + 2
			return 1, false
		case c == '&' && (i+1 == len(line) || line[i+1] != '>') && (i == 0 || line[i-1] != '>' && line[i-1] != '<' && line[i-1] != '|'):
			add(i, "&")
			start = i + 1
		}
		return 0, false
	})
	if len(out) < most && start < len(line) {
		add(len(line), "")
	}
	return out
}

// splitCommands is splitCommandList's commands without their operators.
func splitCommands(line string) []string {
	var out []string
	for _, item := range splitCommandList(line) {
		out = append(out, item.text)
	}
	return out
}

// shellStage is one command of a pipeline, and whether its standard error
// goes into the pipe too (|&).
type shellStage struct {
	text      string
	errToPipe bool
}

// splitPipeline splits a command at '|' and '|&' outside quotes and groups.
func splitPipeline(cmd string) []shellStage {
	var out []shellStage
	start := 0
	shellScan(cmd, func(i int) (int, bool) {
		if cmd[i] != '|' || i > 0 && cmd[i-1] == '>' {
			return 0, false
		}
		both := i+1 < len(cmd) && cmd[i+1] == '&'
		out = append(out, shellStage{text: strings.TrimSpace(cmd[start:i])})
		if both {
			out[len(out)-1].errToPipe = true
			start = i + 2
			return 1, false
		}
		start = i + 1
		return 0, false
	})
	return append(out, shellStage{text: strings.TrimSpace(cmd[start:])})
}

// shellRedir is one redirect: fd ("<" 0, ">" 1, "2>" 2, "&>" both as -1)
// sent to target, or to the stream dup.
type shellRedir struct {
	fd     int
	op     string // "<", ">", ">>", "<<<", "dup"
	target string
	dup    int
}

// shellSimple is a simple command as read: its assignments, its words, its
// redirects in order.
type shellSimple struct {
	assigns []string
	argv    []string
	redirs  []shellRedir
	err     string // why an expansion failed: the command must not run
	// substituted is set when a command substitution ran.
	substituted bool
}

// shellMaxWords bounds the words of one command, expansions included.
const shellMaxWords = 256

// parseSimple reads a simple command with e's variables. A word that begins
// with an unquoted NAME= before any other word is an assignment.
func (e *shellEnv) parseSimple(cmd string) shellSimple {
	return e.parse(cmd, true, true)
}

// parse reads a simple command; glob says whether to match patterns
// against the tree, subst whether to run command substitutions (only
// when the command is about to run: otherwise they are empty).
func (e *shellEnv) parse(cmd string, glob, subst bool) shellSimple {
	var sc shellSimple
	r := shellWordReader{e: e, s: cmd, glob: glob, subst: subst}
	for len(sc.argv)+len(sc.assigns) < shellMaxWords {
		r.skipBlanks()
		if r.i >= len(r.s) {
			break
		}
		if redir, ok := r.redirect(); ok {
			sc.redirs = append(sc.redirs, redir)
			continue
		}
		if r.s[r.i] == '#' {
			break
		}
		words, assign, end := r.word(len(sc.argv) == 0)
		if assign && len(sc.argv) == 0 && len(words) == 1 {
			sc.assigns = append(sc.assigns, words[0])
		} else {
			sc.argv = append(sc.argv, words...)
		}
		if end {
			break
		}
	}
	if len(sc.argv) > shellMaxWords {
		sc.argv = sc.argv[:shellMaxWords]
	}
	sc.err, sc.substituted = r.err, r.substituted
	return sc
}

// shellArgv is the words of cmd, read with only home known (the
// variables of a session with none set) and its patterns left as typed.
func shellArgv(cmd, home string) []string {
	e := &shellEnv{Home: home, User: path.Base(home), Cwd: home}
	return e.parse(cmd, false, false).argv
}

// shellWordReader reads the words of one simple command.
type shellWordReader struct {
	e     *shellEnv
	s     string
	i     int
	glob  bool   // match patterns against the tree
	subst bool   // run command substitutions
	err   string // the first expansion that failed
	// substituted is set when a command substitution ran.
	substituted bool
}

func (r *shellWordReader) skipBlanks() {
	for r.i < len(r.s) && (r.s[r.i] == ' ' || r.s[r.i] == '\t' || r.s[r.i] == '\n' || r.s[r.i] == '\r') {
		r.i++
	}
}

// redirect reads a redirect at the reader's place, if there is one: an
// optional descriptor number, the operator, and its target word.
func (r *shellWordReader) redirect() (shellRedir, bool) {
	j := r.i
	for j < len(r.s) && r.s[j] >= '0' && r.s[j] <= '9' {
		j++
	}
	fd := -2
	if j > r.i {
		if j-r.i > 2 {
			return shellRedir{}, false
		}
		fd = int(r.s[r.i] - '0')
		if j-r.i == 2 {
			fd = fd*10 + int(r.s[r.i+1]-'0')
		}
	}
	rest := r.s[j:]
	var red shellRedir
	switch {
	case fd == -2 && (strings.HasPrefix(rest, "&>>") || strings.HasPrefix(rest, "&>")):
		red.fd, red.op = -1, ">"
		if strings.HasPrefix(rest, "&>>") {
			red.op = ">>"
			j++
		}
		j += 2
	case strings.HasPrefix(rest, "<<<"):
		red.fd, red.op = 0, "<<<"
		j += 3
	case strings.HasPrefix(rest, "<<"):
		// A here-document: its body was read after the line
		// (readHeredocs); the target is its delimiter, unquoted.
		red.fd, red.op = 0, "<<"
		if fd >= 0 {
			red.fd = fd
		}
		j += 2
		if j < len(r.s) && r.s[j] == '-' {
			j++
		}
		r.i = j
		r.skipBlanks()
		k := r.i
		for k < len(r.s) && strings.IndexByte(" \t;&|<>()", r.s[k]) < 0 {
			k++
		}
		red.target = strings.NewReplacer("'", "", `"`, "", `\`, "").Replace(r.s[r.i:k])
		r.i = k
		return red, true
	case strings.HasPrefix(rest, ">>"):
		red.fd, red.op = 1, ">>"
		j += 2
	case strings.HasPrefix(rest, ">&"), strings.HasPrefix(rest, "<&"):
		red.fd, red.op = 1, "dup"
		if rest[0] == '<' {
			red.fd = 0
		}
		j += 2
	case strings.HasPrefix(rest, ">|"):
		red.fd, red.op = 1, ">"
		j += 2
	case strings.HasPrefix(rest, ">"):
		red.fd, red.op = 1, ">"
		j++
	case strings.HasPrefix(rest, "<>"):
		red.fd, red.op = 0, "<"
		j += 2
	case strings.HasPrefix(rest, "<"):
		red.fd, red.op = 0, "<"
		j++
	default:
		return shellRedir{}, false
	}
	if fd >= 0 {
		red.fd = fd
	}
	r.i = j
	r.skipBlanks()
	words, _, _ := r.word(false)
	if len(words) > 0 {
		red.target = words[0]
	}
	if red.op == "dup" {
		switch {
		case red.target == "-":
			red.op = "close"
		case len(red.target) == 1 && red.target[0] >= '0' && red.target[0] <= '9':
			red.dup = int(red.target[0] - '0')
		case red.fd == 1 && fd < 0:
			// >&word is &>word.
			red.fd, red.op = -1, ">"
		default:
			red.op = "bad"
		}
	}
	return red, true
}

// word reads one word at the reader's place and answers the words it
// expands to (none, one, or more when an unquoted expansion splits),
// whether it is an assignment (NAME= unquoted at its start, when first is
// set), and whether reading must stop (an operator ends the command).
func (r *shellWordReader) word(first bool) (words []string, assign, end bool) {
	var cur []byte
	have, glob, quoted, tilde := false, false, false, false
	flush := func() {
		if have {
			w := string(cur)
			if tilde && !quoted && (w == "~" || strings.HasPrefix(w, "~/")) {
				w = r.e.Home + w[1:]
			}
			if glob && !assign && r.glob {
				if matches := r.e.glob(w); len(matches) > 0 {
					words = append(words, matches...)
					cur, have, glob = cur[:0], false, false
					return
				}
			}
			words = append(words, w)
		}
		cur, have, glob = cur[:0], false, false
	}
	expand := func(v string, inQuotes bool) {
		if inQuotes || assign {
			cur = append(cur, v...)
			have = true
			return
		}
		if v == "" {
			return
		}
		if shellBlank(v[0]) {
			flush()
		}
		for i, f := range strings.Fields(v) {
			if i > 0 {
				flush()
			}
			cur = append(cur, f...)
			have = true
		}
		if shellBlank(v[len(v)-1]) {
			flush()
		}
	}
	s := r.s
	for r.i < len(s) {
		c := s[r.i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			flush()
			return words, assign, false
		case c == ';' || c == '|' || c == '&' || c == '(' || c == ')':
			flush()
			return words, assign, true
		case c == '<' || c == '>':
			flush()
			return words, assign, false
		case c == '\'':
			quoted, have = true, true
			r.i++
			for r.i < len(s) && s[r.i] != '\'' {
				cur = append(cur, s[r.i])
				r.i++
			}
			r.i++
		case c == '"':
			quoted, have = true, true
			r.i++
			for r.i < len(s) && s[r.i] != '"' {
				d := s[r.i]
				switch {
				case d == '\\' && r.i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[r.i+1]) >= 0:
					cur = append(cur, s[r.i+1])
					r.i += 2
				case d == '$':
					expand(r.dollar(), true)
				case d == '`':
					expand(r.backtick(), true)
				default:
					cur = append(cur, d)
					r.i++
				}
			}
			r.i++
		case c == '\\':
			quoted, have = true, true
			if r.i+1 < len(s) {
				cur = append(cur, s[r.i+1])
				r.i += 2
			} else {
				cur = append(cur, c)
				r.i++
			}
		case c == '$':
			expand(r.dollar(), false)
		case c == '`':
			expand(r.backtick(), false)
		default:
			if !have && c == '~' {
				tilde = true
			}
			if c == '*' || c == '?' || c == '[' {
				glob = true
			}
			if c == '=' && first && !assign && !quoted && have && shellName(string(cur)) {
				assign = true
			}
			cur = append(cur, c)
			have = true
			r.i++
		}
	}
	flush()
	return words, assign, false
}

func shellBlank(c byte) bool { return c == ' ' || c == '\t' || c == '\n' }

// shellName reports whether s is a variable name.
func shellName(s string) bool {
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// dollar reads an expansion at '$' and answers its value. $((...)) is
// worked out (arith); $(...) is what its command prints (substitute).
func (r *shellWordReader) dollar() string {
	s := r.s
	r.i++ // '$'
	if r.i >= len(s) {
		return "$"
	}
	c := s[r.i]
	switch {
	case c == '(':
		open, depth := r.i, 0
		for ; r.i < len(s); r.i++ {
			switch s[r.i] {
			case '(':
				depth++
			case ')':
				depth--
			case '\'':
				if k := strings.IndexByte(s[r.i+1:], '\''); k >= 0 {
					r.i += k + 1
				}
			}
			if depth == 0 {
				break
			}
		}
		inner := s[open+1 : min(r.i, len(s))]
		r.i = min(r.i+1, len(s))
		if len(inner) >= 2 && inner[0] == '(' && inner[len(inner)-1] == ')' && shellBalanced(inner[1:len(inner)-1]) {
			return r.arith(inner[1 : len(inner)-1])
		}
		if !r.subst {
			return ""
		}
		r.substituted = true
		return r.e.substitute(inner)
	case c == '{':
		end := strings.IndexByte(s[r.i:], '}')
		if end < 0 {
			r.i = len(s)
			return ""
		}
		inner := s[r.i+1 : r.i+end]
		r.i += end + 1
		name := inner
		if k := strings.IndexAny(inner, ":-=+?#%/^,["); k > 0 {
			name = inner[:k]
		}
		v, _ := r.e.lookupVar(name)
		return v
	case c == '?' || c == '$' || c == '#' || c == '!' || c == '@' || c == '*' || c == '-' || c >= '0' && c <= '9':
		r.i++
		v, _ := r.e.lookupVar(string(c))
		return v
	case c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		j := r.i
		for j < len(s) && (s[j] == '_' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9') {
			j++
		}
		name := s[r.i:j]
		r.i = j
		v, _ := r.e.lookupVar(name)
		return v
	}
	return "$"
}

// backtick reads a `...` command substitution and answers what its
// command prints (substitute). Inside it \`, \\ and \$ stand for the
// character.
func (r *shellWordReader) backtick() string {
	r.i++
	var inner []byte
	for r.i < len(r.s) && r.s[r.i] != '`' {
		if r.s[r.i] == '\\' && r.i+1 < len(r.s) && strings.IndexByte("`\\$", r.s[r.i+1]) >= 0 {
			r.i++
		}
		inner = append(inner, r.s[r.i])
		r.i++
	}
	r.i++
	if !r.subst {
		return ""
	}
	r.substituted = true
	return r.e.substitute(string(inner))
}

// arith is $((expr)): its value, or empty and the reader's error when it
// fails (the command then does not run). An expression past
// shellMaxArith bytes is not worked out: it is empty.
func (r *shellWordReader) arith(expr string) string {
	if !r.subst || len(expr) > shellMaxArith {
		return ""
	}
	v, err := r.e.arith(expr)
	if err != "" {
		if r.err == "" {
			r.err = err
		}
		return ""
	}
	return strconv.FormatInt(v, 10)
}

// shellBalanced reports whether s's parentheses pair up.
func shellBalanced(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

// glob answers the names pattern matches in the tree, sorted as ls sorts
// them; none when it matches nothing (the word then stays as typed).
// Only the last part of the path may hold a pattern.
func (e *shellEnv) glob(pattern string) []string {
	dir, base := path.Split(pattern)
	if strings.ContainsAny(dir, "*?[") || base == "" {
		return nil
	}
	if _, err := path.Match(base, ""); err != nil {
		return nil
	}
	lookIn := dir
	if lookIn == "" {
		lookIn = "."
	}
	entries, isDir, allowed := e.dir(e.resolve(lookIn))
	if !isDir || !allowed {
		return nil
	}
	if strings.HasPrefix(base, ".") {
		entries = append(e.dotNodes(e.resolve(lookIn)), entries...)
	}
	var out []string
	for _, n := range entries {
		if n.name == "." || n.name == ".." {
			continue
		}
		if ok, _ := path.Match(base, n.name); ok {
			out = append(out, dir+n.name)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return shellCollate(out[i], out[j]) })
	return out
}

// shellGroup splits a command that is a ( ... ) or { ...; } group into its
// body and what follows the group (its redirects), and reports whether it
// is one and whether it is a subshell.
func shellGroup(cmd string) (body, tail string, subshell, ok bool) {
	if cmd == "" || cmd[0] != '(' && !(cmd[0] == '{' && len(cmd) > 1 && (cmd[1] == ' ' || cmd[1] == '\t')) {
		return "", "", false, false
	}
	open, closing := cmd[0], byte(')')
	if open == '{' {
		closing = '}'
	}
	depth := 0
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case quote != 0:
			if c == '\\' && quote != '\'' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == open && (open == '(' || shellWordStart(cmd, i)):
			depth++
		case c == closing && (open == '(' || shellWordStart(cmd, i)):
			depth--
			if depth == 0 {
				return cmd[1:i], cmd[i+1:], open == '(', true
			}
		}
	}
	return cmd[1:], "", open == '(', true
}
