// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"encoding/base64"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The tools a session reaches for. The text tools (grep, wc, head, tail,
// awk, cut, sort, uniq, tee, base64) work on what the pipe or the tree
// holds, in memory. The rest are refused as a host with no way out and a
// read-only disk refuses them, after looking nothing up and dialling
// nothing: the network tools fail to connect or to resolve, the write
// tools find the file system read-only, the interpreters and shells run
// nothing, and the package tools cannot take their lock.

func init() {
	for name, f := range map[string]func(*shellEnv, []string, *shellIO) int{
		"grep": (*shellEnv).grep, "egrep": func(e *shellEnv, a []string, x *shellIO) int { return e.grep(append([]string{"-E"}, a...), x) },
		"fgrep": func(e *shellEnv, a []string, x *shellIO) int { return e.grep(append([]string{"-F"}, a...), x) },
		"wc":    (*shellEnv).wc, "head": (*shellEnv).head, "tail": (*shellEnv).tail, "awk": (*shellEnv).awk, "mawk": (*shellEnv).awk,
		"cut": (*shellEnv).cut, "sort": (*shellEnv).sort, "uniq": (*shellEnv).uniq, "tee": (*shellEnv).tee,
		"base64": (*shellEnv).base64, "xargs": silentBuiltin,
		"wget": (*shellEnv).wget, "curl": (*shellEnv).curl, "nc": (*shellEnv).nc, "ssh": (*shellEnv).ssh, "scp": (*shellEnv).scp,
		"python3": (*shellEnv).python, "perl": (*shellEnv).perl, "sh": (*shellEnv).sh, "dash": (*shellEnv).sh, "bash": (*shellEnv).sh,
		"chmod": func(e *shellEnv, a []string, x *shellIO) int { return e.chmod("chmod", "permissions", a, x) },
		"chown": func(e *shellEnv, a []string, x *shellIO) int { return e.chmod("chown", "ownership", a, x) },
		"rm":    (*shellEnv).rm, "mkdir": (*shellEnv).mkdir, "touch": (*shellEnv).touch, "mv": (*shellEnv).mv, "cp": (*shellEnv).cp,
		"apt":     func(e *shellEnv, a []string, x *shellIO) int { return e.apt("apt", a, x) },
		"apt-get": func(e *shellEnv, a []string, x *shellIO) int { return e.apt("apt-get", a, x) },
		"dpkg":    (*shellEnv).dpkg, "crontab": (*shellEnv).crontab,
		"passwd": (*shellEnv).passwd, "su": (*shellEnv).su, "chpasswd": (*shellEnv).chpasswd,
	} {
		shellCommandTable[name] = f
	}
}

// --- text tools ---

// shellInput is one input of a text tool: a file's name ("" for the
// standard input) and its content.
type shellInput struct {
	name string
	data []byte
}

// inputs answers the inputs a text tool reads: its files, or its standard
// input (empty when nothing is piped). A file it cannot read is said on
// standard error as tool says it, and makes the status 1 or, for grep, 2.
func (e *shellEnv) inputs(tool string, files []string, x *shellIO) ([]shellInput, bool) {
	if len(files) == 0 {
		return []shellInput{{"", x.stdin}}, true
	}
	var out []shellInput
	ok := true
	for _, f := range files {
		if f == "-" {
			out = append(out, shellInput{"", x.stdin})
			continue
		}
		p := e.resolve(f)
		if _, isDir, _ := e.dir(p); isDir {
			fmt.Fprintf(x.err, "%s: %s: Is a directory\n", tool, f)
			ok = false
			continue
		}
		data, decoy, isDecoy, found, denied := e.file(p)
		switch {
		case denied:
			fmt.Fprintf(x.err, "%s: %s: Permission denied\n", tool, f)
			ok = false
		case !found:
			fmt.Fprintf(x.err, "%s: %s: No such file or directory\n", tool, f)
			ok = false
		default:
			out = append(out, shellInput{f, data})
			if isDecoy && !e.hasRead {
				e.read, e.hasRead = decoy, true
			}
		}
	}
	return out, ok
}

// shellLines splits data into its lines, without their newlines.
func shellLines(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// shellOptions splits args into single-letter flags and operands; the
// letters in takes take a value (the rest of the word, or the next word).
func shellOptions(args []string, takes string) (flags map[byte]string, operands []string) {
	flags = map[byte]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return flags, append(operands, args[i+1:]...)
		}
		if len(a) < 2 || a[0] != '-' || strings.HasPrefix(a, "--") {
			if !strings.HasPrefix(a, "--") {
				operands = append(operands, a)
			}
			continue
		}
		for j := 1; j < len(a); j++ {
			c := a[j]
			if strings.IndexByte(takes, c) >= 0 {
				v := a[j+1:]
				if v == "" && i+1 < len(args) {
					i++
					v = args[i]
				}
				flags[c] = v
				break
			}
			flags[c] = ""
		}
	}
	return flags, operands
}

// shellPattern compiles a grep pattern: a basic one as GNU grep reads it
// (\( \| \+ and their like), an extended one, or a fixed string. Interval
// braces are taken literally, so no pattern compiles to more than a few
// instructions a byte.
func shellPattern(p string, extended, fixed, fold, word bool) (*regexp.Regexp, error) {
	var b strings.Builder
	switch {
	case fixed:
		b.WriteString(regexp.QuoteMeta(p))
	default:
		for i := 0; i < len(p); i++ {
			c := p[i]
			if c == '\\' && i+1 < len(p) {
				n := p[i+1]
				i++
				switch {
				case n == '<' || n == '>':
					b.WriteString(`\b`)
				case n == '{' || n == '}':
					b.WriteString(`\` + string(n))
				case !extended && strings.IndexByte("()|+?", n) >= 0:
					b.WriteByte(n)
				default:
					b.WriteByte('\\')
					b.WriteByte(n)
				}
				continue
			}
			switch {
			case c == '{' || c == '}':
				b.WriteString(`\` + string(c))
			case !extended && strings.IndexByte("()|+?", c) >= 0:
				b.WriteString(`\` + string(c))
			case c == '*' && b.Len() == 0:
				b.WriteString(`\*`)
			default:
				b.WriteByte(c)
			}
		}
	}
	expr := b.String()
	if word {
		expr = `\b(?:` + expr + `)\b`
	}
	if fold {
		expr = "(?i)" + expr
	}
	return regexp.Compile(expr)
}

func (e *shellEnv) grep(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "efmABC")
	_, extended := flags['E']
	_, fixed := flags['F']
	_, fold := flags['i']
	_, invert := flags['v']
	_, count := flags['c']
	_, quiet := flags['q']
	_, number := flags['n']
	_, word := flags['w']
	_, quietErrs := flags['s']
	pattern, ok := flags['e']
	if !ok {
		if len(operands) == 0 {
			fmt.Fprint(x.err, "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n")
			return 2
		}
		pattern, operands = operands[0], operands[1:]
	}
	re, err := shellPattern(pattern, extended, fixed, fold, word)
	if err != nil {
		fmt.Fprint(x.err, "grep: Unmatched ( or \\(\n")
		return 2
	}
	errs := x.err
	if quietErrs {
		errs = nopWriter{}
	}
	inputs, readAll := e.inputs("grep", operands, &shellIO{stdin: x.stdin, piped: x.piped, out: x.out, err: errs})
	matched := false
	for _, in := range inputs {
		prefix := ""
		if len(operands) > 1 {
			prefix = in.name + ":"
			if in.name == "" {
				prefix = "(standard input):"
			}
		}
		n := 0
		for i, line := range shellLines(in.data) {
			if re.MatchString(line) == invert {
				continue
			}
			n++
			matched = true
			if quiet {
				return 0
			}
			if !count {
				if number {
					fmt.Fprintf(x.out, "%s%d:%s\n", prefix, i+1, line)
				} else {
					fmt.Fprintf(x.out, "%s%s\n", prefix, line)
				}
			}
		}
		if count {
			fmt.Fprintf(x.out, "%s%d\n", prefix, n)
		}
	}
	switch {
	case !readAll:
		return 2
	case matched:
		return 0
	}
	return 1
}

// nopWriter discards what is written.
type nopWriter struct{}

func (nopWriter) Write(p []byte) (int, error) { return len(p), nil }

func (e *shellEnv) wc(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "")
	_, lines := flags['l']
	_, words := flags['w']
	_, bytes := flags['c']
	_, chars := flags['m']
	if !lines && !words && !bytes && !chars {
		lines, words, bytes = true, true, true
	}
	inputs, ok := e.inputs("wc", operands, x)
	counts := make([][]int, len(inputs))
	total := make([]int, 4)
	stdin, size := false, 0
	for i, in := range inputs {
		c := []int{strings.Count(string(in.data), "\n"), len(strings.Fields(string(in.data))), utf8.RuneCount(in.data), len(in.data)}
		counts[i] = c
		for j := range total {
			total[j] += c[j]
		}
		stdin = stdin || in.name == ""
		size += len(in.data)
	}
	show := []bool{lines, words, chars, bytes}
	shown := 0
	for _, s := range show {
		if s {
			shown++
		}
	}
	width := len(strconv.Itoa(size))
	switch {
	case shown == 1 && len(inputs) == 1:
		width = 1
	case stdin:
		width = 7
	}
	write := func(c []int, name string) {
		var parts []string
		for j, s := range show {
			if s {
				parts = append(parts, fmt.Sprintf("%*d", width, c[j]))
			}
		}
		line := strings.Join(parts, " ")
		if name != "" {
			line += " " + name
		}
		fmt.Fprintln(x.out, line)
	}
	for i, in := range inputs {
		write(counts[i], in.name)
	}
	if len(inputs) > 1 {
		write(total, "total")
	}
	if !ok {
		return 1
	}
	return 0
}

// shellCount reads head's and tail's -n (or -NUM) and answers the count,
// and whether it counts from the start (+N).
func shellCount(args []string) (n int, fromStart bool, operands []string) {
	n = 10
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-n" || a == "-c" || a == "--lines":
			if i+1 < len(args) {
				i++
				n, fromStart = shellAtoi(args[i])
			}
		case strings.HasPrefix(a, "-n") || strings.HasPrefix(a, "--lines="):
			n, fromStart = shellAtoi(strings.TrimPrefix(strings.TrimPrefix(a, "--lines="), "-n"))
		case len(a) > 1 && a[0] == '-' && a[1] >= '0' && a[1] <= '9':
			n, _ = shellAtoi(a[1:])
		case strings.HasPrefix(a, "-") && len(a) > 1:
		default:
			operands = append(operands, a)
		}
	}
	return n, fromStart, operands
}

func shellAtoi(s string) (int, bool) {
	from := strings.HasPrefix(s, "+")
	n, _ := strconv.Atoi(strings.TrimLeft(s, "+-"))
	return min(n, 1<<20), from
}

func (e *shellEnv) head(args []string, x *shellIO) int {
	n, _, operands := shellCount(args)
	inputs, ok := e.inputs("head", operands, x)
	for i, in := range inputs {
		if len(inputs) > 1 {
			if i > 0 {
				fmt.Fprintln(x.out)
			}
			fmt.Fprintf(x.out, "==> %s <==\n", in.name)
		}
		lines := shellLines(in.data)
		for _, l := range lines[:min(n, len(lines))] {
			fmt.Fprintln(x.out, l)
		}
	}
	if !ok {
		return 1
	}
	return 0
}

func (e *shellEnv) tail(args []string, x *shellIO) int {
	n, fromStart, operands := shellCount(args)
	inputs, ok := e.inputs("tail", operands, x)
	for i, in := range inputs {
		if len(inputs) > 1 {
			if i > 0 {
				fmt.Fprintln(x.out)
			}
			fmt.Fprintf(x.out, "==> %s <==\n", in.name)
		}
		lines := shellLines(in.data)
		start := max(0, len(lines)-n)
		if fromStart {
			start = min(len(lines), max(0, n-1))
		}
		for _, l := range lines[start:] {
			fmt.Fprintln(x.out, l)
		}
	}
	if !ok {
		return 1
	}
	return 0
}

// shellAwkProgram matches the programs awk answers: an optional /regex/ or
// NR==N, and print with fields, NF, NR and strings.
var shellAwkProgram = regexp.MustCompile(`^\s*(?:/((?:[^/\\]|\\.)*)/|NR\s*==\s*(\d+))?\s*\{\s*print(\s[^}]*)?;?\s*\}\s*$`)

// awk answers the common one-liners; any other program prints nothing.
func (e *shellEnv) awk(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "Fvf")
	if len(operands) == 0 {
		fmt.Fprint(x.err, "usage: mawk [-F value] [-v var=value] [--] 'program text' [file ...]\n")
		return 2
	}
	program, files := operands[0], operands[1:]
	m := shellAwkProgram.FindStringSubmatch(program)
	if m == nil {
		return 0
	}
	var match *regexp.Regexp
	if m[1] != "" {
		var err error
		if match, err = shellPattern(m[1], true, false, false, false); err != nil {
			return 2
		}
	}
	onlyLine := -1
	if m[2] != "" {
		onlyLine, _ = strconv.Atoi(m[2])
	}
	sep, hasSep := flags['F']
	if sep == `\t` {
		sep = "\t"
	}
	inputs, ok := e.inputs("awk", files, x)
	nr := 0
	for _, in := range inputs {
		for _, line := range shellLines(in.data) {
			nr++
			if match != nil && !match.MatchString(line) || onlyLine >= 0 && nr != onlyLine {
				continue
			}
			var fields []string
			if hasSep && sep != "" && sep != " " {
				fields = strings.Split(line, sep)
			} else {
				fields = strings.Fields(line)
			}
			out, good := shellAwkPrint(m[3], line, fields, nr)
			if !good {
				return 0
			}
			fmt.Fprintln(x.out, out)
		}
	}
	if !ok {
		return 2
	}
	return 0
}

// shellAwkPrint is what print expr writes for a line: commas put a space,
// neighbours join; $N, $NF, NF, NR and "strings" are known.
func shellAwkPrint(expr, line string, fields []string, nr int) (string, bool) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return line, true
	}
	var out strings.Builder
	for i := 0; i < len(expr); {
		c := expr[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == ',':
			out.WriteByte(' ')
			i++
		case c == '"':
			end := strings.IndexByte(expr[i+1:], '"')
			if end < 0 {
				return "", false
			}
			s, _ := shellEscapes(expr[i+1:i+1+end], false)
			out.Write(s)
			i += end + 2
		case strings.HasPrefix(expr[i:], "$NF"):
			if len(fields) > 0 {
				out.WriteString(fields[len(fields)-1])
			}
			i += 3
		case c == '$':
			j := i + 1
			for j < len(expr) && expr[j] >= '0' && expr[j] <= '9' {
				j++
			}
			if j == i+1 {
				return "", false
			}
			n, _ := strconv.Atoi(expr[i+1 : j])
			switch {
			case n == 0:
				out.WriteString(line)
			case n <= len(fields):
				out.WriteString(fields[n-1])
			}
			i = j
		case strings.HasPrefix(expr[i:], "NF"):
			out.WriteString(strconv.Itoa(len(fields)))
			i += 2
		case strings.HasPrefix(expr[i:], "NR"):
			out.WriteString(strconv.Itoa(nr))
			i += 2
		default:
			return "", false
		}
	}
	return out.String(), true
}

// shellRanges reads cut's LIST: N, N-M, N-, -M, separated by commas.
func shellRanges(list string) func(int) bool {
	type span struct{ lo, hi int }
	var spans []span
	for _, part := range strings.Split(list, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, _ := strconv.Atoi(lo)
		b, _ := strconv.Atoi(hi)
		switch {
		case !isRange:
			spans = append(spans, span{a, a})
		case lo == "":
			spans = append(spans, span{1, b})
		case hi == "":
			spans = append(spans, span{a, 1 << 30})
		default:
			spans = append(spans, span{a, b})
		}
	}
	return func(i int) bool {
		for _, s := range spans {
			if i >= s.lo && i <= s.hi {
				return true
			}
		}
		return false
	}
}

func (e *shellEnv) cut(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "dfcb")
	delim, hasDelim := flags['d']
	if !hasDelim || delim == "" {
		delim = "\t"
	}
	list, byField := flags['f']
	if !byField {
		list = flags['c'] + flags['b']
	}
	if list == "" {
		fmt.Fprint(x.err, "cut: you must specify a list of bytes, characters, or fields\nTry 'cut --help' for more information.\n")
		return 1
	}
	in := shellRanges(list)
	inputs, ok := e.inputs("cut", operands, x)
	for _, input := range inputs {
		for _, line := range shellLines(input.data) {
			var kept []string
			if byField {
				if !strings.Contains(line, delim[:1]) {
					fmt.Fprintln(x.out, line)
					continue
				}
				for i, f := range strings.Split(line, delim[:1]) {
					if in(i + 1) {
						kept = append(kept, f)
					}
				}
				fmt.Fprintln(x.out, strings.Join(kept, delim[:1]))
				continue
			}
			var b []byte
			for i := 0; i < len(line); i++ {
				if in(i + 1) {
					b = append(b, line[i])
				}
			}
			fmt.Fprintln(x.out, string(b))
		}
	}
	if !ok {
		return 1
	}
	return 0
}

func (e *shellEnv) sort(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "ktoS")
	_, numeric := flags['n']
	_, reverse := flags['r']
	_, unique := flags['u']
	inputs, ok := e.inputs("sort", operands, x)
	var lines []string
	for _, in := range inputs {
		lines = append(lines, shellLines(in.data)...)
	}
	num := func(s string) float64 {
		s = strings.TrimSpace(s)
		end := 0
		for end < len(s) && (s[end] >= '0' && s[end] <= '9' || s[end] == '.' || end == 0 && s[end] == '-') {
			end++
		}
		v, _ := strconv.ParseFloat(s[:end], 64)
		return v
	}
	less := func(a, b string) bool {
		if numeric {
			if na, nb := num(a), num(b); na != nb {
				return na < nb
			}
		}
		return shellCollate(a, b)
	}
	sort.SliceStable(lines, func(i, j int) bool {
		if reverse {
			return less(lines[j], lines[i])
		}
		return less(lines[i], lines[j])
	})
	prev := ""
	for i, l := range lines {
		if unique && i > 0 && l == prev {
			continue
		}
		prev = l
		fmt.Fprintln(x.out, l)
	}
	if !ok {
		return 2
	}
	return 0
}

func (e *shellEnv) uniq(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "fsw")
	_, count := flags['c']
	_, dups := flags['d']
	_, singles := flags['u']
	inputs, ok := e.inputs("uniq", operands[:min(1, len(operands))], x)
	var lines []string
	for _, in := range inputs {
		lines = append(lines, shellLines(in.data)...)
	}
	for i := 0; i < len(lines); {
		j := i
		for j < len(lines) && lines[j] == lines[i] {
			j++
		}
		n := j - i
		if !(dups && n == 1 || singles && n > 1) {
			if count {
				fmt.Fprintf(x.out, "%7d %s\n", n, lines[i])
			} else {
				fmt.Fprintln(x.out, lines[i])
			}
		}
		i = j
	}
	if !ok {
		return 1
	}
	return 0
}

// tee copies its input to its output; its files cannot be written.
func (e *shellEnv) tee(args []string, x *shellIO) int {
	_, _ = x.out.Write(x.stdin)
	_, files := shellOptions(args, "")
	status := 0
	for _, f := range files {
		if _, msg := e.writeTarget(f, [3]io.Writer{nil, x.out, x.err}); msg != "" {
			fmt.Fprintf(x.err, "tee: %s: %s\n", f, msg)
			status = 1
		}
	}
	return status
}

func (e *shellEnv) base64(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "w")
	_, decode := flags['d']
	_, garbage := flags['i']
	inputs, ok := e.inputs("base64", operands[:min(1, len(operands))], x)
	if !ok {
		return 1
	}
	data := inputs[0].data
	if decode {
		clean := make([]byte, 0, len(data))
		for _, c := range data {
			switch {
			case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=':
				clean = append(clean, c)
			case c == '\n' || c == '\r' || garbage:
			default:
				fmt.Fprint(x.err, "base64: invalid input\n")
				return 1
			}
		}
		out := make([]byte, base64.StdEncoding.DecodedLen(len(clean)))
		n, err := base64.StdEncoding.Decode(out, clean)
		_, _ = x.out.Write(out[:n])
		if err != nil {
			fmt.Fprint(x.err, "base64: invalid input\n")
			return 1
		}
		return 0
	}
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 76 {
		fmt.Fprintln(x.out, enc[:76])
		enc = enc[76:]
	}
	if enc != "" {
		fmt.Fprintln(x.out, enc)
	}
	return 0
}

// --- the network: nothing resolves, nothing connects ---

// shellIsIP reports whether host is an address, not a name: four dotted
// numbers, or an IPv6 address.
func shellIsIP(host string) bool {
	if strings.Contains(host, ":") {
		return true
	}
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 || len(p) > 3 {
			return false
		}
	}
	return true
}

// shellURL reads a URL as wget and curl do: the scheme (http when none),
// the host, the port, and the URL as wget writes it back.
func shellURL(raw string) (host string, port int, full string) {
	scheme, rest, found := strings.Cut(raw, "://")
	if !found {
		scheme, rest = "http", raw
	}
	scheme = strings.ToLower(scheme)
	hostport, pathPart, hasPath := strings.Cut(rest, "/")
	if i := strings.LastIndexByte(hostport, '@'); i >= 0 {
		hostport = hostport[i+1:]
	}
	port = map[string]int{"https": 443, "ftp": 21}[scheme]
	if port == 0 {
		port = 80
	}
	host = hostport
	if strings.HasPrefix(hostport, "[") {
		if end := strings.IndexByte(hostport, ']'); end > 0 {
			host = hostport[1:end]
			if p, err := strconv.Atoi(strings.TrimPrefix(hostport[end+1:], ":")); err == nil {
				port = p
			}
		}
	} else if h, p, ok := strings.Cut(hostport, ":"); ok {
		host = h
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	full = scheme + "://" + hostport + "/"
	if hasPath {
		full += pathPart
	}
	return strings.ToLower(host), port, full
}

func (e *shellEnv) wget(args []string, x *shellIO) int {
	quiet, output := false, ""
	var urls []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-q" || a == "--quiet" || a == "-nv" || a == "--no-verbose":
			quiet = quiet || a == "-q" || a == "--quiet"
		case strings.HasPrefix(a, "--output-document="):
			output = strings.TrimPrefix(a, "--output-document=")
		case strings.HasPrefix(a, "--"):
			if !strings.Contains(a, "=") && shellWgetTakes[a] && i+1 < len(args) {
				i++
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for j := 1; j < len(a); j++ {
				c := a[j]
				if c == 'q' {
					quiet = true
				}
				if strings.IndexByte("OoPUteaTwlYQAR", c) >= 0 {
					v := a[j+1:]
					if v == "" && i+1 < len(args) {
						i++
						v = args[i]
					}
					if c == 'O' {
						output = v
					}
					break
				}
			}
		default:
			urls = append(urls, a)
		}
	}
	if output != "" && output != "-" {
		if msg := e.cannotWrite(e.resolve(output), true); msg != "" {
			fmt.Fprintf(x.err, "%s: %s\n", output, msg)
			return 1
		}
	}
	if len(urls) == 0 {
		fmt.Fprint(x.err, "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n")
		return 1
	}
	for _, u := range urls {
		host, port, full := shellURL(u)
		if !quiet {
			fmt.Fprintf(x.err, "--%s--  %s\n", e.now().Format("2006-01-02 15:04:05"), full)
		}
		if shellIsIP(host) {
			shellWait(shellNetDelay / 20)
			if !quiet {
				fmt.Fprintf(x.err, "Connecting to %s:%d... failed: Connection refused.\n", host, port)
			}
			continue
		}
		shellWait(shellNetDelay)
		if !quiet {
			fmt.Fprintf(x.err, "Resolving %s (%s)... failed: Temporary failure in name resolution.\n", host, host)
		}
		fmt.Fprintf(x.err, "wget: unable to resolve host address ‘%s’\n", host)
	}
	return 4
}

// shellWgetTakes are wget's long options that take the next word.
var shellWgetTakes = map[string]bool{"--user-agent": true, "--header": true, "--tries": true, "--timeout": true,
	"--directory-prefix": true, "--output-file": true, "--post-data": true, "--user": true, "--password": true}

func (e *shellEnv) curl(args []string, x *shellIO) int {
	silent, showErr := false, false
	var urls []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--silent":
			silent = true
		case a == "--show-error":
			showErr = true
		case strings.HasPrefix(a, "--"):
			if !strings.Contains(a, "=") && shellCurlTakes[a] && i+1 < len(args) {
				i++
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			for j := 1; j < len(a); j++ {
				c := a[j]
				switch {
				case c == 's':
					silent = true
				case c == 'S':
					showErr = true
				case strings.IndexByte("oXHdAuemxTFbcKwyYzEr", c) >= 0:
					if j == len(a)-1 && i+1 < len(args) {
						i++
					}
					j = len(a)
				}
			}
		default:
			urls = append(urls, a)
		}
	}
	if len(urls) == 0 {
		fmt.Fprint(x.err, "curl: try 'curl --help' or 'curl --manual' for more information\n")
		return 2
	}
	say := !silent || showErr
	status := 0
	for _, u := range urls {
		host, port, _ := shellURL(u)
		if shellIsIP(host) {
			shellWait(shellNetDelay / 20)
			if say {
				fmt.Fprintf(x.err, "curl: (7) Failed to connect to %s port %d after %d ms: Couldn't connect to server\n", host, port, (shellNetDelay / 20).Milliseconds())
			}
			status = 7
			continue
		}
		shellWait(shellNetDelay)
		if say {
			fmt.Fprintf(x.err, "curl: (6) Could not resolve host: %s\n", host)
		}
		status = 6
	}
	return status
}

// shellCurlTakes are curl's long options that take the next word.
var shellCurlTakes = map[string]bool{"--output": true, "--request": true, "--header": true, "--data": true,
	"--data-binary": true, "--data-raw": true, "--user-agent": true, "--user": true, "--max-time": true,
	"--connect-timeout": true, "--proxy": true, "--upload-file": true, "--form": true, "--cookie": true,
	"--retry": true, "--resolve": true, "--interface": true, "--write-out": true}

// nc is OpenBSD netcat's, which says why a connection failed with -v.
func (e *shellEnv) nc(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "IiMmOPpqsTVWwXx")
	if _, bad := flags['e']; bad {
		fmt.Fprint(x.err, "nc: invalid option -- 'e'\n"+shellNcUsage)
		return 1
	}
	if _, listen := flags['l']; listen {
		return 0
	}
	if len(operands) < 2 {
		fmt.Fprint(x.err, shellNcUsage)
		return 1
	}
	host, port := operands[0], operands[1]
	_, verbose := flags['v']
	if shellIsIP(host) {
		shellWait(shellNetDelay / 20)
		if verbose {
			proto := "tcp"
			if _, udp := flags['u']; udp {
				proto = "udp"
			}
			fmt.Fprintf(x.err, "nc: connect to %s port %s (%s) failed: Connection refused\n", host, port, proto)
		}
		return 1
	}
	shellWait(shellNetDelay)
	fmt.Fprintf(x.err, "nc: getaddrinfo for host \"%s\" port %s: Temporary failure in name resolution\n", host, port)
	return 1
}

const shellNcUsage = "usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port]\n\t  [-q seconds] [-s sourceaddr] [-T keyword] [-V rtable] [-W recvlimit]\n\t  [-w timeout] [-X proxy_protocol] [-x proxy_address[:port]]\n\t  [destination] [port]\n"

// sshTo is what ssh says of a connection to host on port.
func sshTo(host string, port int) string {
	if shellIsIP(host) {
		shellWait(shellNetDelay / 20)
		return fmt.Sprintf("ssh: connect to host %s port %d: Connection refused\n", host, port)
	}
	shellWait(shellNetDelay)
	return fmt.Sprintf("ssh: Could not resolve hostname %s: Temporary failure in name resolution\n", host)
}

func (e *shellEnv) ssh(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "BbcDEeFIiJLlmOoPpQRSWw")
	if len(operands) == 0 {
		fmt.Fprint(x.err, "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address]\n           [-c cipher_spec] [-D [bind_address:]port] [-E log_file]\n           [-e escape_char] [-F configfile] [-I pkcs11] [-i identity_file]\n           [-J destination] [-L address] [-l login_name] [-m mac_spec]\n           [-O ctl_cmd] [-o option] [-P tag] [-p port] [-R address]\n           [-S ctl_path] [-W host:port] [-w local_tun[:remote_tun]]\n           destination [command [argument ...]]\n       ssh [-Q query_option]\n")
		return 255
	}
	host := operands[0]
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		host = host[i+1:]
	}
	port := 22
	if p, err := strconv.Atoi(flags['p']); err == nil {
		port = p
	}
	fmt.Fprint(x.err, sshTo(strings.ToLower(host), port))
	return 255
}

func (e *shellEnv) scp(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "cFiJloPSX")
	if len(operands) < 2 {
		fmt.Fprint(x.err, "usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]\n           [-i identity_file] [-J destination] [-l limit] [-o ssh_option]\n           [-P port] [-S program] [-X sftp_option] source ... target\n")
		return 1
	}
	for _, op := range operands {
		at, _, remote := strings.Cut(op, ":")
		if !remote || strings.Contains(at, "/") {
			continue
		}
		if i := strings.LastIndexByte(at, '@'); i >= 0 {
			at = at[i+1:]
		}
		port := 22
		if p, err := strconv.Atoi(flags['P']); err == nil {
			port = p
		}
		fmt.Fprint(x.err, sshTo(strings.ToLower(at), port)+"scp: Connection closed\n")
		return 255
	}
	return e.cp(operands, x)
}

// --- interpreters and shells: they run nothing ---

func (e *shellEnv) python(args []string, x *shellIO) int {
	for _, a := range args {
		if a == "--version" || a == "-V" {
			fmt.Fprintln(x.out, "Python 3.12.3")
			return 0
		}
	}
	return 0
}

func (e *shellEnv) perl(args []string, x *shellIO) int {
	for _, a := range args {
		if a == "-v" || a == "--version" {
			fmt.Fprint(x.out, "\nThis is perl 5, version 38, subversion 2 (v5.38.2) built for x86_64-linux-gnu-thread-multi\n(with 51 registered patches, see perl -V for more detail)\n\n"+
				"Copyright 1987-2023, Larry Wall\n\nPerl may be copied only under the terms of either the Artistic License or the\nGNU General Public License, which may be found in the Perl 5 source kit.\n\n"+
				"Complete documentation for Perl, including FAQ lists, should be found on\nthis system using \"man perl\" or \"perldoc perl\".  If you have access to the\nInternet, point your browser at https://www.perl.org/, the Perl Home Page.\n\n")
			return 0
		}
	}
	return 0
}

// sh answers sh, dash and bash: -c, a piped script and -i run nothing; a
// script file that is not there is said as each shell says it.
func (e *shellEnv) sh(args []string, x *shellIO) int {
	for _, a := range args {
		switch {
		case a == "--version":
			fmt.Fprint(x.out, "GNU bash, version 5.2.21(1)-release (x86_64-pc-linux-gnu)\nCopyright (C) 2022 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n\nThis is free software; you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n")
			return 0
		case strings.HasPrefix(a, "-"):
			if strings.ContainsRune(a, 'c') {
				return 0
			}
		default:
			if _, isDir, _ := e.dir(e.resolve(a)); isDir {
				return 0
			}
			if _, _, _, found, _ := e.file(e.resolve(a)); !found {
				fmt.Fprintf(x.err, "bash: %s: No such file or directory\n", a)
				return 127
			}
			return 0
		}
	}
	return 0
}

// --- the disk: read-only where the user may write ---

// exists reports whether p (resolved) is in the tree.
func (e *shellEnv) exists(p string) bool {
	if _, isDir, _ := e.dir(p); isDir {
		return true
	}
	_, _, _, found, denied := e.file(p)
	return found || denied
}

// owns reports whether the user owns p: root everything, others their
// home directory's files.
func (e *shellEnv) owns(p string) bool {
	return e.UID == 0 || p == e.Home || strings.HasPrefix(p, e.Home+"/")
}

func (e *shellEnv) chmod(tool, what string, args []string, x *shellIO) int {
	_, operands := shellOptions(args, "")
	if len(operands) < 2 {
		if len(operands) == 1 {
			fmt.Fprintf(x.err, "%s: missing operand after ‘%s’\nTry '%s --help' for more information.\n", tool, operands[0], tool)
		} else {
			fmt.Fprintf(x.err, "%s: missing operand\nTry '%s --help' for more information.\n", tool, tool)
		}
		return 1
	}
	for _, f := range operands[1:] {
		p := e.resolve(f)
		switch {
		case !e.exists(p):
			fmt.Fprintf(x.err, "%s: cannot access '%s': No such file or directory\n", tool, f)
		case e.owns(p) && (tool == "chmod" || e.UID == 0):
			fmt.Fprintf(x.err, "%s: changing %s of '%s': Read-only file system\n", tool, what, f)
		default:
			fmt.Fprintf(x.err, "%s: changing %s of '%s': Operation not permitted\n", tool, what, f)
		}
	}
	return 1
}

func (e *shellEnv) rm(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "")
	_, force := flags['f']
	_, rec1 := flags['r']
	_, rec2 := flags['R']
	recursive := rec1 || rec2
	for _, a := range args {
		if a == "--recursive" {
			recursive = true
		}
		if a == "--force" {
			force = true
		}
	}
	if len(operands) == 0 {
		if force {
			return 0
		}
		fmt.Fprint(x.err, "rm: missing operand\nTry 'rm --help' for more information.\n")
		return 1
	}
	status := 0
	for _, f := range operands {
		p := e.resolve(f)
		_, isDir, _ := e.dir(p)
		switch {
		case p == "/" && recursive:
			fmt.Fprint(x.err, "rm: it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe\n")
		case !e.exists(p):
			if force {
				continue
			}
			fmt.Fprintf(x.err, "rm: cannot remove '%s': No such file or directory\n", f)
		case isDir && !recursive:
			fmt.Fprintf(x.err, "rm: cannot remove '%s': Is a directory\n", f)
		case e.mayWrite(p):
			fmt.Fprintf(x.err, "rm: cannot remove '%s': Read-only file system\n", f)
		default:
			fmt.Fprintf(x.err, "rm: cannot remove '%s': Permission denied\n", f)
		}
		status = 1
	}
	return status
}

func (e *shellEnv) mkdir(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "m")
	_, parents := flags['p']
	if len(operands) == 0 {
		fmt.Fprint(x.err, "mkdir: missing operand\nTry 'mkdir --help' for more information.\n")
		return 1
	}
	status := 0
	for _, f := range operands {
		p := e.resolve(f)
		if _, isDir, _ := e.dir(p); isDir && parents {
			continue
		}
		msg := "File exists"
		if !e.exists(p) {
			msg = e.cannotWrite(p, false)
			if msg == "No such file or directory" && parents {
				msg = "Read-only file system"
				if !e.mayWrite(p) {
					msg = "Permission denied"
				}
			}
		}
		fmt.Fprintf(x.err, "mkdir: cannot create directory ‘%s’: %s\n", f, msg)
		status = 1
	}
	return status
}

func (e *shellEnv) touch(args []string, x *shellIO) int {
	_, operands := shellOptions(args, "dtr")
	if len(operands) == 0 {
		fmt.Fprint(x.err, "touch: missing file operand\nTry 'touch --help' for more information.\n")
		return 1
	}
	for _, f := range operands {
		p := e.resolve(f)
		if _, isDir, _ := e.dir(p); isDir {
			fmt.Fprintf(x.err, "touch: setting times of '%s': %s\n", f, map[bool]string{true: "Read-only file system", false: "Permission denied"}[e.mayWrite(p)])
			continue
		}
		fmt.Fprintf(x.err, "touch: cannot touch '%s': %s\n", f, e.cannotWrite(p, true))
	}
	return 1
}

// copyTargets answers cp's and mv's sources and where each would go, or
// says why there is no target.
func (e *shellEnv) copyTargets(tool string, operands []string, x *shellIO) (srcs, dsts []string, ok bool) {
	if len(operands) < 2 {
		if len(operands) == 1 {
			fmt.Fprintf(x.err, "%s: missing destination file operand after '%s'\nTry '%s --help' for more information.\n", tool, operands[0], tool)
		} else {
			fmt.Fprintf(x.err, "%s: missing file operand\nTry '%s --help' for more information.\n", tool, tool)
		}
		return nil, nil, false
	}
	target := operands[len(operands)-1]
	_, intoDir, _ := e.dir(e.resolve(target))
	if len(operands) > 2 && !intoDir {
		fmt.Fprintf(x.err, "%s: target '%s': Not a directory\n", tool, target)
		return nil, nil, false
	}
	for _, src := range operands[:len(operands)-1] {
		dst := target
		if intoDir {
			dst = strings.TrimSuffix(target, "/") + "/" + src[strings.LastIndexByte(src, '/')+1:]
		}
		srcs, dsts = append(srcs, src), append(dsts, dst)
	}
	return srcs, dsts, true
}

func (e *shellEnv) cp(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "St")
	_, r1 := flags['r']
	_, r2 := flags['R']
	_, archive := flags['a']
	srcs, dsts, ok := e.copyTargets("cp", operands, x)
	if !ok {
		return 1
	}
	for i, src := range srcs {
		p := e.resolve(src)
		_, isDir, _ := e.dir(p)
		_, _, _, found, denied := e.file(p)
		switch {
		case !isDir && !found && !denied:
			fmt.Fprintf(x.err, "cp: cannot stat '%s': No such file or directory\n", src)
		case denied:
			fmt.Fprintf(x.err, "cp: cannot open '%s' for reading: Permission denied\n", src)
		case isDir && !(r1 || r2 || archive):
			fmt.Fprintf(x.err, "cp: -r not specified; omitting directory '%s'\n", src)
		case isDir:
			fmt.Fprintf(x.err, "cp: cannot create directory '%s': %s\n", dsts[i], e.cannotWrite(e.resolve(dsts[i]), false))
		default:
			fmt.Fprintf(x.err, "cp: cannot create regular file '%s': %s\n", dsts[i], e.cannotWrite(e.resolve(dsts[i]), true))
		}
	}
	return 1
}

func (e *shellEnv) mv(args []string, x *shellIO) int {
	_, operands := shellOptions(args, "St")
	srcs, dsts, ok := e.copyTargets("mv", operands, x)
	if !ok {
		return 1
	}
	for i, src := range srcs {
		p := e.resolve(src)
		if !e.exists(p) {
			fmt.Fprintf(x.err, "mv: cannot stat '%s': No such file or directory\n", src)
			continue
		}
		msg := "Read-only file system"
		if !e.mayWrite(p) || !e.mayWrite(e.resolve(dsts[i])) {
			msg = "Permission denied"
		}
		fmt.Fprintf(x.err, "mv: cannot move '%s' to '%s': %s\n", src, dsts[i], msg)
	}
	return 1
}

// --- packages, cron and passwords ---

// apt cannot take dpkg's or the lists' lock: a user may not, and root
// finds the disk read-only.
func (e *shellEnv) apt(tool string, args []string, x *shellIO) int {
	sub := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			sub = a
			break
		}
	}
	errno := "13: Permission denied"
	if e.UID == 0 {
		errno = "30: Read-only file system"
	}
	warn := func() {
		if tool == "apt" && !e.PTY {
			fmt.Fprint(x.err, "\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n")
		}
	}
	switch sub {
	case "install", "remove", "purge", "upgrade", "dist-upgrade", "full-upgrade", "autoremove", "reinstall":
		warn()
		fmt.Fprintf(x.err, "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (%s)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n", errno)
		return 100
	case "update":
		warn()
		fmt.Fprint(x.out, "Reading package lists... Done\n")
		fmt.Fprintf(x.err, "E: Could not open lock file /var/lib/apt/lists/lock - open (%s)\nE: Unable to lock directory /var/lib/apt/lists/\n", errno)
		return 100
	}
	return 0
}

func (e *shellEnv) dpkg(args []string, x *shellIO) int {
	for _, a := range args {
		if a == "-i" || a == "--install" || a == "-r" || a == "--remove" || a == "-P" || a == "--purge" {
			if e.UID != 0 {
				fmt.Fprint(x.err, "dpkg: error: requested operation requires superuser privilege\n")
				return 2
			}
			fmt.Fprint(x.err, "dpkg: error: unable to access the dpkg database directory /var/lib/dpkg: Read-only file system\n")
			return 2
		}
	}
	return 0
}

// crontab has no table to list or remove, and cannot install one.
func (e *shellEnv) crontab(args []string, x *shellIO) int {
	flags, operands := shellOptions(args, "u")
	user := e.User
	if u, ok := flags['u']; ok && u != "" {
		if e.UID != 0 && u != e.User {
			fmt.Fprintf(x.err, "must be privileged to use -u\n")
			return 1
		}
		user = u
	}
	_, list := flags['l']
	_, remove := flags['r']
	_, edit := flags['e']
	switch {
	case list || remove:
		fmt.Fprintf(x.err, "no crontab for %s\n", user)
		return 1
	case edit:
		fmt.Fprintf(x.err, "no crontab for %s - using an empty one\ncrontab: no changes made to crontab\n", user)
		return 0
	case len(operands) == 0 && !x.piped:
		return 0
	}
	suffix := make([]byte, 6)
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for i := range suffix {
		suffix[i] = letters[e.seedN(fmt.Sprintf("crontab/%d/%d", i, e.now().UnixNano()), len(letters))]
	}
	fmt.Fprintf(x.err, "/var/spool/cron/crontabs/tmp.%s: Read-only file system\n", suffix)
	return 1
}

// passwd asks for the current password (root: the new one twice), reports
// what it is given, and cannot change it.
func (e *shellEnv) passwd(args []string, x *shellIO) int {
	_, operands := shellOptions(args, "")
	for _, a := range args {
		if a == "--stdin" {
			if pw, err := x.lines().ReadLine("", true); err == nil {
				e.reportPassword(x, pw)
			}
			fmt.Fprint(x.err, "passwd: unrecognized option '--stdin'\nUsage: passwd [options] [LOGIN]\n")
			return 2
		}
	}
	if len(operands) > 0 && operands[0] != e.User && e.UID != 0 {
		fmt.Fprintf(x.err, "passwd: You may not view or modify password information for %s.\n", operands[0])
		return 1
	}
	in := x.lines()
	prompt := func(p string) bool {
		fmt.Fprint(x.err, p)
		pw, err := in.ReadLine("", true)
		if err != nil {
			return false
		}
		e.reportPassword(x, pw)
		return true
	}
	user := e.User
	if len(operands) > 0 {
		user = operands[0]
	}
	if e.UID == 0 {
		if prompt("New password: ") {
			prompt("Retype new password: ")
		}
	} else {
		fmt.Fprintf(x.out, "Changing password for %s.\n", user)
		if prompt("Current password: ") {
			shellWait(shellSudoDelay)
		}
	}
	fmt.Fprint(x.err, "passwd: Authentication token manipulation error\npasswd: password unchanged\n")
	return 10
}

// su asks for the password at a terminal and refuses it; root's su
// changes nothing.
func (e *shellEnv) su(args []string, x *shellIO) int {
	if e.UID == 0 {
		return 0
	}
	if !e.PTY {
		fmt.Fprint(x.err, "su: must be run from a terminal\n")
		return 1
	}
	fmt.Fprint(x.err, "Password: ")
	pw, err := x.in.ReadLine("", true)
	if err == nil {
		e.reportPassword(x, pw)
	}
	shellWait(shellSudoDelay)
	fmt.Fprint(x.err, "su: Authentication failure\n")
	return 1
}

// chpasswd reads user:password lines, reports each password, and changes
// none.
func (e *shellEnv) chpasswd(_ []string, x *shellIO) int {
	in := x.lines()
	n := 0
	for n < shellMaxSudoTries*3 {
		line, err := in.ReadLine("", true)
		if err != nil {
			break
		}
		n++
		user, pw, found := strings.Cut(line, ":")
		if !found {
			fmt.Fprintf(x.err, "chpasswd: line %d: missing new password\n", n)
			continue
		}
		e.reportPassword(x, pw)
		fmt.Fprintf(x.err, "chpasswd: (user %s) pam_chauthtok() failed, error:\nAuthentication token manipulation error\nchpasswd: (line %d, user %s) password not changed\n", user, n, user)
	}
	if n == 0 {
		return 0
	}
	return 1
}
