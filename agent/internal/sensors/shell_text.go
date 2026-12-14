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

// The text tools: grep, wc, head, tail, awk, cut, sort, uniq, tee and
// base64 work on what the pipe or the tree holds, in memory.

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
	ok, stdinRead := true, false
	for _, f := range files {
		if f == "-" {
			// The input is read once: a second "-" finds its end.
			data := x.stdin
			if stdinRead {
				data = nil
			}
			out = append(out, shellInput{"", data})
			stdinRead = true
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
			// A read past the session's reports ends the session: the
			// tool is given nothing to show.
			if isDecoy {
				e.readDecoy(decoy, len(data))
				if e.gone() {
					return nil, false
				}
			}
			out = append(out, shellInput{f, data})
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
	// print's list, without the statement's closing ';' ({print $1;}).
	expr := strings.TrimRight(strings.TrimSpace(m[3]), "; \t")
	if expr != "" {
		expr = " " + expr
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
			out, good := shellAwkPrint(expr, line, fields, nr)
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
		// The decoder passes over line breaks itself, so the input is
		// decoded where it is; it is copied, less what -i drops, only when
		// -i drops something.
		src, dirty := data, false
		for _, c := range data {
			switch {
			case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=', c == '\n' || c == '\r':
			case garbage:
				dirty = true
			default:
				fmt.Fprint(x.err, "base64: invalid input\n")
				return 1
			}
		}
		if dirty {
			src = make([]byte, 0, len(data))
			for _, c := range data {
				if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' {
					src = append(src, c)
				}
			}
		}
		out := make([]byte, base64.StdEncoding.DecodedLen(len(src)))
		n, err := base64.StdEncoding.Decode(out, src)
		_, _ = x.out.Write(out[:n])
		if err != nil {
			fmt.Fprint(x.err, "base64: invalid input\n")
			return 1
		}
		return 0
	}
	// Lines of 76 columns, each the encoding of 57 bytes, written as it is
	// made.
	var line [77]byte
	for len(data) > 0 {
		k := min(len(data), 57)
		n := base64.StdEncoding.EncodedLen(k)
		base64.StdEncoding.Encode(line[:n], data[:k])
		line[n] = '\n'
		_, _ = x.out.Write(line[:n+1])
		data = data[k:]
	}
	return 0
}
