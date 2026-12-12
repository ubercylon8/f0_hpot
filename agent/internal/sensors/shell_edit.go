// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// lineEditor is one line being typed at a PTY, with the editing keys bash's
// readline answers most often: the cursor moves with Left, Right, Home,
// End and Ctrl-A, -E, -B, -F; characters go in at the cursor; Backspace,
// Delete and Ctrl-D take one out; Ctrl-U, Ctrl-K and Ctrl-W kill to the
// start, to the end, and the word before the cursor; Up and Down (and
// Ctrl-P, Ctrl-N) browse the session's history (the line being typed is
// kept while browsing; an edit to a recalled line is lost when another is
// recalled); Ctrl-L clears the screen; Tab completes a word with one
// candidate, rings the bell on none or several, and on a second Tab lists
// the first shellMaxListed of several, sorted, and how many more there
// are; Ctrl-R rings the bell.
//
// The screen is redrawn with backspaces, the characters after the cursor
// and spaces over what was removed, as readline does on a terminal
// without cursor addressing: right while the prompt and the line fit the
// terminal's width. Past it the line read is still right, but a terminal
// that does not move a backspace back up across a wrapped row shows the
// cursor on the wrong row.
//
// The line keeps at most shellMaxLine bytes, of whole characters (bytes
// that make none are dropped). What one key echoes is at most
// shellMaxKeyEcho bytes and the prompt.
type lineEditor struct {
	l     *lineReader
	line  []byte
	cur   int // the cursor: a byte offset at a character's start, 0..len(line)
	pend  []byte
	need  int // the bytes of the character pend begins
	hist  []string
	idx   int    // the history line shown; len(hist): the line being typed
	saved []byte // the line being typed, while history is shown
	tab   bool   // the last key was a Tab that found several candidates
	buf   bytes.Buffer
}

// shellMaxListed bounds the candidates a second Tab lists, and
// shellMaxListing the bytes of the list. The candidates come from the
// command table, the builtins, the session's aliases and one directory
// of the tree: all of them bounded.
const (
	shellMaxListed  = 64
	shellMaxListing = 8 << 10
	shellMaxKeyEcho = shellMaxListing + 4*shellMaxLine + 16
)

// lineEditCheck, when set (by tests), is called after every key.
var lineEditCheck func(line []byte, cur int)

func (ed *lineEditor) out(s string) { ed.buf.WriteString(s) }

// flush sends what the key echoed.
func (ed *lineEditor) flush() {
	if lineEditCheck != nil {
		lineEditCheck(ed.line, ed.cur)
	}
	if ed.buf.Len() > 0 {
		_, _ = ed.l.echo.Write(ed.buf.Bytes())
		ed.buf.Reset()
	}
}

func width(b []byte) int { return utf8.RuneCount(b) }

func (ed *lineEditor) back(n int) {
	for ; n > 0; n-- {
		ed.buf.WriteByte('\b')
	}
}

func (ed *lineEditor) spaces(n int) {
	for ; n > 0; n-- {
		ed.buf.WriteByte(' ')
	}
}

// utf8 takes a byte of a character of more than one: it answers true when
// it used b, false when b (ASCII) is to be read as typed. Bytes that make
// no character (a broken one, a stray continuation, 0xf8 to 0xff) are
// dropped: the line holds only whole characters, so the cursor's places
// never shift.
func (ed *lineEditor) utf8(b byte) bool {
	switch {
	case b < 0x80:
		ed.pend = ed.pend[:0]
		return false
	case b < 0xc0:
		if len(ed.pend) == 0 {
			return true
		}
		ed.pend = append(ed.pend, b)
		if len(ed.pend) == ed.need {
			if utf8.Valid(ed.pend) {
				ed.insert(ed.pend)
			}
			ed.pend = ed.pend[:0]
		}
		return true
	case b < 0xf8:
		ed.pend = append(ed.pend[:0], b)
		ed.need = 2
		if b >= 0xe0 {
			ed.need = 3
		}
		if b >= 0xf0 {
			ed.need = 4
		}
		return true
	}
	ed.pend = ed.pend[:0]
	return true
}

// insert puts r in at the cursor, if the line has room for all of it.
func (ed *lineEditor) insert(r []byte) bool {
	if len(r) == 0 || len(ed.line)+len(r) > shellMaxLine {
		return len(r) == 0
	}
	ed.line = slices.Insert(ed.line, ed.cur, r...)
	ed.cur += len(r)
	rest := ed.line[ed.cur:]
	ed.buf.Write(r)
	ed.buf.Write(rest)
	ed.back(width(rest))
	return true
}

func (ed *lineEditor) backspace() {
	if ed.cur == 0 {
		return
	}
	_, size := utf8.DecodeLastRune(ed.line[:ed.cur])
	ed.left()
	ed.remove(size)
}

func (ed *lineEditor) deleteChar() {
	if ed.cur == len(ed.line) {
		return
	}
	_, size := utf8.DecodeRune(ed.line[ed.cur:])
	ed.remove(size)
}

// remove takes size bytes out at the cursor, the cursor where it is.
func (ed *lineEditor) remove(size int) {
	ed.line = slices.Delete(ed.line, ed.cur, ed.cur+size)
	rest := ed.line[ed.cur:]
	ed.buf.Write(rest)
	ed.spaces(1)
	ed.back(width(rest) + 1)
}

func (ed *lineEditor) left() {
	if ed.cur > 0 {
		_, size := utf8.DecodeLastRune(ed.line[:ed.cur])
		ed.cur -= size
		ed.out("\b")
	}
}

func (ed *lineEditor) right() {
	if ed.cur < len(ed.line) {
		_, size := utf8.DecodeRune(ed.line[ed.cur:])
		ed.buf.Write(ed.line[ed.cur : ed.cur+size])
		ed.cur += size
	}
}

func (ed *lineEditor) home() {
	ed.back(width(ed.line[:ed.cur]))
	ed.cur = 0
}

func (ed *lineEditor) end() {
	ed.buf.Write(ed.line[ed.cur:])
	ed.cur = len(ed.line)
}

// kill takes out line[from:to], from at or before the cursor and to at or
// after it, and leaves the cursor at from.
func (ed *lineEditor) kill(from, to int) {
	if from >= to {
		return
	}
	ed.back(width(ed.line[from:ed.cur]))
	gone := width(ed.line[from:to])
	ed.line = slices.Delete(ed.line, from, to)
	ed.cur = from
	rest := ed.line[from:]
	ed.buf.Write(rest)
	ed.spaces(gone)
	ed.back(gone + width(rest))
}

// wordStart is where Ctrl-W kills from: back over blanks, then over the
// rest of the word, as unix-word-rubout does.
func (ed *lineEditor) wordStart() int {
	i := ed.cur
	for i > 0 && (ed.line[i-1] == ' ' || ed.line[i-1] == '\t') {
		i--
	}
	for i > 0 && ed.line[i-1] != ' ' && ed.line[i-1] != '\t' {
		i--
	}
	return i
}

// show puts text in the line's place, the cursor at its end.
func (ed *lineEditor) show(text []byte) {
	old := width(ed.line)
	ed.home()
	ed.line = append(ed.line[:0], text...)
	ed.cur = len(ed.line)
	ed.buf.Write(ed.line)
	if n := width(ed.line); old > n {
		ed.spaces(old - n)
		ed.back(old - n)
	}
}

// redraw writes before (a clear screen, or a list), then the prompt and
// the line, the cursor back where it was.
func (ed *lineEditor) redraw(before string) {
	ed.out(before)
	ed.out(ed.l.prompt)
	ed.buf.Write(ed.line)
	ed.back(width(ed.line[ed.cur:]))
}

// escape acts on a whole escape sequence: the arrows, Home, End and
// Delete in their CSI and SS3 forms; any other is dropped.
func (ed *lineEditor) escape(seq string) {
	switch seq {
	case "\x1b[A", "\x1bOA":
		if ed.idx > 0 && ed.idx <= len(ed.hist) {
			if ed.idx == len(ed.hist) {
				ed.saved = append(ed.saved[:0], ed.line...)
			}
			ed.idx--
			ed.show([]byte(truncateUTF8(ed.hist[ed.idx], shellMaxLine)))
		}
	case "\x1b[B", "\x1bOB":
		if ed.idx < len(ed.hist) {
			ed.idx++
			if ed.idx == len(ed.hist) {
				ed.show(ed.saved)
			} else {
				ed.show([]byte(truncateUTF8(ed.hist[ed.idx], shellMaxLine)))
			}
		}
	case "\x1b[C", "\x1bOC":
		ed.right()
	case "\x1b[D", "\x1bOD":
		ed.left()
	case "\x1b[H", "\x1bOH", "\x1b[1~", "\x1b[7~":
		ed.home()
	case "\x1b[F", "\x1bOF", "\x1b[4~", "\x1b[8~":
		ed.end()
	case "\x1b[3~":
		ed.deleteChar()
	}
}

// completeWord is Tab: the word before the cursor completed when one
// candidate matches it (a directory gains "/", anything else a space),
// the bell on none or several, and the candidates listed when a second
// Tab finds several. The word is read as bash reads it, a character
// after a backslash part of it, and a name is inserted quoted as bash
// quotes it (shellCompletionQuote): a word typed some other way gets the
// bell.
func (ed *lineEditor) completeWord(again bool) {
	if ed.l.complete == nil {
		ed.out("\a")
		return
	}
	start := ed.cur
	for start > 0 && (strings.IndexByte(" \t;|&<>()", ed.line[start-1]) < 0 || shellEscaped(ed.line[:start-1])) {
		start--
	}
	before := strings.TrimRight(string(ed.line[:start]), " \t")
	command := before == "" || strings.IndexByte(";|&(", before[len(before)-1]) >= 0
	typed := string(ed.line[start:ed.cur])
	word := shellUnbackslash(typed)
	cands := ed.l.complete(word, command)
	switch {
	case len(cands) == 1 && strings.HasPrefix(cands[0], word) && shellCompletionQuote(word) == typed:
		add := shellCompletionQuote(cands[0])[len(typed):]
		if !strings.HasSuffix(cands[0], "/") {
			add += " "
		}
		if !ed.insert([]byte(add)) {
			ed.out("\a")
		}
	case len(cands) > 1 && again:
		ed.list(cands)
	case len(cands) > 1:
		ed.tab = true
		ed.out("\a")
	default:
		ed.out("\a")
	}
}

// shellEscaped reports whether the character after b is escaped: b ends
// in an odd run of backslashes.
func shellEscaped(b []byte) bool {
	n := 0
	for n < len(b) && b[len(b)-1-n] == '\\' {
		n++
	}
	return n%2 == 1
}

// shellUnbackslash is word with each backslash dropped and the character
// after it kept.
func shellUnbackslash(word string) string {
	if !strings.Contains(word, "\\") {
		return word
	}
	var b strings.Builder
	for i := 0; i < len(word); i++ {
		if word[i] == '\\' && i+1 < len(word) {
			i++
		}
		b.WriteByte(word[i])
	}
	return b.String()
}

// shellCompletionQuote quotes a completed name as bash does
// (sh_backslash_quote): a backslash before each character the shell would
// read otherwise. A leading "~" is left for tilde expansion, as bash
// leaves the one the word was typed with.
func shellCompletionQuote(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		if strings.IndexByte(" \t\n!\"$&'()*,;<=>?[\\]^`{|}", name[i]) >= 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(name[i])
	}
	return b.String()
}

// list shows candidates (sorted) as readline does: below the line, in
// columns down the terminal's width, by their last path element; then the
// prompt and the line again. Past shellMaxListed, the first are shown and
// a line says how many more there are, where bash would ask whether to
// display them all.
func (ed *lineEditor) list(cands []string) {
	cols := 80
	if ed.l.width != nil {
		cols = shellWidth(int(ed.l.width.Load()))
	}
	names := make([]string, 0, min(len(cands), shellMaxListed))
	wide := 0
	for _, c := range cands[:min(len(cands), shellMaxListed)] {
		name := c
		if i := strings.LastIndexByte(strings.TrimSuffix(c, "/"), '/'); i >= 0 {
			name = c[i+1:]
		}
		names = append(names, name)
		wide = max(wide, utf8.RuneCountInString(name))
	}
	per := max(1, cols/(wide+2))
	rows := (len(names) + per - 1) / per
	var b strings.Builder
	b.WriteString("\r\n")
	for r := 0; r < rows; r++ {
		for c := 0; c < per; c++ {
			i := c*rows + r
			if i >= len(names) {
				break
			}
			b.WriteString(names[i])
			if next := (c+1)*rows + r; next < len(names) {
				b.WriteString(strings.Repeat(" ", wide+2-utf8.RuneCountInString(names[i])))
			}
		}
		b.WriteString("\r\n")
	}
	if more := len(cands) - len(names); more > 0 {
		fmt.Fprintf(&b, "(%d more)\r\n", more)
	}
	ed.redraw(truncateUTF8(b.String(), shellMaxListing))
}
