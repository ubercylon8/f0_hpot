// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"errors"
	"io"
	"sync/atomic"
	"unicode/utf8"
)

// The shell's line reading, written by hand: with a PTY, the editing keys
// bash's readline answers most often (lineEditor), the rest of what a
// terminal sends consumed and dropped. Nothing here grows past
// shellMaxLine bytes, whatever arrives.

// errShellInterrupt is Ctrl-C: the line is dropped.
var errShellInterrupt = errors.New("interrupt")

// shellMaxEscape is the longest escape sequence swallowed: a longer one
// ends there, and what follows is read as typed.
const shellMaxEscape = 16

// lineReader reads the lines of a session's input.
type lineReader struct {
	src  io.Reader
	echo io.Writer
	pty  bool

	buf    [4096]byte
	r, n   int   // buf[r:n] waits to be read
	err    error // what ended src, once buf is empty
	sawCR  bool  // the last line ended at \r: a \n straight after is swallowed
	escLen int   // bytes of the escape sequence being swallowed; 0 when none
	escCSI bool  // the sequence is ESC [ …
	escSS3 bool  // the sequence is ESC O and one byte
	esc    [shellMaxEscape]byte

	// history answers the lines Up and Down browse; complete the words
	// Tab may complete (word, and whether it is in a command's place);
	// width is the terminal's columns. Each may be nil.
	history  func() []string
	complete func(word string, command bool) []string
	width    *atomic.Int64
	prompt   string // the prompt of the line being read: Ctrl-L redraws it
}

func newLineReader(r io.Reader, echo io.Writer, pty bool) *lineReader {
	if r == nil {
		r = eofReader{}
	}
	if echo == nil {
		echo = io.Discard
	}
	return &lineReader{src: r, echo: echo, pty: pty}
}

type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }

// next answers the next input byte, or the error that ended the input.
func (l *lineReader) next() (byte, error) {
	for empty := 0; l.r == l.n; empty++ {
		if l.err != nil {
			return 0, l.err
		}
		if empty == 100 {
			// A reader that answers nothing and no error, again and
			// again, as io.ReadFull gives up on one.
			l.err = io.ErrNoProgress
			continue
		}
		n, err := l.src.Read(l.buf[:])
		if n < 0 || n > len(l.buf) {
			n = 0
		}
		l.r, l.n, l.err = 0, n, err
	}
	b := l.buf[l.r]
	l.r++
	return b, nil
}

// ReadLine writes prompt, then reads one line. With a PTY it echoes what
// it keeps (nothing but the line end when noEcho), and edits: backspace
// (0x7f, 0x08), Ctrl-U clears the line, Ctrl-C drops it (errShellInterrupt),
// Ctrl-D on an empty line is io.EOF; an escape sequence is swallowed, and
// every other control byte dropped. Without a PTY nothing is echoed or
// edited: a line ends at \n, loses a trailing \r, and is cut at
// shellMaxLine bytes. The input's end is io.EOF; with a PTY a line not
// ended by then is dropped, without one it is answered first.
func (l *lineReader) ReadLine(prompt string, noEcho bool) (string, error) {
	l.prompt = prompt
	if prompt != "" {
		_, _ = io.WriteString(l.echo, prompt)
	}
	if l.pty {
		return l.readEdited(noEcho)
	}
	return l.readPlain()
}

func (l *lineReader) readPlain() (string, error) {
	line := make([]byte, 0, 64)
	for {
		b, err := l.next()
		if err != nil {
			if len(line) > 0 {
				return trimCR(line), nil
			}
			return "", io.EOF
		}
		if b == '\n' {
			return trimCR(line), nil
		}
		if len(line) < shellMaxLine {
			line = append(line, b)
		}
	}
}

func trimCR(line []byte) string {
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	}
	return string(line)
}

func (l *lineReader) readEdited(noEcho bool) (string, error) {
	if noEcho {
		return l.readSecret()
	}
	ed := &lineEditor{l: l, line: make([]byte, 0, 64)}
	if l.history != nil {
		ed.hist = l.history()
		ed.idx = len(ed.hist)
	}
	defer ed.flush()
	for {
		b, err := l.next()
		if err != nil {
			return "", io.EOF
		}
		if l.sawCR {
			l.sawCR = false
			if b == '\n' {
				continue
			}
		}
		if l.escLen > 0 {
			if seq, done := l.swallowEscape(b); done {
				ed.escape(seq)
			}
			ed.flush()
			continue
		}
		tab := ed.tab
		ed.tab = false
		if (b >= 0x80 || len(ed.pend) > 0) && ed.utf8(b) {
			ed.flush()
			continue
		}
		switch {
		case b == '\r' || b == '\n':
			ed.out("\r\n")
			l.sawCR = b == '\r'
			return string(ed.line), nil
		case b == 0x7f || b == 0x08:
			ed.backspace()
		case b == 0x01: // Ctrl-A
			ed.home()
		case b == 0x05: // Ctrl-E
			ed.end()
		case b == 0x02: // Ctrl-B
			ed.left()
		case b == 0x06: // Ctrl-F
			ed.right()
		case b == 0x15: // Ctrl-U
			ed.kill(0, ed.cur)
		case b == 0x0b: // Ctrl-K
			ed.kill(ed.cur, len(ed.line))
		case b == 0x17: // Ctrl-W
			ed.kill(ed.wordStart(), ed.cur)
		case b == 0x10: // Ctrl-P
			ed.escape("\x1b[A")
		case b == 0x0e: // Ctrl-N
			ed.escape("\x1b[B")
		case b == 0x0c: // Ctrl-L
			ed.redraw("\x1b[H\x1b[2J")
		case b == 0x09:
			ed.completeWord(tab)
		case b == 0x12: // Ctrl-R: no search here
			ed.out("\a")
		case b == 0x03:
			ed.out("^C\r\n")
			return "", errShellInterrupt
		case b == 0x04:
			if len(ed.line) == 0 {
				return "", io.EOF
			}
			ed.deleteChar()
		case b == 0x1b:
			l.escLen, l.escCSI, l.escSS3 = 1, false, false
			l.esc[0] = b
		case b < 0x20:
			// Dropped.
		default:
			ed.insert([]byte{b})
		}
		ed.flush()
	}
}

// readSecret reads a password: no echo, and no editing but backspace,
// Ctrl-U, Ctrl-C and Ctrl-D on an empty line.
func (l *lineReader) readSecret() (string, error) {
	line := make([]byte, 0, 64)
	for {
		b, err := l.next()
		if err != nil {
			return "", io.EOF
		}
		if l.sawCR {
			l.sawCR = false
			if b == '\n' {
				continue
			}
		}
		if l.escLen > 0 {
			l.swallowEscape(b)
			continue
		}
		switch {
		case b == '\r' || b == '\n':
			_, _ = io.WriteString(l.echo, "\r\n")
			l.sawCR = b == '\r'
			return string(line), nil
		case b == 0x7f || b == 0x08:
			if len(line) > 0 {
				_, size := utf8.DecodeLastRune(line)
				line = line[:len(line)-size]
			}
		case b == 0x15:
			line = line[:0]
		case b == 0x03:
			_, _ = io.WriteString(l.echo, "^C\r\n")
			return "", errShellInterrupt
		case b == 0x04:
			if len(line) == 0 {
				return "", io.EOF
			}
		case b == 0x1b:
			l.escLen, l.escCSI, l.escSS3 = 1, false, false
		case b < 0x20:
		default:
			if len(line) < shellMaxLine {
				line = append(line, b)
			}
		}
	}
}

// swallowEscape takes b as part of the escape sequence being read: after
// ESC, '[' starts a CSI sequence ended by a byte from 0x40 to 0x7e, 'O' an
// SS3 sequence of one more byte, another ESC starts over, and anything else
// ends it. No sequence is longer than shellMaxEscape bytes. When the
// sequence ends it is answered whole (done), to be acted on or dropped.
func (l *lineReader) swallowEscape(b byte) (seq string, done bool) {
	if l.escLen < len(l.esc) {
		l.esc[l.escLen] = b
	}
	l.escLen++
	end := false
	switch {
	case l.escCSI:
		end = b >= 0x40 && b <= 0x7e
	case l.escSS3:
		end = true
	case b == '[':
		l.escCSI = true
	case b == 'O':
		l.escSS3 = true
	case b == 0x1b:
		l.escLen = 1
	default:
		end = true
	}
	if end || l.escLen >= shellMaxEscape {
		n := min(l.escLen, len(l.esc))
		seq = string(l.esc[:n])
		if !end {
			seq = "" // cut: nothing to act on
		}
		l.escLen, l.escCSI, l.escSS3 = 0, false, false
		return seq, true
	}
	return "", false
}
