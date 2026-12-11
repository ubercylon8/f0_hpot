// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"errors"
	"io"
	"unicode/utf8"
)

// The shell's line reading, written by hand: a few editing keys, the rest
// of what a terminal sends consumed and dropped. Nothing here grows past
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
	// dropping is set while the rest of a character that did not fit is
	// arriving.
	dropping bool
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
	line := make([]byte, 0, 64)
	echo := func(s string) {
		_, _ = io.WriteString(l.echo, s)
	}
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
			echo("\r\n")
			l.sawCR = b == '\r'
			return string(line), nil
		case b == 0x7f || b == 0x08:
			if len(line) > 0 {
				_, size := utf8.DecodeLastRune(line)
				line = line[:len(line)-size]
				if !noEcho {
					echo("\b \b")
				}
			}
		case b == 0x15:
			if !noEcho {
				for n := utf8.RuneCount(line); n > 0; n-- {
					echo("\b \b")
				}
			}
			line = line[:0]
		case b == 0x03:
			echo("^C\r\n")
			return "", errShellInterrupt
		case b == 0x04:
			if len(line) == 0 {
				return "", io.EOF
			}
		case b == 0x1b:
			l.escLen, l.escCSI, l.escSS3 = 1, false, false
		case b < 0x20:
			// Dropped.
		default:
			if l.dropping && b >= 0x80 && b < 0xc0 {
				continue
			}
			l.dropping = false
			if !l.fits(line, b) {
				l.dropping = b >= 0xc0
				continue
			}
			line = append(line, b)
			if !noEcho {
				_, _ = l.echo.Write([]byte{b})
			}
		}
	}
}

// fits reports whether b may join line: it keeps the line within
// shellMaxLine bytes, and the first byte of a character goes in only when
// the whole character will fit.
func (l *lineReader) fits(line []byte, b byte) bool {
	room := shellMaxLine - len(line)
	switch {
	case b >= 0xf0 && b < 0xf8:
		return room >= 4
	case b >= 0xe0 && b < 0xf0:
		return room >= 3
	case b >= 0xc0 && b < 0xe0:
		return room >= 2
	}
	return room >= 1
}

// swallowEscape takes b as part of the escape sequence being read: after
// ESC, '[' starts a CSI sequence ended by a byte from 0x40 to 0x7e, 'O' an
// SS3 sequence of one more byte, another ESC starts over, and anything else
// ends it. No sequence is longer than shellMaxEscape bytes.
func (l *lineReader) swallowEscape(b byte) {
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
		l.escLen, l.escCSI, l.escSS3 = 0, false, false
	}
}
