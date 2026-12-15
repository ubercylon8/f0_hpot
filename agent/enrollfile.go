// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"unicode/utf8"
)

// The enrol file is what --enroll-file reads: the console's address and a
// one-time enrolment token, written by the operator's tooling (a package's
// /etc/f0-deception-agent/enroll.env, the file an MSI's ENROLL_TOKEN_FILE
// names), so the token is never on a command line. It is data, never
// code: no shell reads it, and this parser takes nothing from it but the
// two values.
//
// The format: UTF-8, LF or CRLF line endings, at most maxEnrollFileBytes.
// Blank lines and lines starting with # are ignored. Every other line is
// KEY=VALUE, the key exactly enrollKeyServer (optional when --server is
// given) or enrollKeyToken (required), each at most once. A value is taken
// as written: no quote is stripped and nothing is expanded, so a value
// holding a quote, $, a backtick, a backslash, whitespace, a control or a
// non-ASCII character is refused rather than misread (neither a token nor
// a URL holds one). A refusal names the line and the problem, never a
// value. The agent never writes or removes the file: whoever wrote it does.
const (
	maxEnrollFileBytes = 4096
	enrollKeyServer    = "F0_AGENT_SERVER"
	enrollKeyToken     = "F0_AGENT_ENROLL_TOKEN"
)

// readEnrollFile reads the enrol file at path: the server ("" when the file
// has no enrollKeyServer line) and the token. On Unix the file must be a
// regular file, not a symbolic link, owned by root or the account the agent
// runs as, and neither readable nor writable by group or others.
func readEnrollFile(path string) (server, token string, err error) {
	data, err := readEnrollFileBytes(path)
	if err == nil {
		server, token, err = parseEnrollFile(data)
	}
	if err != nil {
		return "", "", fmt.Errorf("enroll file %s: %w", path, err)
	}
	return server, token, nil
}

// readEnrollFileBytes is the content of the file at path, read only once
// it is known to be a regular file this account alone may reach, and at
// most maxEnrollFileBytes of it.
func readEnrollFileBytes(path string) ([]byte, error) {
	named, err := os.Lstat(path)
	if err != nil {
		return nil, pathErr(err)
	}
	if named.Mode()&fs.ModeSymlink != 0 {
		return nil, errors.New("is a symbolic link; give the path of the file itself")
	}
	if !named.Mode().IsRegular() {
		return nil, errors.New("is not a regular file")
	}
	// Defence in depth against a file swapped in between the Lstat and the
	// open (the Lstat above already refuses a link or anything not a
	// regular file at the path): enrollOpenFlags keep a link from being
	// followed and a FIFO from blocking the open (Unix), and SameFile below
	// makes what was opened what was checked.
	f, err := os.OpenFile(path, os.O_RDONLY|enrollOpenFlags, 0)
	if err != nil {
		return nil, pathErr(err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, pathErr(err)
	}
	if !opened.Mode().IsRegular() || !os.SameFile(named, opened) {
		return nil, errors.New("changed while it was opened")
	}
	if err := checkEnrollFileAccess(opened); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxEnrollFileBytes+1))
	if err != nil {
		return nil, pathErr(err)
	}
	if len(data) > maxEnrollFileBytes {
		return nil, fmt.Errorf("is over %d bytes", maxEnrollFileBytes)
	}
	return data, nil
}

// pathErr is err without the path an *fs.PathError repeats (the caller
// names the file), and "does not exist" for a missing file.
func pathErr(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("does not exist")
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// enrollFileAccess is the Unix rule for the enrol file: owned by root or by
// me, the account the agent runs as, and no permission for group or others
// (it holds a token).
func enrollFileAccess(owner, me uint32, perm fs.FileMode) error {
	if owner != 0 && owner != me {
		return fmt.Errorf("is owned by uid %d, neither root nor the account the agent runs as (uid %d)", owner, me)
	}
	if perm&0o077 != 0 {
		return fmt.Errorf("has mode %04o, which lets group or others reach it, and it holds an enrolment token; make it 0600", uint32(perm.Perm()))
	}
	return nil
}

// parseEnrollFile is the server and token of an enrol file's content.
func parseEnrollFile(data []byte) (server, token string, err error) {
	// Windows editors may start a UTF-8 file with a byte-order mark, which
	// would otherwise make line 1's key unknown.
	if strings.HasPrefix(string(data), "\uFEFF") {
		return "", "", errors.New("starts with a byte-order mark; save it as UTF-8 without one")
	}
	seen := map[string]int{} // key: the line it was on
	for i, line := range strings.Split(string(data), "\n") {
		n := i + 1
		line = strings.TrimSuffix(line, "\r")
		if strings.IndexByte(line, 0) >= 0 {
			return "", "", fmt.Errorf("line %d holds a NUL byte", n)
		}
		if !utf8.ValidString(line) {
			return "", "", fmt.Errorf("line %d is not valid UTF-8", n)
		}
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return "", "", fmt.Errorf("line %d is not KEY=VALUE: it has no =", n)
		}
		if key != enrollKeyServer && key != enrollKeyToken {
			// Not named: a mangled line may hold part of the token.
			return "", "", fmt.Errorf("line %d has an unknown key; the keys are %s and %s, written exactly so", n, enrollKeyServer, enrollKeyToken)
		}
		if first, dup := seen[key]; dup {
			return "", "", fmt.Errorf("line %d gives %s again (it is on line %d too)", n, key, first)
		}
		seen[key] = n
		if why := enrollValueProblem(value); why != "" {
			return "", "", fmt.Errorf("line %d: the value of %s %s", n, key, why)
		}
		if key == enrollKeyServer {
			server = value
		} else {
			token = value
		}
	}
	if token == "" {
		return "", "", fmt.Errorf("has no %s line", enrollKeyToken)
	}
	return server, token, nil
}

// enrollValueProblem says what is wrong with an enrol file's value, "" when
// nothing is.
func enrollValueProblem(v string) string {
	switch {
	case v == "":
		return "is empty"
	case strings.TrimSpace(v) != v:
		return "has whitespace around it; values are taken as written"
	case strings.ContainsAny(v, "\"'$`\\"):
		return "holds a quote, $, backtick or backslash; values are taken as written, with no quotes and nothing expanded"
	}
	for _, r := range v {
		if r <= ' ' || r > '~' {
			return "holds a space, a control or a non-ASCII character"
		}
	}
	return ""
}

// enrollServer is the server an enrolment from a file goes to: --server's
// (flagServer) or the file's, which must agree when both are given.
func enrollServer(flagServer, fileServer string) (string, error) {
	switch {
	case flagServer != "" && fileServer != "" && flagServer != fileServer:
		// Neither is named: a URL may carry userinfo.
		return "", fmt.Errorf("--server and the enroll file's %s differ; give one of them, or the same in both", enrollKeyServer)
	case flagServer != "":
		return flagServer, nil
	case fileServer != "":
		return fileServer, nil
	}
	return "", fmt.Errorf("no server: the enroll file has no %s line and no --server was given", enrollKeyServer)
}
