// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"strconv"
	"strings"
)

// bash's $((...)) for what scripts use it for: + - * / %, unary + and -,
// parentheses, decimal integers and the session's variables, in 64 bits
// (wrapping, as bash's). Nothing else is worked out.

// shellMaxArith bounds an expression's bytes.
const shellMaxArith = 128

// shellArith reads one expression.
type shellArith struct {
	e    *shellEnv
	expr string
	s    string // what is left to read
	err  string
}

// arith answers expr's value, or bash's message when it fails.
func (e *shellEnv) arith(expr string) (int64, string) {
	a := &shellArith{e: e, expr: expr, s: expr}
	v := a.sum()
	if a.err == "" {
		if rest := strings.TrimSpace(a.s); rest != "" {
			a.fail("syntax error: invalid arithmetic operator", rest)
		}
	}
	if a.err != "" {
		return 0, a.err
	}
	return v, ""
}

// fail records the first error: bash's "expr: what (error token is
// "token")".
func (a *shellArith) fail(what, token string) {
	if a.err == "" {
		a.err = strings.TrimSpace(a.expr) + ": " + what + " (error token is \"" + token + "\")"
	}
}

func (a *shellArith) skip() { a.s = strings.TrimLeft(a.s, " \t\n") }

// sum is term (('+'|'-') term)*.
func (a *shellArith) sum() int64 {
	v := a.term()
	for a.err == "" {
		a.skip()
		if a.s == "" || (a.s[0] != '+' && a.s[0] != '-') {
			return v
		}
		op := a.s[0]
		a.s = a.s[1:]
		w := a.term()
		if op == '+' {
			v += w
		} else {
			v -= w
		}
	}
	return v
}

// term is unary (('*'|'/'|'%') unary)*.
func (a *shellArith) term() int64 {
	v := a.unary()
	for a.err == "" {
		a.skip()
		if a.s == "" || strings.IndexByte("*/%", a.s[0]) < 0 {
			return v
		}
		op := a.s[0]
		a.s = a.s[1:]
		a.skip()
		at := a.s
		w := a.unary()
		if a.err != "" {
			return 0
		}
		switch {
		case op == '*':
			v *= w
		case w == 0:
			token := strings.TrimSpace(at[:len(at)-len(a.s)])
			if rest := strings.TrimSpace(a.s); rest != "" {
				token = rest
			}
			a.fail("division by 0", token)
			return 0
		case op == '/':
			v /= w
		default:
			v %= w
		}
	}
	return v
}

// unary is ('+'|'-') unary, or a primary.
func (a *shellArith) unary() int64 {
	a.skip()
	if a.s != "" && (a.s[0] == '+' || a.s[0] == '-') {
		op := a.s[0]
		a.s = a.s[1:]
		v := a.unary()
		if op == '-' {
			return -v
		}
		return v
	}
	return a.primary()
}

// primary is a number, a variable, or a parenthesised sum.
func (a *shellArith) primary() int64 {
	a.skip()
	if a.s == "" {
		token := strings.TrimSpace(a.expr)
		if token != "" {
			token = token[len(token)-1:]
		}
		a.fail("syntax error: operand expected", token)
		return 0
	}
	c := a.s[0]
	switch {
	case c == '(':
		a.s = a.s[1:]
		v := a.sum()
		a.skip()
		if a.err != "" {
			return 0
		}
		if a.s == "" || a.s[0] != ')' {
			a.fail("missing `)'", strings.TrimSpace(a.s))
			return 0
		}
		a.s = a.s[1:]
		return v
	case c >= '0' && c <= '9':
		j := 0
		for j < len(a.s) && a.s[j] >= '0' && a.s[j] <= '9' {
			j++
		}
		v, _ := strconv.ParseUint(a.s[:j], 10, 64) // past 64 bits: wraps as bash does, near enough
		a.s = a.s[j:]
		return int64(v)
	case c == '$' || c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		s := strings.TrimPrefix(a.s, "$")
		j := 0
		for j < len(s) && (s[j] == '_' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9') {
			j++
		}
		if j == 0 {
			a.fail("syntax error: operand expected", strings.TrimSpace(a.s))
			return 0
		}
		name := s[:j]
		a.s = s[j:]
		value, _ := a.e.lookupVar(name)
		v, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			return 0 // an unset or non-numeric variable is 0
		}
		return v
	}
	a.fail("syntax error: operand expected", strings.TrimSpace(a.s))
	return 0
}
