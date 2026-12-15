// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

import (
	"strings"
)

// bash's $((...)) for what scripts use it for: + - * / % and **, unary +
// and -, parentheses, decimal integers and the session's variables, in 64
// bits (wrapping, as bash's). Nothing else is worked out.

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

// term is power (('*'|'/'|'%') power)*.
func (a *shellArith) term() int64 {
	v := a.power()
	for a.err == "" {
		a.skip()
		if a.s == "" || strings.IndexByte("*/%", a.s[0]) < 0 {
			return v
		}
		op := a.s[0]
		a.s = a.s[1:]
		a.skip()
		at := a.s
		w := a.power()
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

// power is unary ('**' power)?: right to left, below the unary signs, as
// in bash (-2**2 is 4). A negative exponent is bash's error.
func (a *shellArith) power() int64 {
	v := a.unary()
	a.skip()
	if a.err != "" || !strings.HasPrefix(a.s, "**") {
		return v
	}
	a.s = a.s[2:]
	a.skip()
	at := a.s
	w := a.power()
	if a.err != "" {
		return 0
	}
	if w < 0 {
		token := strings.TrimLeft(strings.TrimSpace(at[:len(at)-len(a.s)]), "+- \t")
		if rest := strings.TrimSpace(a.s); rest != "" {
			token = rest
		}
		a.fail("exponent less than 0", token)
		return 0
	}
	// By squaring, wrapping in 64 bits.
	r := int64(1)
	for ; w > 0; w >>= 1 {
		if w&1 == 1 {
			r *= v
		}
		v *= v
	}
	return r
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
		v := shellWrapDecimal(a.s[:j])
		a.s = a.s[j:]
		return v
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
		value = strings.TrimSpace(value)
		neg := strings.HasPrefix(value, "-")
		digits := strings.TrimLeft(value, "+-")
		if digits == "" || strings.Trim(digits, "0123456789") != "" || len(value)-len(digits) > 1 {
			return 0 // an unset or non-numeric variable is 0
		}
		v := shellWrapDecimal(digits)
		if neg {
			v = -v
		}
		return v
	}
	a.fail("syntax error: operand expected", strings.TrimSpace(a.s))
	return 0
}

// shellWrapDecimal is a decimal number's value in 64 bits: past them it
// wraps, as bash's arithmetic does.
func shellWrapDecimal(digits string) int64 {
	var v uint64
	for i := 0; i < len(digits); i++ {
		v = v*10 + uint64(digits[i]-'0')
	}
	return int64(v)
}
