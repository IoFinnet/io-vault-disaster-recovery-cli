// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package protocol

import (
	"bytes"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// A request body is parsed by this scanner, not by encoding/json, for two reasons:
//
//   - encoding/json copies what it reads: its decoder buffers the input, Token returns strings, and
//     RawMessage copies values. A mnemonic or password, even base64-encoded, would be left in
//     several heap copies that cannot be overwritten. The scanner only records where each value is
//     in the body; a secret is decoded straight from there.
//   - encoding/json silently accepts what the protocol refuses: duplicate keys, invalid UTF-8 and
//     lone UTF-16 surrogates (both replaced with U+FFFD), keys matched without regard to case.

type kind uint8

const (
	kindObject kind = iota + 1
	kindArray
	kindString
	kindNumber
	kindLiteral // true, false or null
)

// node is one JSON value. raw is its bytes in the request body, quotes included for a string.
type node struct {
	kind    kind
	raw     []byte
	escaped bool     // a string that holds a backslash escape
	members []member // object members, in order
	elems   []node   // array elements
}

type member struct {
	key string
	val node
}

type scanner struct {
	b     []byte
	i     int
	depth int
}

// scan parses a request body into nodes. The top-level value must be an object.
func scan(body []byte) (node, *Error) {
	if !utf8.Valid(body) {
		return node{}, ProtocolError(CodeBadJSON, "body is not valid UTF-8")
	}
	s := &scanner{b: body}
	s.ws()
	if s.i >= len(s.b) {
		return node{}, ProtocolError(CodeBadJSON, "body is empty")
	}
	if s.b[s.i] != '{' {
		return node{}, ProtocolError(CodeBadJSON, "body is not a JSON object")
	}
	n, err := s.value()
	if err != nil {
		return node{}, err
	}
	s.ws()
	if s.i != len(s.b) {
		return node{}, ProtocolError(CodeBadJSON, "data after the request object")
	}
	return n, nil
}

func (s *scanner) ws() {
	for s.i < len(s.b) {
		switch s.b[s.i] {
		case ' ', '\t', '\n', '\r':
			s.i++
		default:
			return
		}
	}
}

func (s *scanner) invalid() *Error {
	return ProtocolError(CodeBadJSON, "body is not valid JSON")
}

func (s *scanner) value() (node, *Error) {
	if s.i >= len(s.b) {
		return node{}, s.invalid()
	}
	switch c := s.b[s.i]; {
	case c == '{':
		return s.object()
	case c == '[':
		return s.array()
	case c == '"':
		return s.str()
	case c == '-' || (c >= '0' && c <= '9'):
		return s.number()
	default:
		for _, lit := range [][]byte{[]byte("true"), []byte("false"), []byte("null")} {
			if bytes.HasPrefix(s.b[s.i:], lit) {
				start := s.i
				s.i += len(lit)
				return node{kind: kindLiteral, raw: s.b[start:s.i]}, nil
			}
		}
		return node{}, s.invalid()
	}
}

func (s *scanner) enter() *Error {
	s.depth++
	if s.depth > MaxDepth {
		return ProtocolError(CodeBadJSON, "nesting deeper than %d levels", MaxDepth)
	}
	return nil
}

func (s *scanner) object() (node, *Error) {
	if err := s.enter(); err != nil {
		return node{}, err
	}
	start := s.i
	s.i++ // {
	n := node{kind: kindObject}
	seen := map[string]struct{}{}
	s.ws()
	if s.i < len(s.b) && s.b[s.i] == '}' {
		s.i++
		s.depth--
		n.raw = s.b[start:s.i]
		return n, nil
	}
	for {
		s.ws()
		if s.i >= len(s.b) || s.b[s.i] != '"' {
			return node{}, s.invalid()
		}
		kn, err := s.str()
		if err != nil {
			return node{}, err
		}
		key, ok := unescape(kn)
		if !ok {
			return node{}, ProtocolError(CodeBadJSON, "invalid escape in a key")
		}
		// Keys are compared after unescaping, so "\u0069d" is a duplicate of "id".
		if _, dup := seen[key]; dup {
			return node{}, ProtocolError(CodeBadJSON, "duplicate key %q", truncate(key))
		}
		seen[key] = struct{}{}
		s.ws()
		if s.i >= len(s.b) || s.b[s.i] != ':' {
			return node{}, s.invalid()
		}
		s.i++
		s.ws()
		v, err := s.value()
		if err != nil {
			return node{}, err
		}
		n.members = append(n.members, member{key: key, val: v})
		s.ws()
		if s.i >= len(s.b) {
			return node{}, s.invalid()
		}
		if s.b[s.i] == ',' {
			s.i++
			continue
		}
		if s.b[s.i] == '}' {
			s.i++
			s.depth--
			n.raw = s.b[start:s.i]
			return n, nil
		}
		return node{}, s.invalid()
	}
}

func (s *scanner) array() (node, *Error) {
	if err := s.enter(); err != nil {
		return node{}, err
	}
	start := s.i
	s.i++ // [
	n := node{kind: kindArray}
	s.ws()
	if s.i < len(s.b) && s.b[s.i] == ']' {
		s.i++
		s.depth--
		n.raw = s.b[start:s.i]
		return n, nil
	}
	for {
		s.ws()
		v, err := s.value()
		if err != nil {
			return node{}, err
		}
		n.elems = append(n.elems, v)
		s.ws()
		if s.i >= len(s.b) {
			return node{}, s.invalid()
		}
		if s.b[s.i] == ',' {
			s.i++
			continue
		}
		if s.b[s.i] == ']' {
			s.i++
			s.depth--
			n.raw = s.b[start:s.i]
			return n, nil
		}
		return node{}, s.invalid()
	}
}

// str scans a string, checking its escapes, lone UTF-16 surrogates included. Unescaping happens
// in unescape, only for the strings that are read as text.
func (s *scanner) str() (node, *Error) {
	start := s.i
	s.i++ // "
	n := node{kind: kindString}
	for s.i < len(s.b) {
		c := s.b[s.i]
		switch {
		case c == '"':
			s.i++
			n.raw = s.b[start:s.i]
			return n, nil
		case c < 0x20:
			return node{}, ProtocolError(CodeBadJSON, "control character in a string")
		case c == '\\':
			n.escaped = true
			if s.i+1 >= len(s.b) {
				return node{}, s.invalid()
			}
			switch s.b[s.i+1] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				s.i += 2
			case 'u':
				if s.i+6 > len(s.b) || !isHex4(s.b[s.i+2:s.i+6]) {
					return node{}, s.invalid()
				}
				r := hexVal(s.b[s.i+2 : s.i+6])
				s.i += 6
				if !utf16.IsSurrogate(r) {
					break
				}
				// A high surrogate must be followed by a low one, and a low one never comes alone.
				if r >= 0xdc00 || s.i+6 > len(s.b) || s.b[s.i] != '\\' || s.b[s.i+1] != 'u' ||
					!isHex4(s.b[s.i+2:s.i+6]) {
					return node{}, ProtocolError(CodeBadJSON, "lone UTF-16 surrogate in a string")
				}
				if lo := hexVal(s.b[s.i+2 : s.i+6]); lo < 0xdc00 || lo > 0xdfff {
					return node{}, ProtocolError(CodeBadJSON, "lone UTF-16 surrogate in a string")
				}
				s.i += 6
			default:
				return node{}, s.invalid()
			}
		default:
			s.i++
		}
	}
	return node{}, s.invalid()
}

// number scans a JSON number: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
func (s *scanner) number() (node, *Error) {
	start := s.i
	digits := func() int {
		n := 0
		for s.i < len(s.b) && s.b[s.i] >= '0' && s.b[s.i] <= '9' {
			s.i++
			n++
		}
		return n
	}
	if s.b[s.i] == '-' {
		s.i++
	}
	if s.i < len(s.b) && s.b[s.i] == '0' {
		s.i++
	} else if digits() == 0 {
		return node{}, s.invalid()
	}
	if s.i < len(s.b) && s.b[s.i] == '.' {
		s.i++
		if digits() == 0 {
			return node{}, s.invalid()
		}
	}
	if s.i < len(s.b) && (s.b[s.i] == 'e' || s.b[s.i] == 'E') {
		s.i++
		if s.i < len(s.b) && (s.b[s.i] == '+' || s.b[s.i] == '-') {
			s.i++
		}
		if digits() == 0 {
			return node{}, s.invalid()
		}
	}
	return node{kind: kindNumber, raw: s.b[start:s.i]}, nil
}

func isHex4(b []byte) bool {
	for _, c := range b {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func hexVal(b []byte) rune {
	var r rune
	for _, c := range b {
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			r |= rune(c-'a') + 10
		default:
			r |= rune(c-'A') + 10
		}
	}
	return r
}

// unescape returns a scanned string's text. It fails on a \u escape that is not valid UTF-16: a
// lone surrogate, which encoding/json would turn into U+FFFD.
func unescape(n node) (string, bool) {
	body := n.raw[1 : len(n.raw)-1]
	if !n.escaped {
		return string(body), true
	}
	var sb strings.Builder
	for i := 0; i < len(body); {
		c := body[i]
		if c != '\\' {
			sb.WriteByte(c)
			i++
			continue
		}
		switch body[i+1] {
		case '"', '\\', '/':
			sb.WriteByte(body[i+1])
		case 'b':
			sb.WriteByte('\b')
		case 'f':
			sb.WriteByte('\f')
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 't':
			sb.WriteByte('\t')
		case 'u':
			r := hexVal(body[i+2 : i+6])
			i += 6
			switch {
			case utf16.IsSurrogate(r) && r < 0xdc00:
				// A high surrogate must be followed by a low one.
				if i+6 > len(body) || body[i] != '\\' || body[i+1] != 'u' {
					return "", false
				}
				lo := hexVal(body[i+2 : i+6])
				if lo < 0xdc00 || lo > 0xdfff {
					return "", false
				}
				sb.WriteRune(utf16.DecodeRune(r, lo))
				i += 6
			case utf16.IsSurrogate(r):
				return "", false
			default:
				sb.WriteRune(r)
			}
			continue
		}
		i += 2
	}
	return sb.String(), true
}
