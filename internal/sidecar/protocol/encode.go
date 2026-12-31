// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package protocol

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

type response struct {
	V        int        `json:"v"`
	ID       uint32     `json:"id"`
	OK       bool       `json:"ok"`
	Result   any        `json:"result,omitempty"`
	Error    *errorBody `json:"error,omitempty"`
	Warnings []Warning  `json:"warnings,omitempty"`
}

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// EncodeResult encodes a successful response. result must hold public data only: it goes through
// encoding/json, which copies it into strings and buffers that are not overwritten.
func EncodeResult(id uint32, result any, warnings []Warning) ([]byte, error) {
	if result == nil {
		result = Empty{}
	}
	return json.Marshal(response{V: Version, ID: id, OK: true, Result: result, Warnings: capWarnings(warnings)})
}

// EncodeError encodes an error response.
func EncodeError(id uint32, e *Error, warnings []Warning) []byte {
	b, err := json.Marshal(response{V: Version, ID: id, OK: false,
		Error: &errorBody{Code: capText(e.Code, MaxCodeBytes), Message: capText(e.Message, MaxMessageBytes)}, Warnings: capWarnings(warnings)})
	if err != nil {
		// Only strings and integers are marshalled; this cannot fail.
		panic(err)
	}
	return b
}

// MaxSecretChars is the longest revealed secret. Hex keys are 64 characters, WIF 52.
const MaxSecretChars = 256

// ErrSecretNotASCII is returned by EncodeSecret for a secret that is not 1 to MaxSecretChars
// letters and digits, the only form the main process accepts.
var ErrSecretNotASCII = errors.New("secret is not printable ASCII")

// EncodeSecret encodes the response to reveal by hand into a single buffer, so the secret is
// copied only into the returned slice, which the caller overwrites once it has been written. The
// secret must be letters and digits (hex and WIF are), so it needs no escaping.
func EncodeSecret(id uint32, secret []byte) ([]byte, error) {
	if len(secret) == 0 || len(secret) > MaxSecretChars {
		return nil, ErrSecretNotASCII
	}
	for _, c := range secret {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
			return nil, ErrSecretNotASCII
		}
	}
	const (
		head = `{"v":1,"id":`
		mid  = `,"ok":true,"result":{"secret":"`
		tail = `"}}`
	)
	idText := strconv.FormatUint(uint64(id), 10)
	b := make([]byte, 0, len(head)+len(idText)+len(mid)+len(secret)+len(tail))
	b = append(b, head...)
	b = append(b, idText...)
	b = append(b, mid...)
	b = append(b, secret...)
	b = append(b, tail...)
	return b, nil
}

// Lengths of error and warning texts in responses. The main process refuses longer ones.
const (
	MaxMessageBytes = 4096
	MaxCodeBytes    = 64
)

// capText cuts s to at most max bytes, at a character boundary. A byte count bounds the UTF-16
// length the main process measures.
func capText(s string, max int) string {
	// encoding/json would turn each invalid byte into U+FFFD (3 bytes) after the cut; do it first.
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= max {
		return s
	}
	cut := max - len("...")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func capWarnings(ws []Warning) []Warning {
	if ws == nil {
		return nil
	}
	out := make([]Warning, len(ws))
	for i, w := range ws {
		out[i] = Warning{Code: capText(w.Code, MaxCodeBytes), Message: capText(w.Message, MaxMessageBytes)}
		if out[i].Code == "" {
			out[i].Code = "warning"
		}
	}
	return out
}
