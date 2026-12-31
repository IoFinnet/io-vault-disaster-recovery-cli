// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package protocol

import (
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"
)

// DecodeRequest decodes and checks one request body, parsed with the scanner in scan.go. It returns
// the request, or a fatal *Error and the request id when the id could be read before the problem
// was found (0 otherwise), so the error response can carry it.
//
// The body is not kept: secrets in it are base64-decoded into fresh byte slices, and the caller
// overwrites the body once this returns.
func DecodeRequest(body []byte) (*Request, uint32, *Error) {
	root, err := scan(body)
	if err != nil {
		return nil, 0, err
	}
	fields := root.fields()

	// The id first, so later errors can name the request.
	var id uint32
	if raw, ok := fields["id"]; ok {
		n, ok := parseInt(raw, 1, MaxRequestID)
		if !ok {
			return nil, 0, ProtocolError(CodeBadEnvelope, "id must be an integer from 1 to %d", MaxRequestID)
		}
		id = uint32(n)
	} else {
		return nil, 0, ProtocolError(CodeBadEnvelope, "id is missing")
	}
	if err := onlyKeys(fields, CodeBadEnvelope, "the envelope", "v", "id", "op", "args"); err != nil {
		return nil, id, err
	}
	rawV, ok := fields["v"]
	if !ok {
		return nil, id, ProtocolError(CodeBadEnvelope, "v is missing")
	}
	v, ok := parseInt(rawV, 0, MaxRequestID)
	if !ok {
		if isDigits(rawV) {
			// A whole number, just too large to be any version.
			return nil, id, ProtocolError(CodeUnsupportedVersion, "protocol version %s is not supported", truncate(string(rawV.raw)))
		}
		return nil, id, ProtocolError(CodeBadEnvelope, "v must be a non-negative integer")
	}
	if v != Version {
		return nil, id, ProtocolError(CodeUnsupportedVersion, "protocol version %d is not supported", v)
	}
	rawOp, ok := fields["op"]
	if !ok {
		return nil, id, ProtocolError(CodeBadEnvelope, "op is missing")
	}
	op, ok := parseString(rawOp)
	if !ok {
		return nil, id, ProtocolError(CodeBadEnvelope, "op must be a string")
	}
	rawArgs, ok := fields["args"]
	if !ok {
		return nil, id, ProtocolError(CodeBadEnvelope, "args is missing")
	}
	if rawArgs.kind != kindObject {
		return nil, id, ProtocolError(CodeBadEnvelope, "args must be an object")
	}

	decode, known := decoders[op]
	if !known {
		return nil, id, ProtocolError(CodeUnknownOp, "unknown operation %q", truncate(op))
	}
	a, err := decode(rawArgs.fields())
	if err != nil {
		return nil, id, err
	}
	return &Request{ID: id, Op: op, Args: a}, id, nil
}

// fields returns an object's members by key. scan has already refused duplicate keys.
func (n node) fields() map[string]node {
	m := make(map[string]node, len(n.members))
	for _, mb := range n.members {
		m[mb.key] = mb.val
	}
	return m
}

// decoders decodes and checks each operation's arguments.
var decoders = map[string]func(map[string]node) (any, *Error){
	OpHello:       decodeHello,
	OpAddInputs:   decodeAddInputs,
	OpSetMnemonic: decodeSetMnemonic,
	OpAddKeyFile:  decodeAddKeyFile,
	OpVerify:      decodeVerify,
	OpRecover:     decodeRecover,
	OpReveal:      decodeReveal,
	OpExport:      decodeExport,
	OpCancel:      decodeCancel,
	OpReset:       decodeReset,
}

func decodeHello(a map[string]node) (any, *Error) {
	if err := onlyKeys(a, CodeBadArgs, OpHello, "versions"); err != nil {
		return nil, err
	}
	elems, err := requiredArray(a, OpHello, "versions", 1, MaxVersions)
	if err != nil {
		return nil, err
	}
	out := &HelloArgs{Versions: make([]int, 0, len(elems))}
	for _, e := range elems {
		n, ok := parseInt(e, 1, MaxRequestID)
		if !ok {
			return nil, badArgs(OpHello, "versions must hold integers from 1 to %d", MaxRequestID)
		}
		out.Versions = append(out.Versions, int(n))
	}
	return out, nil
}

func decodeVerify(a map[string]node) (any, *Error) {
	if err := onlyKeys(a, CodeBadArgs, OpVerify); err != nil {
		return nil, err
	}
	return &VerifyArgs{}, nil
}

func decodeReset(a map[string]node) (any, *Error) {
	if err := onlyKeys(a, CodeBadArgs, OpReset); err != nil {
		return nil, err
	}
	return &ResetArgs{}, nil
}

func decodeAddInputs(a map[string]node) (any, *Error) {
	if err := onlyKeys(a, CodeBadArgs, OpAddInputs, "paths"); err != nil {
		return nil, err
	}
	elems, err := requiredArray(a, OpAddInputs, "paths", 1, MaxPathsPerAdd)
	if err != nil {
		return nil, err
	}
	out := &AddInputsArgs{Paths: make([]string, 0, len(elems))}
	for _, e := range elems {
		p, err := pathValue(OpAddInputs, "paths", e)
		if err != nil {
			return nil, err
		}
		out.Paths = append(out.Paths, p)
	}
	return out, nil
}

func decodeSetMnemonic(a map[string]node) (any, *Error) {
	if err := onlyKeys(a, CodeBadArgs, OpSetMnemonic, "input", "mnemonic"); err != nil {
		return nil, err
	}
	input, err := requiredID(a, OpSetMnemonic, "input")
	if err != nil {
		return nil, err
	}
	m, err := requiredSecret(a, OpSetMnemonic, "mnemonic", MaxMnemonicBytes)
	if err != nil {
		return nil, err
	}
	return &SetMnemonicArgs{Input: input, Mnemonic: m}, nil
}

func decodeAddKeyFile(a map[string]node) (any, *Error) {
	if err := onlyKeys(a, CodeBadArgs, OpAddKeyFile, "path"); err != nil {
		return nil, err
	}
	raw, ok := a["path"]
	if !ok {
		return nil, badArgs(OpAddKeyFile, "path is missing")
	}
	p, err := pathValue(OpAddKeyFile, "path", raw)
	if err != nil {
		return nil, err
	}
	return &AddKeyFileArgs{Path: p}, nil
}

func decodeRecover(a map[string]node) (any, *Error) {
	if err := onlyKeys(a, CodeBadArgs, OpRecover, "vault", "requestId", "threshold"); err != nil {
		return nil, err
	}
	out := &RecoverArgs{}
	raw, ok := a["vault"]
	if !ok {
		return nil, badArgs(OpRecover, "vault is missing")
	}
	var err *Error
	if out.Vault, err = asciiValue(OpRecover, "vault", raw, MaxVaultIDBytes); err != nil {
		return nil, err
	}
	if raw, ok := a["requestId"]; ok {
		if out.RequestID, err = asciiValue(OpRecover, "requestId", raw, MaxRequestIDBytes); err != nil {
			return nil, err
		}
	}
	if raw, ok := a["threshold"]; ok {
		n, ok := parseInt(raw, 1, MaxThreshold)
		if !ok {
			return nil, badArgs(OpRecover, "threshold must be an integer from 1 to %d", MaxThreshold)
		}
		out.Threshold = int(n)
	}
	return out, nil
}

func decodeReveal(a map[string]node) (any, *Error) {
	if err := onlyKeys(a, CodeBadArgs, OpReveal, "handle", "format"); err != nil {
		return nil, err
	}
	h, err := requiredID(a, OpReveal, "handle")
	if err != nil {
		return nil, err
	}
	f, err := requiredEnum(a, OpReveal, "format", FormatHex, FormatWIFMainnet, FormatWIFTestnet)
	if err != nil {
		return nil, err
	}
	return &RevealArgs{Handle: h, Format: f}, nil
}

func decodeExport(a map[string]node) (any, *Error) {
	if err := onlyKeys(a, CodeBadArgs, OpExport, "handle", "format", "path", "password"); err != nil {
		return nil, err
	}
	h, err := requiredID(a, OpExport, "handle")
	if err != nil {
		return nil, err
	}
	f, err := requiredEnum(a, OpExport, "format", FormatKeystoreV3)
	if err != nil {
		return nil, err
	}
	raw, ok := a["path"]
	if !ok {
		return nil, badArgs(OpExport, "path is missing")
	}
	p, err := pathValue(OpExport, "path", raw)
	if err != nil {
		return nil, err
	}
	pw, err := requiredSecret(a, OpExport, "password", MaxPasswordBytes)
	if err != nil {
		return nil, err
	}
	return &ExportArgs{Handle: h, Format: f, Path: p, Password: pw}, nil
}

func decodeCancel(a map[string]node) (any, *Error) {
	if err := onlyKeys(a, CodeBadArgs, OpCancel, "request"); err != nil {
		return nil, err
	}
	raw, ok := a["request"]
	if !ok {
		return nil, badArgs(OpCancel, "request is missing")
	}
	n, ok := parseInt(raw, 1, MaxRequestID)
	if !ok {
		return nil, badArgs(OpCancel, "request must be an integer from 1 to %d", MaxRequestID)
	}
	return &CancelArgs{Request: uint32(n)}, nil
}

// onlyKeys refuses any key not in allowed. Keys are compared exactly; encoding/json's own field
// matching ignores case, which would let "ID" stand in for "id".
func onlyKeys(m map[string]node, code, where string, allowed ...string) *Error {
	for k := range m {
		ok := false
		for _, a := range allowed {
			if k == a {
				ok = true
				break
			}
		}
		if !ok {
			if code == CodeBadArgs {
				return badArgs(where, "unknown argument %q", truncate(k))
			}
			return ProtocolError(code, "unknown field %q in %s", truncate(k), where)
		}
	}
	return nil
}

func badArgs(op, format string, args ...any) *Error {
	e := ProtocolError(CodeBadArgs, format, args...)
	e.Message = op + ": " + e.Message
	return e
}

// parseInt accepts only a plain JSON integer in [lo, hi]: no sign, fraction, exponent or leading
// zero. hi must be at most MaxRequestID.
func parseInt(n node, lo, hi uint64) (uint64, bool) {
	if n.kind != kindNumber {
		return 0, false
	}
	s := n.raw
	if len(s) == 0 || len(s) > 10 {
		return 0, false
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	// Every bound used is at most MaxRequestID (2^31-1), so 31 bits hold every accepted value, and
	// the callers' conversions to int and uint32 cannot overflow on any platform.
	v, err := strconv.ParseUint(string(s), 10, 31)
	if err != nil || v < lo || v > hi {
		return 0, false
	}
	return v, true
}

// isDigits reports whether n is a number made of digits only.
func isDigits(n node) bool {
	if n.kind != kindNumber || len(n.raw) == 0 {
		return false
	}
	for _, c := range n.raw {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// parseString reads a string that is not a secret.
func parseString(n node) (string, bool) {
	if n.kind != kindString {
		return "", false
	}
	return unescape(n)
}

func requiredArray(a map[string]node, op, field string, minLen, maxLen int) ([]node, *Error) {
	raw, ok := a[field]
	if !ok {
		return nil, badArgs(op, "%s is missing", field)
	}
	if raw.kind != kindArray {
		return nil, badArgs(op, "%s must be an array", field)
	}
	elems := raw.elems
	if len(elems) < minLen || len(elems) > maxLen {
		return nil, badArgs(op, "%s must hold %d to %d items", field, minLen, maxLen)
	}
	return elems, nil
}

// pathValue checks a path's type and size. Whether it is absolute, local and readable is checked
// when it is used, as an operation error, since that depends on the machine.
func pathValue(op, field string, raw node) (string, *Error) {
	p, ok := parseString(raw)
	if !ok {
		return "", badArgs(op, "%s must be a string", field)
	}
	if len(p) == 0 || len(p) > MaxPathBytes {
		return "", badArgs(op, "%s must be 1 to %d bytes", field, MaxPathBytes)
	}
	for _, r := range p {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return "", badArgs(op, "%s contains a control character", field)
		}
	}
	return p, nil
}

// asciiValue reads a string of printable ASCII, 1 to max bytes.
func asciiValue(op, field string, raw node, max int) (string, *Error) {
	s, ok := parseString(raw)
	if !ok {
		return "", badArgs(op, "%s must be a string", field)
	}
	if len(s) == 0 || len(s) > max {
		return "", badArgs(op, "%s must be 1 to %d bytes", field, max)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return "", badArgs(op, "%s must be printable ASCII", field)
		}
	}
	return s, nil
}

// requiredID reads an input id, key file id or handle: IDHexLen lowercase hex characters.
func requiredID(a map[string]node, op, field string) (string, *Error) {
	raw, ok := a[field]
	if !ok {
		return "", badArgs(op, "%s is missing", field)
	}
	s, ok := parseString(raw)
	if !ok || !IsID(s) {
		return "", badArgs(op, "%s must be %d lowercase hex characters", field, IDHexLen)
	}
	return s, nil
}

// IsID reports whether s has the form of an input id, key file id or handle.
func IsID(s string) bool {
	if len(s) != IDHexLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func requiredEnum(a map[string]node, op, field string, values ...string) (string, *Error) {
	raw, ok := a[field]
	if !ok {
		return "", badArgs(op, "%s is missing", field)
	}
	s, ok := parseString(raw)
	if ok {
		for _, v := range values {
			if s == v {
				return s, nil
			}
		}
	}
	return "", badArgs(op, "%s must be one of %s", field, strings.Join(values, ", "))
}

// requiredSecret reads a secret: a JSON string holding standard base64 with padding, and no escape.
// The base64 text is decoded straight from the request body (which the caller overwrites) into a
// new slice; the scanner made no copy of it.
func requiredSecret(a map[string]node, op, field string, max int) ([]byte, *Error) {
	raw, ok := a[field]
	if !ok {
		return nil, badArgs(op, "%s is missing", field)
	}
	if raw.kind != kindString || raw.escaped {
		return nil, badArgs(op, "%s must be a base64 string", field)
	}
	text := raw.raw[1 : len(raw.raw)-1]
	for _, c := range text {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return nil, badArgs(op, "%s must be a base64 string", field)
		}
	}
	if base64.StdEncoding.DecodedLen(len(text)) > max+2 {
		return nil, badArgs(op, "%s must be 1 to %d bytes", field, max)
	}
	out := make([]byte, base64.StdEncoding.DecodedLen(len(text)))
	n, err := base64.StdEncoding.Strict().Decode(out, text)
	if err != nil || n == 0 || n > max {
		clear(out)
		return nil, badArgs(op, "%s must be 1 to %d bytes of base64", field, max)
	}
	// The spec sends a secret's UTF-8 bytes; base64 can carry any bytes, so check.
	if !utf8.Valid(out[:n]) {
		clear(out)
		return nil, badArgs(op, "%s is not valid UTF-8", field)
	}
	return out[:n], nil
}

// truncate shortens a value echoed in an error message.
func truncate(s string) string {
	const max = 64
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
