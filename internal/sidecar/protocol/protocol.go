// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package protocol is version 1 of the protocol between the desktop app's Electron main process and
// the Go recovery sidecar: frames on stdin and stdout, strictly decoded requests, and responses.
// docs/sidecar-protocol.md is the specification; keep the two in step.
//
// The package only decodes, checks and encodes messages. The session rules (order, handles,
// timeouts) are in package sidecar.
package protocol

import "fmt"

// Version is the only protocol version this package speaks.
const Version = 1

// Frame limits.
const (
	// MinRequestBytes is the smallest request body: "{}".
	MinRequestBytes = 2

	// MaxRequestBytes caps a request body. The largest request is add_inputs with 256 paths of up
	// to 4 KiB each before JSON escaping would push it past this; such a request is refused as a
	// bad frame, and the main process sends fewer paths at a time.
	MaxRequestBytes = 64 * 1024

	// MaxResponseBytes caps a response body. verify on a bundle with tens of thousands of vaults is
	// the largest honest response, at a few MiB.
	MaxResponseBytes = 16 * 1024 * 1024

	// MaxDepth caps nesting in a request body, objects and arrays together. The deepest honest
	// request is {"args":{"paths":["..."]}}: depth 3.
	MaxDepth = 4
)

// Field limits.
const (
	MaxPathBytes      = 4096
	MaxVaultIDBytes   = 256
	MaxRequestIDBytes = 256
	MaxMnemonicBytes  = 1024
	MaxPasswordBytes  = 1024
	MaxPathsPerAdd    = 256
	MaxVersions       = 8
	MaxThreshold      = 1000
	MaxRequestID      = 1<<31 - 1

	// IDHexLen is the length of an input id, a key file id and a handle: 16 random bytes in hex.
	IDHexLen = 32
)

// Operation names.
const (
	OpHello       = "hello"
	OpAddInputs   = "add_inputs"
	OpSetMnemonic = "set_mnemonic"
	OpAddKeyFile  = "add_key_file"
	OpVerify      = "verify"
	OpRecover     = "recover"
	OpReveal      = "reveal"
	OpExport      = "export"
	OpCancel      = "cancel"
	OpReset       = "reset"
)

// Reveal and export formats.
const (
	FormatHex        = "hex"
	FormatWIFMainnet = "wif_mainnet"
	FormatWIFTestnet = "wif_testnet"
	FormatKeystoreV3 = "keystore_v3"
)

// Protocol error codes. A protocol error ends the session.
const (
	CodeBadFrame           = "bad_frame"
	CodeBadJSON            = "bad_json"
	CodeBadEnvelope        = "bad_envelope"
	CodeUnsupportedVersion = "unsupported_version"
	CodeUnknownOp          = "unknown_op"
	CodeBadArgs            = "bad_args"
	CodeOutOfOrder         = "out_of_order"
)

// IsProtocolCode reports whether code is a protocol error code.
func IsProtocolCode(code string) bool {
	switch code {
	case CodeBadFrame, CodeBadJSON, CodeBadEnvelope, CodeUnsupportedVersion, CodeUnknownOp, CodeBadArgs, CodeOutOfOrder:
		return true
	}
	return false
}

// IsOperationCode reports whether code is an operation error code.
func IsOperationCode(code string) bool {
	switch code {
	case CodeBadPath, CodeUnsupportedInput, CodeInputLimit, CodeUnknownInput, CodeMnemonicNotNeeded,
		CodeInvalidMnemonic, CodeWrongMnemonic, CodeMnemonicRequired, CodeBadKeyFile, CodeKeyRequired, CodeWrongKey, CodeNoInputs,
		CodeUnknownVault, CodeNotEnoughShares, CodeThresholdRequired, CodeAmbiguousReshare, CodeKeyMismatch, CodeUnknownHandle,
		CodeExportExists, CodeExportFailed, CodeCancelled, CodeInternal:
		return true
	}
	return false
}

// Operation error codes. The session continues after one.
const (
	CodeBadPath           = "bad_path"
	CodeUnsupportedInput  = "unsupported_input"
	CodeInputLimit        = "input_limit"
	CodeUnknownInput      = "unknown_input"
	CodeMnemonicNotNeeded = "mnemonic_not_needed"
	CodeInvalidMnemonic   = "invalid_mnemonic"
	CodeWrongMnemonic     = "wrong_mnemonic"
	CodeMnemonicRequired  = "mnemonic_required"
	CodeBadKeyFile        = "bad_key_file"
	CodeKeyRequired       = "key_required"
	CodeWrongKey          = "wrong_key"
	CodeNoInputs          = "no_inputs"
	CodeUnknownVault      = "unknown_vault"
	CodeNotEnoughShares   = "not_enough_shares"
	CodeThresholdRequired = "threshold_required"
	CodeAmbiguousReshare  = "ambiguous_reshare"
	CodeKeyMismatch       = "key_mismatch"
	CodeUnknownHandle     = "unknown_handle"
	CodeExportExists      = "export_exists"
	CodeExportFailed      = "export_failed"
	CodeCancelled         = "cancelled"
	CodeInternal          = "internal"
)

// Error is an error response. Fatal marks a protocol error, after which the sidecar exits.
type Error struct {
	Code    string
	Message string
	Fatal   bool
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// ProtocolError returns a fatal error.
func ProtocolError(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...), Fatal: true}
}

// OpError returns an operation error, after which the session continues.
func OpError(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Request is a decoded, checked request. Args holds a pointer to the operation's argument type.
type Request struct {
	ID   uint32
	Op   string
	Args any
}

// HelloArgs are the arguments of hello.
type HelloArgs struct {
	Versions []int
}

// AddInputsArgs are the arguments of add_inputs.
type AddInputsArgs struct {
	Paths []string
}

// SetMnemonicArgs are the arguments of set_mnemonic. Mnemonic belongs to whoever handles the
// request, which overwrites it once done.
type SetMnemonicArgs struct {
	Input    string
	Mnemonic []byte
}

// AddKeyFileArgs are the arguments of add_key_file.
type AddKeyFileArgs struct {
	Path string
}

// VerifyArgs are the arguments of verify (none).
type VerifyArgs struct{}

// RecoverArgs are the arguments of recover. An empty RequestID and a zero Threshold are unset.
type RecoverArgs struct {
	Vault     string
	RequestID string
	Threshold int
}

// RevealArgs are the arguments of reveal.
type RevealArgs struct {
	Handle string
	Format string
}

// ExportArgs are the arguments of export. Password belongs to whoever handles the request, which
// overwrites it once done.
type ExportArgs struct {
	Handle   string
	Format   string
	Path     string
	Password []byte
}

// CancelArgs are the arguments of cancel.
type CancelArgs struct {
	Request uint32
}

// ResetArgs are the arguments of reset (none).
type ResetArgs struct{}

// Clear overwrites the secrets a request carries. It is safe on any request.
func (r *Request) Clear() {
	switch a := r.Args.(type) {
	case *SetMnemonicArgs:
		clear(a.Mnemonic)
	case *ExportArgs:
		clear(a.Password)
	}
}

// Warning is a note about the inputs that does not stop the operation.
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// HelloResult is the result of hello.
type HelloResult struct {
	Version          int    `json:"version"`
	Tool             string `json:"tool"`
	MaxRequestBytes  int    `json:"maxRequestBytes"`
	MaxResponseBytes int    `json:"maxResponseBytes"`
}

// Input is one input listed by add_inputs.
type Input struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Source        string `json:"source,omitempty"`
	Kind          string `json:"kind"`
	NeedsMnemonic bool   `json:"needsMnemonic"`
}

// Input kinds.
const (
	KindLegacy = "legacy"
	KindMobile = "mobile"
	KindDR     = "dr"
	KindBundle = "bundle"
)

// AddInputsResult is the result of add_inputs.
type AddInputsResult struct {
	Inputs []Input `json:"inputs"`
}

// AddKeyFileResult is the result of add_key_file.
type AddKeyFileResult struct {
	ID string `json:"id"`
}

// Vault is one vault listed by verify.
type Vault struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Threshold int      `json:"threshold"`
	Shares    int      `json:"shares"`
	Curves    []string `json:"curves"`
}

// VerifyResult is the result of verify.
type VerifyResult struct {
	Vaults []Vault `json:"vaults"`
}

// ECDSAKey is the public part of a recovered ECDSA key.
type ECDSAKey struct {
	Handle          string `json:"handle"`
	PublicKey       string `json:"publicKey"`
	EthereumAddress string `json:"ethereumAddress"`
}

// EdDSAKey is the public part of a recovered EdDSA key.
type EdDSAKey struct {
	Handle        string `json:"handle"`
	PublicKey     string `json:"publicKey"`
	XRPLAddress   string `json:"xrplAddress,omitempty"`
	SolanaAddress string `json:"solanaAddress,omitempty"`
}

// RecoverResult is the result of recover.
type RecoverResult struct {
	Vault            string    `json:"vault"`
	Threshold        int       `json:"threshold"`
	ECDSA            ECDSAKey  `json:"ecdsa"`
	EdDSA            *EdDSAKey `json:"eddsa,omitempty"`
	ExpiresInSeconds int       `json:"expiresInSeconds"`
}

// ExportResult is the result of export.
type ExportResult struct {
	Path string `json:"path"`
}

// CancelResult is the result of cancel.
type CancelResult struct {
	Cancelled bool `json:"cancelled"`
}

// Empty is the result of operations that return nothing.
type Empty struct{}
