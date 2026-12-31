// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package sidecar

import (
	"context"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/protocol"
)

// Backend does the recovery work behind the protocol: it reads inputs, decrypts them and
// reconstructs keys. The session calls it from one goroutine at a time, never concurrently, so it
// needs no locking of its own.
//
// Errors: return a *protocol.Error made with protocol.OpError for a failure the user can act on
// (its code is one of the operation codes in docs/sidecar-protocol.md, and its text never holds a
// secret), and ctx.Err() when the context was cancelled before the work was done. Any other error
// is answered as internal with a fixed text: its own text is neither sent nor logged.
//
// Panics: the session recovers a panic in a Backend or Key method (internal, then exit code 1). It
// cannot recover one on a goroutine the backend starts itself: the Go runtime would end the
// process with exit code 2, print the panic value to stderr and clear nothing. Every goroutine the
// backend starts recovers its own panics and hands them back as an error of the call it serves,
// with a fixed text, since a panic value may quote its input.
//
// Limits the backend enforces, as input_limit errors: 4,096 inputs and 16 key files per session,
// and the input file limits of package limits.
//
// Results: every field in the form given for its operation in docs/sidecar-protocol.md (ids,
// kinds, names, thresholds, curves), or the main process stops the session.
type Backend interface {
	// AddInputs reads the files at paths (already checked to be absolute local paths) and returns
	// one Input per file that is decrypted on its own.
	AddInputs(ctx context.Context, paths []string) ([]protocol.Input, []protocol.Warning, error)

	// SetMnemonic sets the phrase for one input. The session overwrites mnemonic once this returns,
	// so the backend keeps its own copy.
	SetMnemonic(ctx context.Context, input string, mnemonic []byte) error

	// AddKeyFile reads and parses an ML-KEM-768 private key file and returns its id.
	AddKeyFile(ctx context.Context, path string) (string, error)

	// Verify decrypts every input and lists the vaults found. With no input it returns no_inputs;
	// so does Recover.
	Verify(ctx context.Context) ([]protocol.Vault, []protocol.Warning, error)

	// Recover reconstructs one vault's keys and checks them against the shares' public keys.
	Recover(ctx context.Context, args protocol.RecoverArgs) (*Recovered, []protocol.Warning, error)

	// Reset drops every input, phrase and key file, overwriting what it can.
	Reset()
}

// Recovered is what Recover returns: the public data of one vault and its keys.
type Recovered struct {
	Vault     string
	Threshold int
	ECDSA     RecoveredECDSA
	EdDSA     *RecoveredEdDSA // nil when the vault has no EdDSA key
}

// RecoveredECDSA is a reconstructed ECDSA key and its public data. The public fields must have the
// forms listed under recover in docs/sidecar-protocol.md (PublicKey: compressed, lowercase hex),
// or the main process stops the session.
type RecoveredECDSA struct {
	PublicKey       string
	EthereumAddress string
	Key             Key
}

// RecoveredEdDSA is a reconstructed EdDSA key and its public data, in the forms listed under
// recover in docs/sidecar-protocol.md (PublicKey: 32 bytes, lowercase hex).
type RecoveredEdDSA struct {
	PublicKey     string
	XRPLAddress   string
	SolanaAddress string
	Key           Key
}

// Key holds one reconstructed private key. The session keeps it behind a handle and calls Destroy
// when the handle expires, so the key never needs to leave the backend.
type Key interface {
	// Reveal returns the key in one of the reveal formats, as 1 to 256 letters and digits (hex or
	// WIF); anything else is answered internal. The session overwrites the slice once the response
	// has been written. A format that does not apply to this key is an operation error.
	Reveal(format string) ([]byte, error)

	// Export writes the key to a new file at path, readable only by the user. The session
	// overwrites password once this returns.
	Export(ctx context.Context, format, path string, password []byte) error

	// Destroy overwrites the key. Reveal and Export are not called after it.
	Destroy()
}
