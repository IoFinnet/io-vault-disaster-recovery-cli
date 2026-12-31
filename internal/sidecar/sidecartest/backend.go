// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package sidecartest is a stand-in Backend for testing the sidecar session and the Electron-side
// relay without real backups. It holds no real keys: its "secrets" are fixed public test strings.
//
// Behaviour, chosen by file and vault names:
//   - add_inputs: a .dr file is one dr input; a .zip file is two mobile inputs, a.json and b.json;
//     any other file is one legacy input. A path whose base name starts with "bad" is refused as
//     unsupported_input.
//   - set_mnemonic: the phrase must be at least two words (invalid_mnemonic otherwise).
//   - verify: every input that needs a phrase must have one (mnemonic_required otherwise), and a
//     phrase starting with "wrong" fails as wrong_mnemonic. A dr input needs a key file. Lists vault
//     VaultID.
//   - recover: VaultID recovers; SlowVaultID blocks until cancelled; anything else is unknown_vault.
package sidecartest

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/protocol"
)

// Fixed test values. They are public and protect nothing.
const (
	VaultID     = "test-vault-1"
	SlowVaultID = "slow-vault"

	ECDSASecretHex = "0000000000000000000000000000000000000000000000000000000000000001"
	EdDSASecretHex = "0000000000000000000000000000000000000000000000000000000000000002"
	WIFMainnet     = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
	WIFTestnet     = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"
	ECDSAPublicKey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	EthAddress     = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
	EdDSAPublicKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	XRPLAddress    = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
	SolanaAddress  = "FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z"
)

type input struct {
	protocol.Input
	mnemonic []byte
}

// Backend is the stand-in. Its counters let tests check what the session did.
type Backend struct {
	// inCall counts calls in progress. The session promises never to call the backend (or a key)
	// from two goroutines at once; enter panics if it does, which the mutex below would hide.
	inCall atomic.Int32

	mu        sync.Mutex
	inputs    []*input
	keyFiles  int
	resets    int
	destroyed int
	keys      []*Key
}

func (b *Backend) enter() func() {
	if b.inCall.Add(1) != 1 {
		panic("sidecartest: the session called the backend concurrently")
	}
	return func() { b.inCall.Add(-1) }
}

// New returns an empty Backend.
func New() *Backend { return &Backend{} }

// Resets reports how many times Reset ran.
func (b *Backend) Resets() int { b.mu.Lock(); defer b.mu.Unlock(); return b.resets }

// Destroyed reports how many keys were destroyed.
func (b *Backend) Destroyed() int { b.mu.Lock(); defer b.mu.Unlock(); return b.destroyed }

// LiveKeys reports how many keys handed out were not destroyed.
func (b *Backend) LiveKeys() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, k := range b.keys {
		if !k.destroyed {
			n++
		}
	}
	return n
}

// Mnemonics returns the phrases the backend holds, for checking that they were overwritten.
func (b *Backend) Mnemonics() [][]byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out [][]byte
	for _, in := range b.inputs {
		if in.mnemonic != nil {
			out = append(out, in.mnemonic)
		}
	}
	return out
}

func (b *Backend) AddInputs(_ context.Context, paths []string) ([]protocol.Input, []protocol.Warning, error) {
	defer b.enter()()
	b.mu.Lock()
	defer b.mu.Unlock()
	var added []protocol.Input
	for _, p := range paths {
		name := filepath.Base(p)
		if strings.HasPrefix(name, "bad") {
			return nil, nil, protocol.OpError(protocol.CodeUnsupportedInput, "%s is not a backup file", name)
		}
		var ins []protocol.Input
		switch strings.ToLower(filepath.Ext(name)) {
		case ".dr":
			ins = []protocol.Input{{Name: name, Kind: protocol.KindDR}}
		case ".zip":
			ins = []protocol.Input{
				{Name: "a.json", Source: name, Kind: protocol.KindMobile, NeedsMnemonic: true},
				{Name: "b.json", Source: name, Kind: protocol.KindMobile, NeedsMnemonic: true},
			}
		default:
			ins = []protocol.Input{{Name: name, Kind: protocol.KindLegacy, NeedsMnemonic: true}}
		}
		for _, in := range ins {
			in.ID = sidecar.NewID()
			b.inputs = append(b.inputs, &input{Input: in})
			added = append(added, in)
		}
	}
	return added, nil, nil
}

func (b *Backend) SetMnemonic(_ context.Context, id string, mnemonic []byte) error {
	defer b.enter()()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, in := range b.inputs {
		if in.ID != id {
			continue
		}
		if !in.NeedsMnemonic {
			return protocol.OpError(protocol.CodeMnemonicNotNeeded, "%s is decrypted with a key file", in.Name)
		}
		if len(bytes.Fields(mnemonic)) < 2 {
			return protocol.OpError(protocol.CodeInvalidMnemonic, "the phrase for %s is not valid", in.Name)
		}
		clear(in.mnemonic)
		in.mnemonic = bytes.Clone(mnemonic)
		return nil
	}
	return protocol.OpError(protocol.CodeUnknownInput, "no such input")
}

func (b *Backend) AddKeyFile(_ context.Context, path string) (string, error) {
	defer b.enter()()
	b.mu.Lock()
	defer b.mu.Unlock()
	if strings.HasPrefix(filepath.Base(path), "bad") {
		return "", protocol.OpError(protocol.CodeBadKeyFile, "%s is not an ML-KEM-768 private key", filepath.Base(path))
	}
	b.keyFiles++
	return sidecar.NewID(), nil
}

func (b *Backend) Verify(_ context.Context) ([]protocol.Vault, []protocol.Warning, error) {
	defer b.enter()()
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkInputs(); err != nil {
		return nil, nil, err
	}
	return []protocol.Vault{{ID: VaultID, Name: "Test vault", Threshold: 2, Shares: 2, Curves: []string{"secp256k1", "ed25519"}}},
		[]protocol.Warning{{Code: "test.warning", Message: "a test warning"}}, nil
}

func (b *Backend) checkInputs() error {
	if len(b.inputs) == 0 {
		return protocol.OpError(protocol.CodeNoInputs, "add a backup file first")
	}
	for _, in := range b.inputs {
		if in.Kind == protocol.KindDR && b.keyFiles == 0 {
			return protocol.OpError(protocol.CodeKeyRequired, "%s needs an ML-KEM private key file", in.Name)
		}
	}
	for _, in := range b.inputs {
		switch {
		case in.NeedsMnemonic && in.mnemonic == nil:
			return protocol.OpError(protocol.CodeMnemonicRequired, "no phrase for %s", in.Name)
		case in.NeedsMnemonic && bytes.HasPrefix(in.mnemonic, []byte("wrong")):
			return protocol.OpError(protocol.CodeWrongMnemonic, "the phrase does not decrypt %s", in.Name)
		}
	}
	return nil
}

func (b *Backend) Recover(ctx context.Context, args protocol.RecoverArgs) (*sidecar.Recovered, []protocol.Warning, error) {
	defer b.enter()()
	if args.Vault == SlowVaultID {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.checkInputs(); err != nil {
		return nil, nil, err
	}
	if args.Vault != VaultID {
		return nil, nil, protocol.OpError(protocol.CodeUnknownVault, "the inputs hold no vault %s", args.Vault)
	}
	threshold := 2
	if args.Threshold > 0 {
		threshold = args.Threshold
	}
	ec := &Key{b: b, ecdsa: true, hex: []byte(ECDSASecretHex)}
	ed := &Key{b: b, hex: []byte(EdDSASecretHex)}
	b.keys = append(b.keys, ec, ed)
	return &sidecar.Recovered{
		Vault:     VaultID,
		Threshold: threshold,
		ECDSA:     sidecar.RecoveredECDSA{PublicKey: ECDSAPublicKey, EthereumAddress: EthAddress, Key: ec},
		EdDSA:     &sidecar.RecoveredEdDSA{PublicKey: EdDSAPublicKey, XRPLAddress: XRPLAddress, SolanaAddress: SolanaAddress, Key: ed},
	}, nil, nil
}

func (b *Backend) Reset() {
	defer b.enter()()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, in := range b.inputs {
		clear(in.mnemonic)
	}
	b.inputs = nil
	b.keyFiles = 0
	b.resets++
}

// Key is a stand-in recovered key.
type Key struct {
	b         *Backend
	ecdsa     bool
	hex       []byte
	destroyed bool
}

func (k *Key) Reveal(format string) ([]byte, error) {
	defer k.b.enter()()
	k.b.mu.Lock()
	defer k.b.mu.Unlock()
	if k.destroyed {
		panic("reveal on a destroyed key")
	}
	switch {
	case format == protocol.FormatHex:
		return bytes.Clone(k.hex), nil
	case format == protocol.FormatWIFMainnet && k.ecdsa:
		return []byte(WIFMainnet), nil
	case format == protocol.FormatWIFTestnet && k.ecdsa:
		return []byte(WIFTestnet), nil
	}
	return nil, protocol.OpError(protocol.CodeInternal, "format %s does not apply to this key", format)
}

func (k *Key) Export(ctx context.Context, format, path string, password []byte) error {
	defer k.b.enter()()
	k.b.mu.Lock()
	defer k.b.mu.Unlock()
	if k.destroyed {
		panic("export of a destroyed key")
	}
	if !k.ecdsa {
		return protocol.OpError(protocol.CodeExportFailed, "only the ECDSA key can be exported as %s", format)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return protocol.OpError(protocol.CodeExportExists, "%s already exists", filepath.Base(path))
		}
		return protocol.OpError(protocol.CodeExportFailed, "cannot create %s", filepath.Base(path))
	}
	defer f.Close()
	if _, err := fmt.Fprintf(f, "{\"test-keystore\":true,\"passwordBytes\":%d}\n", len(password)); err != nil {
		return protocol.OpError(protocol.CodeExportFailed, "cannot write %s", filepath.Base(path))
	}
	return nil
}

func (k *Key) Destroy() {
	defer k.b.enter()()
	k.b.mu.Lock()
	defer k.b.mu.Unlock()
	if !k.destroyed {
		clear(k.hex)
		k.destroyed = true
		k.b.destroyed++
	}
}
