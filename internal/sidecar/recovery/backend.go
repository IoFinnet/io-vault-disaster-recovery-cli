// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package recovery is the desktop sidecar's Backend. It reads backups with the same recovery
// pipeline as the CLI and the browser mode, and keeps every reconstructed key in Go memory behind
// the session's handles: only public data leaves through the protocol.
//
// What is overwritten: the backend's copies of phrases and key files (on Reset), the decoded
// shares (when each verify or recover is done), the reconstructed keys (when their handle
// expires) and every revealed key (by the session once it is sent). What is not: the pipeline and
// the keystore library take phrases and passwords as Go strings, and the pipeline decrypts into
// buffers it does not clear, so those copies stay in memory until the garbage collector reuses
// it. Moving them to byte slices is BONY-911 and BONY-3615.
package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/protocol"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ziputils"
	"github.com/tyler-smith/go-bip39"
)

// Session limits from docs/sidecar-protocol.md.
const (
	maxInputs   = 4096
	maxKeyFiles = 16
)

// presentation names files by their base name in messages, as the browser mode does: the messages
// reach the UI, and the full path adds nothing the user does not know.
var presentation = recoverypipeline.ErrorPresentation{Path: filepath.Base, Err: fileutils.StripPathFromError}

type input struct {
	protocol.Input
	path     string // the file the pipeline reads: the picked file, or an entry extracted from a plain ZIP
	mnemonic []byte
}

type keyFile struct {
	id  string
	pem []byte
}

// Backend implements sidecar.Backend. The session never calls it from two goroutines at once.
type Backend struct {
	inputs     []*input
	keyFiles   []keyFile
	tempDirs   []string // plain ZIPs extracted by AddInputs, removed by Reset
	totalBytes int64    // summed size of the picked files, for limits.CheckTotalInputBytes
}

// New returns an empty Backend.
func New() *Backend { return &Backend{} }

var _ sidecar.Backend = (*Backend)(nil)

// AddInputs reads the picked files. Either every file is added or none is.
func (b *Backend) AddInputs(ctx context.Context, paths []string) ([]protocol.Input, []protocol.Warning, error) {
	var (
		added []*input
		dirs  []string
		total = b.totalBytes
	)
	fail := func(err error) ([]protocol.Input, []protocol.Warning, error) {
		for _, dir := range dirs {
			_ = os.RemoveAll(dir)
		}
		return nil, nil, err
	}
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		ins, size, dir, err := readInput(path)
		if dir != "" {
			dirs = append(dirs, dir)
		}
		if err != nil {
			return fail(err)
		}
		total += size
		if err := limits.CheckTotalInputBytes(total); err != nil {
			return fail(protocol.OpError(protocol.CodeInputLimit, "%s", err))
		}
		added = append(added, ins...)
		if len(b.inputs)+len(added) > maxInputs {
			return fail(protocol.OpError(protocol.CodeInputLimit, "a session holds at most %d backup files", maxInputs))
		}
	}

	b.inputs = append(b.inputs, added...)
	b.tempDirs = append(b.tempDirs, dirs...)
	b.totalBytes = total
	out := make([]protocol.Input, len(added))
	for i, in := range added {
		out[i] = in.Input
	}
	return out, nil, nil
}

// readInput lists the inputs in one picked file. dir is a temporary directory the caller removes,
// set when a plain ZIP was extracted, also on error.
func readInput(path string) (ins []*input, size int64, dir string, err error) {
	name := filepath.Base(path)
	if err := checkLocal(path); err != nil {
		return nil, 0, "", err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, 0, "", protocol.OpError(protocol.CodeBadPath, "%s cannot be read", name)
	}
	if !info.Mode().IsRegular() {
		return nil, 0, "", protocol.OpError(protocol.CodeBadPath, "%s is not a file", name)
	}
	size = info.Size()

	switch {
	case ziputils.IsBundleZip(path):
		// The pipeline expands a bundle itself, at every verify and recover.
		return []*input{newInput(path, name, "", protocol.KindBundle)}, size, "", nil
	case ziputils.IsZipFile(path):
		files, err := ziputils.ProcessZipFile(path)
		if len(files) > 0 {
			dir = filepath.Dir(files[0])
		}
		if err != nil {
			return nil, 0, dir, inputReadError(name, err)
		}
		for _, file := range files {
			in, err := fileInput(file, filepath.Base(file), name)
			if err != nil {
				return nil, 0, dir, err
			}
			ins = append(ins, in)
		}
		return ins, size, dir, nil
	}
	in, err := fileInput(path, name, "")
	if err != nil {
		return nil, 0, "", err
	}
	return []*input{in}, size, "", nil
}

// fileInput is one .dr or JSON backup file, on its own or extracted from a ZIP named source.
func fileInput(path, name, source string) (*input, error) {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".dr":
		return newInput(path, name, source, protocol.KindDR), nil
	case ".json":
		kind, err := jsonKind(path, name)
		if err != nil {
			return nil, err
		}
		return newInput(path, name, source, kind), nil
	}
	return nil, protocol.OpError(protocol.CodeUnsupportedInput, "%s is not a backup file: pick a .json, .dr or .zip file", name)
}

// jsonKind tells a mobile app backup (v4 or v5) from a legacy one. Both are mnemonic-encrypted
// JSON; a mobile backup names its current reshare.
func jsonKind(path, name string) (string, error) {
	raw, err := limits.ReadFile(path, limits.MaxJSONBackupBytes, "backup file `"+name+"`")
	if err != nil {
		return "", inputReadError(name, err)
	}
	if err := limits.CheckJSONDepth(raw, "backup file `"+name+"`"); err != nil {
		return "", inputReadError(name, err)
	}
	var saved recoverypipeline.SavedData
	if err := json.Unmarshal(raw, &saved); err != nil || len(saved.Vaults) == 0 {
		return "", protocol.OpError(protocol.CodeUnsupportedInput, "%s is not a backup file the tool reads", name)
	}
	for _, entry := range saved.Vaults {
		if !entry.IsLegacy {
			return protocol.KindMobile, nil
		}
	}
	return protocol.KindLegacy, nil
}

func newInput(path, name, source, kind string) *input {
	return &input{
		Input: protocol.Input{
			ID:            sidecar.NewID(),
			Name:          name,
			Source:        source,
			Kind:          kind,
			NeedsMnemonic: kind == protocol.KindLegacy || kind == protocol.KindMobile,
		},
		path: path,
	}
}

// inputReadError reports a file that could not be read as a backup.
func inputReadError(name string, err error) error {
	if errors.Is(err, limits.ErrExceeded) {
		return protocol.OpError(protocol.CodeInputLimit, "%s", fileutils.StripPathFromError(err))
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
		return protocol.OpError(protocol.CodeBadPath, "%s cannot be read", name)
	}
	return protocol.OpError(protocol.CodeUnsupportedInput, "%s", fileutils.StripPathFromError(err))
}

// SetMnemonic checks the phrase and keeps a copy of it, with its words separated by single
// spaces as the pipeline expects.
func (b *Backend) SetMnemonic(_ context.Context, id string, mnemonic []byte) error {
	in := b.input(id)
	if in == nil {
		return protocol.OpError(protocol.CodeUnknownInput, "no such input")
	}
	if !in.NeedsMnemonic {
		return protocol.OpError(protocol.CodeMnemonicNotNeeded, "%s is decrypted with a key file, not a phrase", in.Name)
	}
	phrase := bytes.Join(bytes.Fields(mnemonic), []byte(" "))
	if ui.ValidateMnemonics(string(phrase)) != nil || !bip39.IsMnemonicValid(string(phrase)) {
		clear(phrase)
		return protocol.OpError(protocol.CodeInvalidMnemonic, "the phrase for %s is not a valid %d-word recovery phrase", in.Name, ui.WORDS)
	}
	clear(in.mnemonic)
	in.mnemonic = phrase
	return nil
}

func (b *Backend) input(id string) *input {
	for _, in := range b.inputs {
		if in.ID == id {
			return in
		}
	}
	return nil
}

// AddKeyFile reads an ML-KEM-768 private key file and keeps it for decrypting .dr inputs.
func (b *Backend) AddKeyFile(_ context.Context, path string) (string, error) {
	name := filepath.Base(path)
	if len(b.keyFiles) >= maxKeyFiles {
		return "", protocol.OpError(protocol.CodeInputLimit, "a session holds at most %d key files", maxKeyFiles)
	}
	if err := checkLocal(path); err != nil {
		return "", err
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", protocol.OpError(protocol.CodeBadPath, "%s cannot be read", name)
	}
	if !info.Mode().IsRegular() {
		return "", protocol.OpError(protocol.CodeBadPath, "%s is not a file", name)
	}
	pem, err := limits.ReadFile(path, limits.MaxPEMBytes, "key file `"+name+"`")
	if err != nil {
		if errors.Is(err, limits.ErrExceeded) {
			return "", protocol.OpError(protocol.CodeBadKeyFile, "%s is too large to be a private key file", name)
		}
		return "", protocol.OpError(protocol.CodeBadPath, "%s cannot be read", name)
	}
	if err := dr.CheckPrivateKeyPEM(pem); err != nil {
		clear(pem)
		return "", protocol.OpError(protocol.CodeBadKeyFile, "%s is %s", name, err)
	}
	id := sidecar.NewID()
	b.keyFiles = append(b.keyFiles, keyFile{id: id, pem: pem})
	return id, nil
}

// Verify decrypts every input and lists the vaults found.
//
// The pipeline takes no context, so a cancel takes effect between inputs: each input is decoded
// on its own first, with a check of ctx before each, then all of them together for the vault list.
// Decoding twice costs little next to reading the files, and an error then names its input.
func (b *Backend) Verify(ctx context.Context) ([]protocol.Vault, []protocol.Warning, error) {
	if err := b.ready(); err != nil {
		return nil, nil, err
	}
	if err := b.checkEach(ctx); err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	res, warnings, err := b.prepare(b.inputs, recoverypipeline.Options{})
	if err != nil {
		return nil, warnings, combinedError(err)
	}
	defer wipeShares(res)
	vaults := make([]protocol.Vault, 0, len(res.OrderedVaults))
	for _, item := range res.OrderedVaults {
		curves := []string{"secp256k1"}
		if res.HasEdDSA[item.VaultID] {
			curves = append(curves, "ed25519")
		}
		vaults = append(vaults, protocol.Vault{
			ID:        item.VaultID,
			Name:      item.Name,
			Threshold: item.Quorum,
			Shares:    len(res.SharesECDSA[item.VaultID]),
			Curves:    curves,
		})
	}
	return vaults, warnings, nil
}

// Recover reconstructs one vault's keys and checks them against the shares.
func (b *Backend) Recover(ctx context.Context, args protocol.RecoverArgs) (*sidecar.Recovered, []protocol.Warning, error) {
	if err := b.ready(); err != nil {
		return nil, nil, err
	}
	// The pipeline takes no context: a cancel is seen before the decode and before the
	// reconstruction, not during either. The app offers no Cancel for recover for that reason.
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	res, warnings, err := b.prepare(b.inputs, recoverypipeline.Options{VaultID: args.Vault, RequestIDOverride: args.RequestID})
	if err != nil {
		return nil, warnings, b.explain(ctx, err)
	}
	defer wipeShares(res)
	if err := ctx.Err(); err != nil {
		return nil, warnings, err
	}
	recovered, err := reconstruct(res, args.Vault, args.Threshold)
	return recovered, warnings, err
}

// ready refuses verify and recover until every input can be decrypted.
func (b *Backend) ready() error {
	if len(b.inputs) == 0 {
		return protocol.OpError(protocol.CodeNoInputs, "add a backup file first")
	}
	for _, in := range b.inputs {
		switch {
		case in.NeedsMnemonic && in.mnemonic == nil:
			return protocol.OpError(protocol.CodeMnemonicRequired, "enter the recovery phrase for %s", in.Name)
		case !in.NeedsMnemonic && len(b.keyFiles) == 0:
			return protocol.OpError(protocol.CodeKeyRequired, "%s needs an ML-KEM private key file", in.Name)
		}
	}
	return nil
}

// prepare runs the pipeline's decode step over ins.
func (b *Backend) prepare(ins []*input, opts recoverypipeline.Options) (*recoverypipeline.Result, []protocol.Warning, error) {
	files := make([]ui.VaultsDataFile, len(ins))
	for i, in := range ins {
		// A picked file is read again on every call, so it is checked again: a link may have been
		// pointed at a network share since it was added. Files extracted from a ZIP are in this
		// run's private temporary directory.
		if in.Source == "" {
			if err := checkLocal(in.path); err != nil {
				return nil, nil, err
			}
		}
		files[i] = ui.VaultsDataFile{File: in.path, Mnemonics: string(in.mnemonic)}
	}
	opts.Presentation = presentation
	opts.PrivateKeysPEM = make([][]byte, len(b.keyFiles))
	for i, k := range b.keyFiles {
		opts.PrivateKeysPEM[i] = k.pem
	}

	set, err := recoverypipeline.Discover(files, presentation)
	defer set.Close()
	if err != nil {
		return nil, warningsOf(set.Warnings()), err
	}
	res, err := recoverypipeline.Prepare(set, opts)
	if err != nil {
		return nil, warningsOf(set.Warnings()), err
	}
	return res, warningsOf(res.Warnings), nil
}

// explain turns a failed decode of all inputs into an operation error. It decodes each input on
// its own to find the one that failed, so the error can name it; when each decodes alone, the
// failure is in how they combine.
func (b *Backend) explain(ctx context.Context, err error) error {
	if inErr := b.checkEach(ctx); inErr != nil {
		return inErr
	}
	return combinedError(err)
}

// checkEach decodes every input on its own, checking ctx before each, and returns the first
// input's error, ctx's error, or nil.
func (b *Backend) checkEach(ctx context.Context) error {
	for _, in := range b.inputs {
		if err := ctx.Err(); err != nil {
			return err
		}
		res, _, err := b.prepare([]*input{in}, recoverypipeline.Options{})
		wipeShares(res)
		if err != nil {
			return inputError(in, err)
		}
	}
	return nil
}

// Pipeline and decrypt messages that mean the phrase or key is wrong, as opposed to a damaged
// file. The pipeline has no error types for them, so its messages are matched; recovery_test.go
// pins each one.
var (
	// AES-GCM authentication failed, or the decrypted vault does not hash to its recorded hash.
	wrongPhraseMessages = []string{"failed to generate key from mnemonic", "(on decrypt)", ": hash mismatch"}
	// ML-KEM decapsulation or the AES-GCM step after it failed (dr.DecryptFile).
	wrongKeyMessages = []string{"ML-KEM decapsulation failed", "AES-GCM decryption failed"}
)

// inputError classifies a failure to decode one input.
func inputError(in *input, err error) error {
	var perr *protocol.Error
	if errors.As(err, &perr) {
		return err // already classified, such as a file now on a network share
	}
	msg := message(err)
	switch {
	case errors.Is(err, limits.ErrExceeded):
		return protocol.OpError(protocol.CodeInputLimit, "%s", msg)
	case errors.Is(err, recoverypipeline.ErrPrivateKeyRequired):
		return protocol.OpError(protocol.CodeKeyRequired, "%s needs an ML-KEM private key file", in.Name)
	case !in.NeedsMnemonic && containsAny(msg, wrongKeyMessages):
		return protocol.OpError(protocol.CodeWrongKey, "none of the key files added decrypts %s", in.Name)
	case in.NeedsMnemonic && containsAny(msg, wrongPhraseMessages):
		return protocol.OpError(protocol.CodeWrongMnemonic, "the recovery phrase does not decrypt %s", in.Name)
	}
	return protocol.OpError(protocol.CodeUnsupportedInput, "%s is damaged or not a backup the tool reads: %s", in.Name, msg)
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// combinedError classifies a failure that only shows when the inputs are decoded together.
func combinedError(err error) error {
	var perr *protocol.Error
	if errors.As(err, &perr) {
		return err
	}
	msg := message(err)
	switch {
	case errors.Is(err, limits.ErrExceeded):
		return protocol.OpError(protocol.CodeInputLimit, "%s", msg)
	case errors.Is(err, recoverypipeline.ErrAmbiguousRootRequestID), errors.Is(err, recoverypipeline.ErrRequestIDMismatch):
		return protocol.OpError(protocol.CodeAmbiguousReshare, "%s", msg)
	case recoverypipeline.IsNotEnoughShares(err):
		return protocol.OpError(protocol.CodeNotEnoughShares, "%s", msg)
	}
	return protocol.OpError(protocol.CodeInternal, "%s", msg)
}

// message is a pipeline error's text without its warning sign. The pipeline writes these texts
// for users (the browser mode shows them) and names files by base name here, see presentation.
func message(err error) string {
	return strings.TrimSpace(strings.TrimPrefix(err.Error(), "⚠"))
}

func warningsOf(ws []recoverypipeline.Warning) []protocol.Warning {
	var out []protocol.Warning
	for _, w := range ws {
		if !w.Reported() {
			continue
		}
		msg := w.Message
		if w.SourceID != "" {
			msg = filepath.Base(w.SourceID) + ": " + msg
		}
		if w.VaultID != "" {
			msg += " (vault " + w.VaultID + ")"
		}
		out = append(out, protocol.Warning{Code: string(w.Code), Message: msg})
	}
	return out
}

// Reset drops every input, phrase and key file, and removes the extracted ZIPs.
func (b *Backend) Reset() {
	for _, in := range b.inputs {
		clear(in.mnemonic)
	}
	for _, k := range b.keyFiles {
		clear(k.pem)
	}
	for _, dir := range b.tempDirs {
		_ = os.RemoveAll(dir)
	}
	b.inputs, b.keyFiles, b.tempDirs, b.totalBytes = nil, nil, nil, 0
}
