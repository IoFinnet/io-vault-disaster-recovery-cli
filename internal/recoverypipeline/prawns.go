// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/data"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/iofinnet/tss-lib/v4/tss/prawns/recovery"
	"github.com/tyler-smith/go-bip39"
)

// PRAWNSOptions selects one authenticated key epoch from the same discovered
// .dr, mobile JSON and bundle paths used by classical recovery.
type PRAWNSOptions struct {
	VaultID           string
	RequestIDOverride string
	PrivateKeysPEM    [][]byte
}

type prawnsCandidate struct {
	requestID         string
	previousRequestID string
	sourceID          string
	payload           []byte
	mobile            bool
}

func parsePRAWNSIdentity(payload []byte) (string, error) {
	parsed, err := recovery.Parse(payload)
	if err != nil {
		return "", err
	}
	defer parsed.Zero()
	return parsed.VaultID(), nil
}

func decryptDRPRAWNS(path string, keys [][]byte) (*dr.Parsed, error) {
	if len(keys) == 0 {
		return nil, ErrPrivateKeyRequired
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var first error
	for _, key := range keys {
		parsed, err := dr.DecryptAndParse(key, raw)
		if err == nil {
			return parsed, nil
		}
		if first == nil {
			first = err
		}
	}
	return nil, first
}

func decryptMobilePRAWNS(artifact Artifact, vaultID, requestID string, encrypted CipheredVault) ([][]byte, error) {
	contentKey, err := bip39.EntropyFromMnemonic(artifact.Mnemonics)
	if err != nil {
		return nil, fmt.Errorf("generate mobile key: %w", err)
	}
	defer clear(contentKey)
	nonce, err := data.DecodeGcmField(encrypted.CipherParams.IV, data.GcmIVBytes)
	if err != nil {
		return nil, fmt.Errorf("decode mobile nonce: %w", err)
	}
	tag, err := data.DecodeGcmField(encrypted.CipherParams.Tag, data.GcmTagBytes)
	if err != nil {
		return nil, fmt.Errorf("decode mobile tag: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(encrypted.CipherTextB64)
	if err != nil {
		return nil, fmt.Errorf("decode mobile ciphertext: %w", err)
	}
	block, err := aes.NewCipher(contentKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, append(ciphertext, tag...), nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt mobile vault %s request %s: %w", vaultID, requestID, err)
	}
	defer clear(plaintext)
	digest := sha512.Sum512(plaintext)
	if hex.EncodeToString(digest[:]) != encrypted.Hash {
		return nil, fmt.Errorf("mobile vault %s request %s plaintext hash mismatch", vaultID, requestID)
	}
	return dr.ParseMobilePRAWNSPayload(plaintext)
}

func choosePRAWNSRequest(candidates []prawnsCandidate, override, bundleHint string) (string, error) {
	if override != "" {
		return override, nil
	}
	mobile := ""
	for _, candidate := range candidates {
		if !candidate.mobile {
			continue
		}
		if mobile != "" && mobile != candidate.requestID {
			return "", fmt.Errorf("mobile backups disagree on current PRAWNS request id")
		}
		mobile = candidate.requestID
	}
	if mobile != "" {
		return mobile, nil
	}
	if bundleHint != "" {
		return bundleHint, nil
	}
	requests := make(map[string]bool)
	previous := make(map[string]bool)
	for _, candidate := range candidates {
		requests[candidate.requestID] = true
		if candidate.previousRequestID != "" {
			previous[candidate.previousRequestID] = true
		}
	}
	var head string
	for requestID := range requests {
		if previous[requestID] {
			continue
		}
		if head != "" && head != requestID {
			return "", fmt.Errorf("ambiguous current PRAWNS request id; pass -request-id")
		}
		head = requestID
	}
	if head == "" {
		return "", fmt.Errorf("cannot determine current PRAWNS request id; pass -request-id")
	}
	return head, nil
}

// LoadPRAWNS decrypts and retains each canonical holder-file boundary, chooses
// one request epoch, and delegates all package/manifest/slot validation to the
// reviewed tss-lib recovery package. Returned Set ownership belongs to caller.
func LoadPRAWNS(inputs *InputSet, opts PRAWNSOptions) (*recovery.Set, error) {
	if inputs == nil {
		return nil, fmt.Errorf("nil recovery input set")
	}
	if opts.VaultID == "" {
		return nil, fmt.Errorf("PQ recovery requires -vault-id")
	}
	var candidates []prawnsCandidate
	defer func() {
		for i := range candidates {
			clear(candidates[i].payload)
		}
	}()

	for _, artifact := range inputs.artifacts {
		if strings.EqualFold(filepath.Ext(artifact.Path), ".dr") {
			parsed, err := decryptDRPRAWNS(artifact.Path, opts.PrivateKeysPEM)
			if err != nil {
				if errors.Is(err, ErrPrivateKeyRequired) {
					return nil, fmt.Errorf("%s %w", artifact.Path, err)
				}
				return nil, fmt.Errorf("decrypt %s for PQ recovery: %w", artifact.Path, err)
			}
			if parsed.Kind != dr.KindPRAWNS {
				continue
			}
			vID, err := parsePRAWNSIdentity(parsed.PRAWNS)
			if err != nil {
				clear(parsed.PRAWNS)
				return nil, fmt.Errorf("parse canonical PRAWNS payload in %s: %w", artifact.Path, err)
			}
			if vID != opts.VaultID {
				clear(parsed.PRAWNS)
				continue
			}
			if parsed.Envelope.RequestId == "" {
				clear(parsed.PRAWNS)
				return nil, fmt.Errorf("PRAWNS .dr file %s has no requestId", artifact.Path)
			}
			candidates = append(candidates, prawnsCandidate{requestID: parsed.Envelope.RequestId, previousRequestID: parsed.Envelope.PreviousRequestId,
				sourceID: artifact.SourceID, payload: parsed.PRAWNS})
			continue
		}

		content, err := os.ReadFile(artifact.Path)
		if err != nil {
			return nil, fmt.Errorf("read mobile input %s: %w", artifact.Path, err)
		}
		var saved SavedData
		if err := json.Unmarshal(content, &saved); err != nil {
			return nil, fmt.Errorf("invalid mobile input %s: %w", artifact.Path, err)
		}
		entry, ok := saved.Vaults[opts.VaultID]
		if !ok || entry.IsLegacy {
			continue
		}
		requestID := entry.CurrentRequestID
		if opts.RequestIDOverride != "" {
			requestID = opts.RequestIDOverride
		}
		encrypted, ok := entry.Requests[requestID]
		if !ok {
			continue
		}
		payloads, err := decryptMobilePRAWNS(artifact, opts.VaultID, requestID, encrypted)
		if err != nil {
			return nil, fmt.Errorf("mobile input %s: %w", artifact.Path, err)
		}
		for _, payload := range payloads {
			vID, err := parsePRAWNSIdentity(payload)
			if err != nil {
				clear(payload)
				return nil, fmt.Errorf("parse canonical mobile PRAWNS payload in %s: %w", artifact.Path, err)
			}
			if vID != opts.VaultID {
				clear(payload)
				return nil, fmt.Errorf("mobile PRAWNS payload vault %s differs from selected vault %s", vID, opts.VaultID)
			}
			candidates = append(candidates, prawnsCandidate{requestID: requestID, sourceID: artifact.SourceID, payload: payload, mobile: true})
		}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no canonical PRAWNS holder payloads found for vault %s", opts.VaultID)
	}
	requestID, err := choosePRAWNSRequest(candidates, opts.RequestIDOverride, inputs.BundleCurrentRequestIDs()[opts.VaultID])
	if err != nil {
		return nil, err
	}
	payloads := make([][]byte, 0, len(candidates))
	sources := make(map[string]bool)
	for _, candidate := range candidates {
		if candidate.requestID != requestID {
			continue
		}
		payloads = append(payloads, candidate.payload)
		sources[candidate.sourceID] = true
	}
	if len(sources) < 2 {
		return nil, fmt.Errorf("PRAWNS recovery requires at least two distinct backup files at request %s", requestID)
	}
	set, err := recovery.Load(opts.VaultID, payloads...)
	if err != nil {
		return nil, fmt.Errorf("collect PRAWNS holder payloads for request %s: %w", requestID, err)
	}
	return set, nil
}
