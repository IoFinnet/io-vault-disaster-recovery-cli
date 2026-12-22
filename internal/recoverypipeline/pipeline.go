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
	"log"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/data"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
	errors2 "github.com/pkg/errors"
	"github.com/tyler-smith/go-bip39"
)

// Result is everything the prepare phase hands to a frontend: the folded
// per-vault share pools plus the per-vault metadata the frontend's reconstruction
// step validates against.
type Result struct {
	// Vaults holds per-vault metadata. Vaults[vID].Quroum is the threshold the
	// reconstruction step must honor (0 when no input file carried one, in which
	// case the frontend requires an explicit threshold override).
	Vaults ClearVaultMap

	// SharesECDSA and SharesEdDSA are the per-vault share pools, merged across
	// every input file format for the selected reshare.
	SharesECDSA VaultAllSharesECDSA
	SharesEdDSA VaultAllSharesEdDSA

	// HasEdDSA marks vaults whose inputs carried EdDSA shares; the reconstruction
	// step uses it to enforce ECDSA/EdDSA share-count parity.
	HasEdDSA map[string]bool

	// MobileVaults marks vaults fed by mobile app backups, and MobileFileThreshold
	// marks which of those carried their own threshold (v5 does, v4 does not);
	// the reconstruction step requires an explicit threshold for v4-only vaults.
	MobileVaults        map[string]bool
	MobileFileThreshold map[string]bool

	// OrderedVaults is the stable, display-ordered vault list for pickers.
	OrderedVaults []ui.VaultPickerItem
	Warnings      []Warning
}

// ErrorPresentation controls how file paths and OS-level errors are rendered
// inside error messages. The zero value renders both verbatim (full paths, raw
// error text) — what the CLI wants, since its users debug with real paths. The
// web frontend passes base-name and path-stripping funcs, because its errors
// render in a browser and users paste them into support threads.
type ErrorPresentation struct {
	Path func(string) string
	Err  func(error) error
}

func (p ErrorPresentation) path(path string) string {
	if p.Path == nil {
		return path
	}
	return p.Path(path)
}

func (p ErrorPresentation) err(err error) error {
	if p.Err == nil {
		return err
	}
	return p.Err(err)
}

// ErrPrivateKeyRequired signals that an input is a Virtual Signer .dr file and no
// ML-KEM-768 private key PEM was supplied to decrypt it. Frontends detect it with
// errors.Is and append their own remediation wording (which flag to pass, or which
// form field to fill), since the shared code cannot know how the caller takes input.
var ErrPrivateKeyRequired = errors.New("is a Virtual Signer .dr file")

// ErrAmbiguousRootRequestID signals no single root request id could be picked from a vault's .dr
// chain. Same errors.Is/per-frontend-remediation pattern as ErrPrivateKeyRequired.
var ErrAmbiguousRootRequestID = errors.New("ambiguous root request id")

// ErrRequestIDMismatch signals a vault's chosen request id disagrees with one already recorded
// for it from another input file. Same pattern as ErrAmbiguousRootRequestID.
var ErrRequestIDMismatch = errors.New("non matching current request id")

// ErrNotEnoughShares signals that no reshare in a vault's .dr chain has enough shares to meet its
// threshold. Unlike the errors above it describes missing input, not conflicting input, which is
// how Verify tells "below threshold" apart from "files disagree".
var ErrNotEnoughShares = errors.New("not enough shares at any reshare")

// Options are Prepare's inputs. The zero value means listing mode, CLI-style error
// presentation, and no overrides.
type Options struct {
	VaultID           string
	NonceOverride     int // read only when NonceOverrideSet
	NonceOverrideSet  bool
	RequestIDOverride string
	PrivateKeysPEM    [][]byte
	Presentation      ErrorPresentation

	// quiet suppresses the per-share progress lines a recovery-mode pass prints. Verify runs a
	// recovery-mode pass per vault without reconstructing anything, so those lines are noise there.
	quiet bool

	// secrets, when set, records every secret share value the pass decrypts and zeroes the ones it
	// does not hand back (all of them when it fails). Only Verify sets it: Verify never reconstructs
	// a key, so nothing it decrypts may outlive the metadata it reads. Recovery leaves it nil and
	// keeps its existing cleanup.
	secrets *secretTracker
}

// Prepare decodes and decrypts every input backup file — mnemonic-encrypted JSON in
// its legacy flat-nonce and mobile v4/v5 shapes, and Virtual Signer .dr files —
// selects each vault's current reshare, and folds all decoded shares into
// per-vault pools. It performs no key reconstruction: callers take the pools and
// per-vault metadata from Result and run their own reconstruction step.
//
// With opts.VaultID empty, every vault in every file is processed (listing mode,
// used by both frontends to discover what to offer); with opts.VaultID set, only
// that vault's data is decoded, and reshare/threshold conflicts for it are hard errors.
//
// inputs must be non-nil — unlike Close, Prepare does not tolerate a nil set.
func Prepare(inputs *InputSet, opts Options) (res *Result, welp error) {
	vaultID := opts.VaultID
	nonceOverride := opts.NonceOverride
	nonceOverrideSet := opts.NonceOverrideSet
	requestIDOverride := opts.RequestIDOverride
	privateKeysPEM := opts.PrivateKeysPEM
	presentation := opts.Presentation

	justListingVaults := vaultID == ""
	// quietShares silences inflateSharesForCurve's progress lines: always while listing, and in a
	// recovery-mode pass when the caller (Verify) asked for quiet.
	quietShares := justListingVaults || opts.quiet

	artifacts := inputs.artifacts

	// A verify-only pass owns cleanup of everything it decrypts: on error nothing is handed back, so
	// every recorded value is zeroed; on success only the shares in the returned pools survive (the
	// caller wipes those once it has read their metadata), so unselected reshares and skipped vaults
	// are zeroed here. This runs after the return values are set.
	if opts.secrets != nil {
		defer func() {
			if welp != nil || res == nil {
				opts.secrets.wipeExcept(nil, nil)
				return
			}
			opts.secrets.wipeExcept(res.SharesECDSA, res.SharesEdDSA)
		}()
	}

	// Internal & returned data structures
	clearVaults := make(ClearVaultMap, len(artifacts)*16)
	vaultAllSharesECDSA := make(VaultAllSharesECDSA, len(artifacts)*16) // headroom
	vaultAllSharesEDDSA := make(VaultAllSharesEdDSA, len(artifacts)*16)
	vaultHasEDDSA := make(map[string]bool, len(artifacts)*16)
	// vaultLastLegacyNonces tracks disagreement across legacy flat-nonce JSON files only (a
	// nonce is never comparable to a request id, so it can't share a tracker with the below).
	vaultLastLegacyNonces := make(map[string]int, len(artifacts)*16)
	// vaultLastRequestIDs tracks disagreement across v4 JSON entries and the .dr chain's resolved
	// head for a vault, regardless of which of those two sources produced the value.
	vaultLastRequestIDs := make(map[string]string, len(artifacts)*16)
	// mobileVaults marks vaults that received shares from a v4/v5 mobile export; mobileFileThreshold
	// marks those whose mobile file actually carried a threshold (v5). Together they enforce the
	// rule that a mobile vault's threshold comes from its own file or the -threshold flag — NEVER
	// borrowed from a .dr file (checked at reconstruction).
	mobileVaults := make(map[string]bool, len(artifacts)*16)
	mobileFileThreshold := make(map[string]bool, len(artifacts)*16)
	// .dr files carry a previousRequestId chain pointer (unlike the legacy mnemonic-encrypted
	// JSON below, one .dr file is one device's shares for one specific reshare, keyed by
	// RequestId), so they're grouped by vault+requestId here and folded in below once every input
	// file has been seen, walking the chain to find each vault's current reshare.
	drSharesByVault := make(map[string]drReshareChain, len(artifacts))

	// Process each vault data file
	for _, artifact := range artifacts {
		if strings.EqualFold(filepath.Ext(artifact.Path), ".dr") {
			if err := processDRFile(artifact.Path, privateKeysPEM, vaultID, justListingVaults, drSharesByVault, presentation, opts.secrets); err != nil {
				welp = err
				return
			}
			continue
		}

		saveData := new(SavedData)

		content, err := os.ReadFile(artifact.Path)
		if err != nil {
			redactedPath, redactedErr := presentation.path(artifact.Path), presentation.err(err)
			log.Printf("⚠ failed to read file(%s): %s", redactedPath, redactedErr)
			welp = fmt.Errorf("⚠ failed to read file (%s): %s", redactedPath, redactedErr)
			return
		}
		if err := json.Unmarshal(content, saveData); err != nil {
			welp = errors2.Wrapf(err, "⚠ invalid saveData format - is this an old backup file? (code: 1)")
			return
		}

		// phrase -> key
		aesKey32, err := bip39.EntropyFromMnemonic(artifact.Mnemonics)
		if err != nil {
			welp = fmt.Errorf("⚠ failed to generate key from mnemonic, are your words correct? %s", err)
			return
		}
		// This key is the mnemonic's entropy, so it must not survive in memory. Deferring inside
		// the loop is deliberate: every decrypt step below can return early, and a defer is the
		// only cleanup that covers all of those paths. The loop body still clears the key at the
		// end of its own iteration, so a key is zeroed as soon as its file is done; this defer is
		// the backstop for the error returns. Input files are few, so the piled-up defers are fine.
		defer clear(aesKey32)

		// decrypt the vaults into clear vaults
		for vID, entry := range saveData.Vaults {
			// only look at the vault we're interested in, if one was supplied
			if !justListingVaults && vID != vaultID {
				continue
			}

			var cipheredVault CipheredVault
			var lastRequestID string
			if entry.IsLegacy {
				// take the highest reshareNonce we have saved (best effort)
				nonces := make(map[int]bool, len(entry.LegacyByNonce))
				for nonce := range entry.LegacyByNonce {
					nonces[nonce] = true
				}
				lastReshareNonce := pickLastLegacyNonce(nonces, vID, clearVaults, nonceOverride, nonceOverrideSet, justListingVaults, vaultLastLegacyNonces, presentation)
				if lastReshareNonce == -1 {
					//welp = fmt.Errorf("⚠ no share data found for vault `%s` in save file", vID)
					continue // not a show stopper
				}
				cipheredVault = entry.LegacyByNonce[lastReshareNonce]
				lastRequestID = strconv.Itoa(lastReshareNonce)
			} else {
				// The exporter directly names the current request id; honor -request-id if it
				// asks for a different one this file doesn't have (not a show stopper - this
				// file simply doesn't contribute to this vault).
				requestID := entry.CurrentRequestID
				if !justListingVaults && requestIDOverride != "" {
					requestID = requestIDOverride
				}
				cv, ok := entry.Requests[requestID]
				if !ok {
					continue // not a show stopper
				}
				cipheredVault = cv
				lastRequestID = requestID
				// Listing is best-effort: disagreement between files is tolerable because
				// listing never reconstructs keys. Recovery mode must reject it — mixing
				// shares from different reshares produces garbage.
				if !justListingVaults {
					if welp = rejectOnRequestIDDisagreement(vID, lastRequestID, clearVaults, vaultLastRequestIDs); welp != nil {
						return
					}
				}
			}

			// DECRYPT
			// iv/tag are hex in legacy exports and base64 in current ones; decode by
			// field length so either format recovers. See data.DecodeGcmField.
			aesNonce, err := data.DecodeGcmField(cipheredVault.CipherParams.IV, data.GcmIVBytes)
			if err != nil {
				welp = errors2.Errorf("⚠ failed to decrypt vault %s: %s (on nonce decode)", vID, err)
				return
			}
			aesTag, err := data.DecodeGcmField(cipheredVault.CipherParams.Tag, data.GcmTagBytes)
			if err != nil {
				welp = errors2.Errorf("⚠ failed to decrypt vault %s: %s (on tag decode)", vID, err)
				return
			}
			aesCT, err := base64.StdEncoding.DecodeString(cipheredVault.CipherTextB64)
			if err != nil {
				welp = errors2.Errorf("⚠ failed to decrypt vault %s: %s (on ciphertext decode)", vID, err)
				return
			}

			// init AES-GCM cipher
			aesBlk, err := aes.NewCipher(aesKey32)
			if err != nil {
				welp = errors2.Errorf("⚠ failed to decrypt vault %s: %s (on cipher init 1)", vID, err)
				return
			}
			aesGCM, err := cipher.NewGCM(aesBlk)
			if err != nil {
				welp = errors2.Errorf("⚠ failed to decrypt vault %s: %s (on cipher init 2)", vID, err)
				return
			}

			// append the tag to the ciphertext, which is what golang's GCM implementation expects
			aesCT = append(aesCT, aesTag...)
			plainload, err := aesGCM.Open(nil, aesNonce, aesCT, nil)
			if err != nil {
				welp = errors2.Errorf("⚠ failed to decrypt vault %s: %s (on decrypt)", vID, err)
				return
			}
			// Zero the decrypted payload when Prepare returns, on every path (including the hash
			// mismatch below). This reduces memory residue only: json.Unmarshal copies fields such as
			// the legacy shares into Go strings, which cannot be zeroed. Nothing returned aliases
			// this buffer, since decoding always copies.
			defer clear(plainload)
			expHash := sha512.Sum512(plainload)
			if hex.EncodeToString(expHash[:]) != cipheredVault.Hash {
				welp = errors2.Errorf("⚠ failed to decrypt vault %s: hash mismatch", vID)
				return
			}

			if entry.IsLegacy {
				// Legacy flat-nonce JSON: the decrypted payload is a ClearVault object carrying the
				// vault name, threshold, and its shares as tss-lib "V2" JSON strings. Unmarshal into a
				// temporary value first and validate its quorum against any quorum already recorded
				// for this vault (e.g. from a v5 mobile file processed earlier) via the shared
				// threshold helper, rather than letting this file's ClearVault blindly replace state a
				// prior file already validated — a conflicting threshold must be a hard error
				// regardless of file processing order.
				var legacyVault ClearVault
				if err = json.Unmarshal(plainload, &legacyVault); err != nil {
					welp = errors2.Wrapf(err, "invalid saveData format - is this an old backup file? (code: 3)")
					return
				}
				if legacyVault.Quroum > 0 {
					if welp = ensureClearVaultThreshold(clearVaults, vID, legacyVault.Quroum,
						fmt.Sprintf("legacy backup for vault %s at request %s", vID, lastRequestID)); welp != nil {
						return
					}
				} else if _, ok := clearVaults[vID]; !ok {
					// Legacy backup with no quorum recorded: register the vault so it still lists and can
					// reconstruct once a -threshold flag supplies the quorum. A quorum already established
					// by another file for this vault is left alone.
					clearVaults[vID] = &ClearVault{Name: vID}
				}
				clearVaults[vID].Name = legacyVault.Name
				clearVaults[vID].SharesLegacy = legacyVault.SharesLegacy
				clearVaults[vID].Curves = legacyVault.Curves
				clearVaults[vID].LastRequestID = lastRequestID

				// rack up the shares
				sharesECDSA, sharesEDDSA := clearVaults[vID].SharesLegacy, ([]string)(nil)
				if sharesECDSA == nil {
					for _, curve := range clearVaults[vID].Curves {
						if strings.ToUpper(curve.Algorithm) == "ECDSA" {
							sharesECDSA = curve.Shares
						} else if strings.ToUpper(curve.Algorithm) == "EDDSA" {
							sharesEDDSA = curve.Shares
						}
					}
				}

				// Build up shares lists
				// - Ensure that ECDSA shares were found.
				// - EdDSA shares may not be set for a legacy vault, so we won't catch that as a blocking issue
				var vaultSharesECDSA []*ecdsa_keygen.LocalPartySaveData
				var vaultSharesEDDSA []*eddsa_keygen.LocalPartySaveData
				// ECDSA
				if sharesECDSA == nil {
					welp = fmt.Errorf("no legacy or new shares found for vault %s %s", vID, clearVaults[vID].Name)
					return
				}
				if vaultSharesECDSA, welp = inflateSharesForCurve[ecdsa_keygen.LocalPartySaveData](sharesECDSA, quietShares, opts.secrets); welp != nil {
					return
				}
				if welp = requireShareSecrets(vaultSharesECDSA, presentation.path(artifact.Path), vID); welp != nil {
					return
				}
				if _, ok := vaultAllSharesECDSA[vID]; !ok {
					vaultAllSharesECDSA[vID] = make([]*ecdsa_keygen.LocalPartySaveData, 0, len(sharesECDSA))
				}
				vaultAllSharesECDSA[vID] = append(vaultAllSharesECDSA[vID], vaultSharesECDSA...)
				// / ECDSA
				// EDDSA
				if sharesEDDSA != nil {
					if vaultSharesEDDSA, welp = inflateSharesForCurve[eddsa_keygen.LocalPartySaveData](sharesEDDSA, quietShares, opts.secrets); welp != nil {
						return
					}
					if welp = requireShareSecrets(vaultSharesEDDSA, presentation.path(artifact.Path), vID); welp != nil {
						return
					}
					if _, ok := vaultAllSharesEDDSA[vID]; !ok {
						vaultAllSharesEDDSA[vID] = make([]*eddsa_keygen.LocalPartySaveData, 0, len(sharesEDDSA))
						vaultHasEDDSA[vID] = true
					}
					vaultAllSharesEDDSA[vID] = append(vaultAllSharesEDDSA[vID], vaultSharesEDDSA...)
				}
				// / EDDSA
			} else {
				// v4/v5 mobile export: the decrypted payload is a mobile share payload — the v5
				// object {threshold, shares} or the legacy v4 bare shares array. Its opaque share
				// bytes decode to the SAME tss-lib save data as a .dr file, so they merge into the
				// same reconstruction. See dr.ParseMobileSharePayload.
				parsedMobile, err := dr.ParseMobileSharePayload(plainload)
				if err != nil {
					welp = errors2.Wrapf(err, "invalid saveData format - is this an old backup file? (code: 3)")
					return
				}
				for _, s := range parsedMobile.ECDSA {
					opts.secrets.addShare(s)
				}
				for _, s := range parsedMobile.EdDSA {
					opts.secrets.addShare(s)
				}
				if parsedMobile.VaultId != vID {
					welp = fmt.Errorf("⚠ mobile backup for vault %s at request %s carries mismatched embedded vault id %s", vID, lastRequestID, parsedMobile.VaultId)
					return
				}
				if welp = requireShareSecrets(parsedMobile.ECDSA, presentation.path(artifact.Path), vID); welp != nil {
					return
				}
				if welp = requireShareSecrets(parsedMobile.EdDSA, presentation.path(artifact.Path), vID); welp != nil {
					return
				}
				mobileVaults[vID] = true

				// Threshold is STRICTLY the mobile file's own (v5) or the -threshold flag; it is
				// never borrowed from a .dr file (enforced at reconstruction). A v5 payload's
				// threshold also cross-checks any other file's threshold for this vault via
				// ensureClearVaultThreshold (a mismatch is a hard error, not a silent pick).
				if parsedMobile.HasThreshold {
					if welp = ensureClearVaultThreshold(clearVaults, vID, parsedMobile.Threshold,
						fmt.Sprintf("mobile backup for vault %s at request %s", vID, lastRequestID)); welp != nil {
						return
					}
					mobileFileThreshold[vID] = true
				} else if _, ok := clearVaults[vID]; !ok {
					// Legacy v4 mobile with no threshold: register the vault so it still lists and can
					// reconstruct once a -threshold flag supplies the quorum.
					clearVaults[vID] = &ClearVault{Name: vID}
				}
				clearVaults[vID].LastRequestID = lastRequestID

				if len(parsedMobile.ECDSA) == 0 {
					welp = fmt.Errorf("no ECDSA shares found for vault %s in mobile backup", vID)
					return
				}
				vaultAllSharesECDSA[vID] = append(vaultAllSharesECDSA[vID], parsedMobile.ECDSA...)
				if parsedMobile.HasEdDSA {
					vaultAllSharesEDDSA[vID] = append(vaultAllSharesEDDSA[vID], parsedMobile.EdDSA...)
					vaultHasEDDSA[vID] = true
				}
			}
		}

		clear(aesKey32)
	}

	// Fold in the .dr shares accumulated above: for each vault, walk the previousRequestId chain
	// (or honor a -request-id override) to find its current reshare, then merge that reshare's
	// shares into the same pools used by the JSON path.
	bundleHints := inputs.BundleCurrentRequestIDs()
	var selectionWarnings []Warning

	// Collapse signers supplied through several files before the selection compares share counts
	// against thresholds; a signer present in both paths is handled by jsonExtras and below.
	droppedShares := make(map[string]int)
	dedup := func(vID, where string, ec []*ecdsa_keygen.LocalPartySaveData, ed []*eddsa_keygen.LocalPartySaveData) (
		[]*ecdsa_keygen.LocalPartySaveData, []*eddsa_keygen.LocalPartySaveData, error) {
		keptEC, keptED, dropped, err := dedupShares(ec, ed)
		if err != nil && !justListingVaults {
			return nil, nil, fmt.Errorf("⚠ vault %s%s: %w", vID, where, err)
		}
		droppedShares[vID] += dropped
		return keptEC, keptED, nil
	}
	dedupPools := func() error {
		for vID := range vaultAllSharesECDSA {
			keptEC, keptED, err := dedup(vID, "", vaultAllSharesECDSA[vID], vaultAllSharesEDDSA[vID])
			if err != nil {
				return err
			}
			vaultAllSharesECDSA[vID] = keptEC
			if _, ok := vaultAllSharesEDDSA[vID]; ok {
				vaultAllSharesEDDSA[vID] = keptED
			}
		}
		return nil
	}
	if welp = dedupPools(); welp != nil {
		return
	}
	for vID, chain := range drSharesByVault {
		for reqID, entry := range chain {
			if entry.ecdsa, entry.eddsa, welp = dedup(vID, " at request "+reqID, entry.ecdsa, entry.eddsa); welp != nil {
				return
			}
		}
	}

	for vID, chain := range drSharesByVault {
		var requestID string
		var selWarnings []Warning

		if justListingVaults {
			requestID = chain.pickForListing()
		} else {
			var err error
			requestID, selWarnings, err = chain.pick(
				requestIDOverride,
				bundleHints[vID],
				jsonContribution{
					RequestID: vaultLastRequestIDs[vID],
					ECDSA:     len(vaultAllSharesECDSA[vID]),
					EdDSA:     len(vaultAllSharesEDDSA[vID]),

					ECDSAShareIDs: shareIDs(vaultAllSharesECDSA[vID], ecdsaSecrets),
					EdDSAShareIDs: shareIDs(vaultAllSharesEDDSA[vID], eddsaSecrets),
				},
			)
			if err != nil {
				welp = fmt.Errorf("vault %s: %w", vID, err)
				// A failed selection returns no warnings, so the reason the count is short goes here,
				// including signers counted once because they came in both a JSON and a .dr file.
				dropped := droppedShares[vID]
				var short *notEnoughSharesError
				if errors.As(err, &short) {
					dropped += short.duplicates
				}
				if dropped > 0 {
					welp = fmt.Errorf("%w; %s", welp, duplicateShareMessage(dropped))
				}
				return
			}
		}
		selectionWarnings = append(selectionWarnings, selWarnings...)

		if requestID == "" {
			continue
		}
		chosen := chain[requestID]

		// Listing never reconstructs keys, so it neither sets JSON shares aside nor rejects a
		// disagreement between the JSON path and the .dr chain.
		if !justListingVaults {
			// The selection counts JSON-path shares bound to a request only toward that request
			// (jsonExtras), so a different pick was made without them: they belong to another
			// reshare. Set them aside, with the threshold and mobile flags they brought, rather
			// than mix them in.
			if jsonRequestID := vaultLastRequestIDs[vID]; jsonRequestID != "" && jsonRequestID != requestID {
				selectionWarnings = append(selectionWarnings, Warning{
					Code: WarningReshareFallback,
					Message: fmt.Sprintf("set aside %d share(s) from JSON backups at request %s: request %s was recovered from .dr files alone",
						len(vaultAllSharesECDSA[vID]), jsonRequestID, requestID),
					VaultID: vID,
				})
				delete(vaultAllSharesECDSA, vID)
				delete(vaultAllSharesEDDSA, vID)
				delete(vaultHasEDDSA, vID)
				delete(mobileVaults, vID)
				delete(mobileFileThreshold, vID)
				delete(vaultLastRequestIDs, vID)
				if cv := clearVaults[vID]; cv != nil {
					cv.Quroum = 0
				}
			}
			if welp = rejectOnRequestIDDisagreement(vID, requestID, clearVaults, vaultLastRequestIDs); welp != nil {
				return
			}
		}
		if err := ensureClearVaultThreshold(clearVaults, vID, chosen.threshold,
			fmt.Sprintf(".dr files for vault %s at request %s", vID, requestID)); err != nil {
			welp = err
			return
		}
		vaultAllSharesECDSA[vID] = append(vaultAllSharesECDSA[vID], chosen.ecdsa...)
		if chosen.hasEdDSA {
			vaultAllSharesEDDSA[vID] = append(vaultAllSharesEDDSA[vID], chosen.eddsa...)
			vaultHasEDDSA[vID] = true
		}
		if cv := clearVaults[vID]; cv != nil {
			cv.LastRequestID = requestID
		}
	}

	// The chosen reshare may repeat a signer the JSON path already supplied.
	if welp = dedupPools(); welp != nil {
		return
	}
	dupVaultIDs := make([]string, 0, len(droppedShares))
	for vID, dropped := range droppedShares {
		if dropped > 0 {
			dupVaultIDs = append(dupVaultIDs, vID)
		}
	}
	sort.Strings(dupVaultIDs)
	for _, vID := range dupVaultIDs {
		selectionWarnings = append(selectionWarnings, duplicateShareWarning(vID, droppedShares[vID]))
	}

	// populate vault IDs
	vaultIDs := make([]string, 0, len(artifacts)*16)
	for vID := range clearVaults {
		vaultIDs = append(vaultIDs, vID)
	}
	sort.Strings(vaultIDs)

	// Create the list of ordered vaults from the ordered vault IDs
	orderedVaults := make([]ui.VaultPickerItem, 0, len(vaultIDs))
	for _, vID := range vaultIDs {
		vault := clearVaults[vID]
		vaultFormData := ui.VaultPickerItem{VaultID: vID, Name: vault.Name, Quorum: vault.Quroum, LastRequestID: vault.LastRequestID, NumberOfShares: len(vaultAllSharesECDSA[vID])}
		orderedVaults = append(orderedVaults, vaultFormData)
	}

	return &Result{
		Vaults:              clearVaults,
		SharesECDSA:         vaultAllSharesECDSA,
		SharesEdDSA:         vaultAllSharesEDDSA,
		HasEdDSA:            vaultHasEDDSA,
		MobileVaults:        mobileVaults,
		MobileFileThreshold: mobileFileThreshold,
		OrderedVaults:       orderedVaults,
		Warnings:            append(append([]Warning(nil), inputs.warnings...), selectionWarnings...),
	}, nil
}

// processDRFile decrypts a Virtual Signer .dr file and folds its shares into the same per-vault
// share pools the legacy mnemonic-encrypted path populates, so a single recovery run can mix both
// file formats for the same vault. secrets (nil outside Verify) records the decrypted share values
// as soon as they exist, so a file skipped or rejected below is still wiped by a verify-only pass.
func processDRFile(path string, privateKeysPEM [][]byte, vaultID string, justListingVaults bool,
	drSharesByVault map[string]drReshareChain, presentation ErrorPresentation, secrets *secretTracker) error {

	if len(privateKeysPEM) == 0 {
		return fmt.Errorf("⚠ %s %w", presentation.path(path), ErrPrivateKeyRequired)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("⚠ failed to read file(%s): %s", presentation.path(path), presentation.err(err))
	}

	// Try every key. DecryptAndParse rejects a bad envelope before spending a decapsulation, so a
	// file that is corrupt or in an unsupported format fails the same cheap way for every key —
	// which is also why the first attempt's error is the one worth reporting.
	var parsed *dr.Parsed
	var firstErr error
	for _, keyPEM := range privateKeysPEM {
		p, err := dr.DecryptAndParse(keyPEM, raw)
		if err == nil {
			parsed = p
			break
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if parsed == nil {
		if len(privateKeysPEM) > 1 {
			return fmt.Errorf("⚠ failed to decrypt %s: %s (tried %d keys)",
				presentation.path(path), presentation.err(firstErr), len(privateKeysPEM))
		}
		return fmt.Errorf("⚠ failed to decrypt %s: %s", presentation.path(path), presentation.err(firstErr))
	}
	secrets.addDR(parsed)

	// The reconstructed vault ID and threshold come from the decrypted (AEAD-authenticated)
	// payload, not the plaintext envelope fields, since the latter aren't tamper-evident.
	var vID string
	var threshold int
	switch parsed.Kind {
	case dr.KindECDSA:
		vID, threshold = parsed.ECDSA.VaultId, parsed.ECDSA.Threshold
	case dr.KindEdDSA:
		vID, threshold = parsed.EdDSA.VaultId, parsed.EdDSA.Threshold
	}

	// only look at the vault we're interested in, if one was supplied
	if !justListingVaults && vID != vaultID {
		return nil
	}
	if threshold < 1 {
		return fmt.Errorf("⚠ %s does not carry a valid threshold", presentation.path(path))
	}

	requestID := parsed.Envelope.RequestId
	if requestID == "" {
		return fmt.Errorf("⚠ %s does not carry a requestId", presentation.path(path))
	}
	byRequestID, ok := drSharesByVault[vID]
	if !ok {
		byRequestID = make(drReshareChain)
		drSharesByVault[vID] = byRequestID
	}
	entry, ok := byRequestID[requestID]
	if !ok {
		entry = &drVaultShares{threshold: threshold, previousRequestId: parsed.Envelope.PreviousRequestId}
		byRequestID[requestID] = entry
	} else if entry.threshold != threshold {
		return fmt.Errorf("⚠ %s: threshold %d disagrees with another .dr file at the same request %s for vault %s (%d)",
			presentation.path(path), threshold, requestID, vID, entry.threshold)
	} else if entry.previousRequestId != parsed.Envelope.PreviousRequestId {
		return fmt.Errorf("⚠ %s: previous request id %q disagrees with another .dr file at the same request %s for vault %s (%q)",
			presentation.path(path), parsed.Envelope.PreviousRequestId, requestID, vID, entry.previousRequestId)
	}

	switch parsed.Kind {
	case dr.KindECDSA:
		shares, err := parsed.ECDSA.ToECDSASaveData()
		if err != nil {
			return fmt.Errorf("⚠ %s: %s", presentation.path(path), err)
		}
		if err := requireShareSecrets(shares, presentation.path(path), vID); err != nil {
			return err
		}
		entry.ecdsa = append(entry.ecdsa, shares...)
	case dr.KindEdDSA:
		shares, err := parsed.EdDSA.ToEdDSASaveData()
		if err != nil {
			return fmt.Errorf("⚠ %s: %s", presentation.path(path), err)
		}
		if err := requireShareSecrets(shares, presentation.path(path), vID); err != nil {
			return err
		}
		entry.eddsa = append(entry.eddsa, shares...)
		entry.hasEdDSA = true
	}
	return nil
}

// ensureClearVaultThreshold makes sure a ClearVault entry exists for a vault (a vault first seen
// via a .dr file carries no Name, only a VaultId), and errors out if a legacy, mobile or .dr input
// states a threshold that disagrees with one already established for this vault from another input
// file. source is a human-readable description of the input file, used in error messages.
func ensureClearVaultThreshold(clearVaults ClearVaultMap, vID string, threshold int, source string) error {
	if threshold < 1 {
		return fmt.Errorf("⚠ %s does not carry a valid threshold", source)
	}
	existing, ok := clearVaults[vID]
	if !ok {
		clearVaults[vID] = &ClearVault{Name: vID, Quroum: threshold}
		return nil
	}
	if existing.Quroum != 0 && existing.Quroum != threshold {
		return fmt.Errorf("⚠ vault %s: threshold mismatch between input files (%d vs %d). "+
			"Make sure all supplied files are from the same vault epoch", vID, existing.Quroum, threshold)
	}
	existing.Quroum = threshold
	return nil
}

// requireShareSecrets rejects a decoded share that has no secret value (Xi) or no share ID. Such a
// share still states the vault's public key, so without this check Verify would count it towards
// the threshold and report the vault recoverable, and recovery would only fail at reconstruction
// with an unclear error. Failing here names the file instead. source is the file as presented.
func requireShareSecrets[T SaveData](shares []*T, source, vID string) error {
	for i, s := range shares {
		xi, id := secretOf(s)
		switch {
		case xi == nil:
			return fmt.Errorf("⚠ %s: share %d for vault %s has no secret share value (Xi), so this file cannot be used to recover the vault",
				source, i+1, vID)
		case id == nil:
			return fmt.Errorf("⚠ %s: share %d for vault %s has no share ID, so this file cannot be used to recover the vault",
				source, i+1, vID)
		}
	}
	return nil
}

// secretOf returns a decoded share's secret value (Xi) and share ID, or nils for a nil share.
func secretOf(share any) (xi, shareID *big.Int) {
	switch s := share.(type) {
	case *ecdsa_keygen.LocalPartySaveData:
		if s != nil {
			return s.Xi, s.ShareID
		}
	case *eddsa_keygen.LocalPartySaveData:
		if s != nil {
			return s.Xi, s.ShareID
		}
	}
	return nil, nil
}

// inflateSharesForCurve inflates shares for a specific curve. secrets (nil outside Verify) records
// each decoded share's secret value straight away, so it is wiped even if a later share fails.
func inflateSharesForCurve[T SaveData](shares []string, justListingVaults bool, secrets *secretTracker) ([]*T, error) {
	shareDatas := make([]*T, len(shares))
	for j, strShare := range shares {
		// handle compressed "V2" format (ECDSA)
		hadPrefix := strings.HasPrefix(strShare, v2MagicPrefix)
		if hadPrefix {
			strShare = strings.TrimPrefix(strShare, v2MagicPrefix)
			expShareID, b64Part, found := strings.Cut(strShare, "_")
			if !found {
				err := errors.New("failed to split on share ID delim in V2 save data")
				return nil, err
			}
			deflated, err := base64.StdEncoding.DecodeString(b64Part)
			if err != nil {
				err2 := errors2.Wrapf(err, "failed to decode base64 part of V2 save data")
				return nil, err2
			}
			inflated, err := data.InflateSaveDataJSON(deflated)
			if err != nil {
				return nil, err
			}
			// shareID integrity check
			abridgedData := new(struct {
				ShareID *big.Int `json:"shareID"`
			})
			if err = json.Unmarshal(inflated, abridgedData); err != nil {
				err2 := errors2.Wrapf(err, "invalid data format - is this an old backup file? (code: 4)")
				return nil, err2
			}
			if abridgedData.ShareID.String() != expShareID {
				err = fmt.Errorf("share ID mismatch in V2 save data with ShareID %s", abridgedData.ShareID)
				return nil, err
			}
			strShare = string(inflated)

			// log deflated vs inflated sizes in KB
			if !justListingVaults {
				fmt.Printf("Processing V2 share %s.\t %.1f KB → %.1f KB\n",
					abridgedData.ShareID, float64(len(deflated))/1024, float64(len(inflated))/1024)
			}
		}
		// proceed with regular json unmarshal
		shareData := new(T)
		if err := json.Unmarshal([]byte(strShare), shareData); err != nil {
			err2 := errors2.Wrapf(err, "invalid data format - is this an old backup file? (code: 4)")
			return nil, err2
		}
		secrets.addShare(shareData)
		shareDatas[j] = shareData
	}
	return shareDatas, nil
}
