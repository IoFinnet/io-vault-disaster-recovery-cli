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
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/data"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/iofinnet/tss-lib/v3/tss"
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

	// origins names the input file of every share, for VerifyRecoveredKeys' errors.
	origins shareOrigins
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

// Options are Prepare's inputs. The zero value means listing mode, CLI-style error
// presentation, and no overrides.
type Options struct {
	VaultID           string
	NonceOverride     int // read only when NonceOverrideSet
	NonceOverrideSet  bool
	RequestIDOverride string
	PrivateKeysPEM    [][]byte
	Presentation      ErrorPresentation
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

	artifacts := inputs.artifacts

	// Internal & returned data structures
	clearVaults := make(ClearVaultMap, len(artifacts)*16)
	vaultAllSharesECDSA := make(VaultAllSharesECDSA, len(artifacts)*16) // headroom
	vaultAllSharesEDDSA := make(VaultAllSharesEdDSA, len(artifacts)*16)
	vaultHasEDDSA := make(map[string]bool, len(artifacts)*16)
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
	// origins names the input file of every decoded share, for errors about a share.
	origins := make(shareOrigins)
	var selectionWarnings []Warning

	// Read every JSON backup first: the reshare of a legacy flat-nonce vault is chosen across all
	// files (see newestLegacyNonces), so it must be known before any file's shares are taken.
	savedByArtifact := make(map[int]*SavedData, len(artifacts))
	for i, artifact := range artifacts {
		if isDRArtifact(artifact) {
			continue
		}
		saveData, err := readSavedData(artifact, presentation)
		if err != nil {
			welp = err
			return
		}
		savedByArtifact[i] = saveData
	}
	legacyTargets := newestLegacyNonces(savedByArtifact, vaultID, nonceOverride, nonceOverrideSet && !justListingVaults)

	// Every share decoded below is recorded, and the ones not handed back in res are cleared on
	// the way out. On an error return res is nil, so all of them are.
	var decoded decodedShares
	defer func() {
		decoded.addChains(drSharesByVault)
		decoded.wipeUnused(res)
	}()

	// The decrypted vault currently being read. It holds the shares, so it is cleared at the end
	// of its iteration below, or here when an error returns early. Each buffer is cleared once.
	var plainload []byte
	defer func() { wipe(plainload) }()

	// Process each vault data file
	for i, artifact := range artifacts {
		if isDRArtifact(artifact) {
			drWarnings, err := processDRFile(artifact, privateKeysPEM, vaultID, justListingVaults, drSharesByVault, origins, presentation)
			selectionWarnings = append(selectionWarnings, drWarnings...)
			if err != nil {
				welp = err
				return
			}
			continue
		}

		saveData := savedByArtifact[i]
		source := artifact.label(presentation)

		// phrase -> key
		aesKey32, err := bip39.EntropyFromMnemonic(artifact.Mnemonics)
		if err != nil {
			welp = fmt.Errorf("⚠ failed to generate key from the mnemonic for backup file `%s`, are your words correct? %s",
				source, mnemonicError(err, artifact.Mnemonics))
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
				// take the highest reshareNonce this file has saved, honoring the nonce override
				lastReshareNonce := newestLegacyNonce(entry.LegacyByNonce, nonceOverride, nonceOverrideSet && !justListingVaults)
				if lastReshareNonce == -1 {
					continue // not a show stopper
				}
				if target := legacyTargets[vID]; lastReshareNonce < target {
					// Another file holds a newer reshare of this vault: this one predates it (for
					// example a signer the newer reshare removed). Its shares would reconstruct a
					// wrong key alongside the newer ones, so it is left out.
					selectionWarnings = append(selectionWarnings, legacyNonceSetAsideWarning(vID, source, lastReshareNonce, target))
					continue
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
			plainload, err = aesGCM.Open(nil, aesNonce, aesCT, nil)
			if err != nil {
				welp = errors2.Errorf("⚠ failed to decrypt vault %s: %s (on decrypt)", vID, err)
				return
			}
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
				if welp = limits.CheckJSONDepth(plainload, "decrypted vault "+vID); welp != nil {
					return
				}
				if err = json.Unmarshal(plainload, &legacyVault); err != nil {
					welp = dr.DecodeError(fmt.Sprintf("invalid saveData format for vault %s in backup file `%s` - "+
						"is this an old backup file? (code: 3)", vID, source), err)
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
				if vaultSharesECDSA, welp = inflateSharesForCurve[ecdsa_keygen.LocalPartySaveData](sharesECDSA, justListingVaults,
					legacyShareSource(source, vID, "ECDSA")); welp != nil {
					return
				}
				decoded.add(vaultSharesECDSA, nil)
				recordOrigins(origins, vaultSharesECDSA, source)
				if _, ok := vaultAllSharesECDSA[vID]; !ok {
					vaultAllSharesECDSA[vID] = make([]*ecdsa_keygen.LocalPartySaveData, 0, len(sharesECDSA))
				}
				vaultAllSharesECDSA[vID] = append(vaultAllSharesECDSA[vID], vaultSharesECDSA...)
				// / ECDSA
				// EDDSA
				if sharesEDDSA != nil {
					if vaultSharesEDDSA, welp = inflateSharesForCurve[eddsa_keygen.LocalPartySaveData](sharesEDDSA, justListingVaults,
						legacyShareSource(source, vID, "EdDSA")); welp != nil {
						return
					}
					decoded.add(nil, vaultSharesEDDSA)
					recordOrigins(origins, vaultSharesEDDSA, source)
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
					welp = errors2.Wrapf(err, "invalid saveData format for vault %s in backup file `%s` - "+
						"is this an old backup file? (code: 3)", vID, source)
					return
				}
				decoded.add(parsedMobile.ECDSA, parsedMobile.EdDSA)
				if parsedMobile.VaultId != vID {
					welp = fmt.Errorf("⚠ mobile backup for vault %s at request %s carries mismatched embedded vault id %s", vID, lastRequestID, parsedMobile.VaultId)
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
				recordOrigins(origins, parsedMobile.ECDSA, source)
				recordOrigins(origins, parsedMobile.EdDSA, source)
				vaultAllSharesECDSA[vID] = append(vaultAllSharesECDSA[vID], parsedMobile.ECDSA...)
				if parsedMobile.HasEdDSA {
					vaultAllSharesEDDSA[vID] = append(vaultAllSharesEDDSA[vID], parsedMobile.EdDSA...)
					vaultHasEDDSA[vID] = true
				}
			}
			wipe(plainload)
			plainload = nil
		}

		clear(aesKey32)
	}
	// Record the .dr shares now, before deduplication drops any of them from the chains.
	decoded.addChains(drSharesByVault)

	// Fold in the .dr shares accumulated above: for each vault, walk the previousRequestId chain
	// (or honor a -request-id override) to find its current reshare, then merge that reshare's
	// shares into the same pools used by the JSON path.
	bundleHints := inputs.BundleCurrentRequestIDs()

	// Collapse signers supplied through several files before the selection compares share counts
	// against thresholds; a signer present in both paths is handled by jsonExtras and below.
	droppedShares := make(map[string]int)
	dedup := func(vID, where string, ec []*ecdsa_keygen.LocalPartySaveData, ed []*eddsa_keygen.LocalPartySaveData) (
		[]*ecdsa_keygen.LocalPartySaveData, []*eddsa_keygen.LocalPartySaveData, error) {
		keptEC, keptED, dropped, err := dedupShares(ec, ed, origins)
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

					ECDSAShareIDs: shareIDs(vaultAllSharesECDSA[vID], ecdsaSecrets, ecdsaOrder()),
					EdDSAShareIDs: shareIDs(vaultAllSharesEDDSA[vID], eddsaSecrets, eddsaOrder()),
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
	// The shares of the vault to recover must all carry its public key.
	if !justListingVaults {
		if welp = checkSharePublicKeys(vaultAllSharesECDSA[vaultID], ecdsaPub, tss.S256(), "ECDSA", origins); welp != nil {
			return
		}
		if welp = checkSharePublicKeys(vaultAllSharesEDDSA[vaultID], eddsaPub, tss.Edwards(), "EdDSA", origins); welp != nil {
			return
		}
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
		vaultFormData := ui.VaultPickerItem{VaultID: vID, Name: vault.Name, Quorum: vault.Quroum, NumberOfShares: len(vaultAllSharesECDSA[vID])}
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
		origins:             origins,
	}, nil
}

// isDRArtifact reports whether an input is a Virtual Signer .dr file rather than a JSON backup.
func isDRArtifact(a Artifact) bool {
	return strings.EqualFold(filepath.Ext(a.Path), ".dr")
}

// readSavedData reads and decodes one mnemonic-encrypted JSON backup (legacy flat-nonce or
// mobile v4/v5). Nothing is decrypted yet.
func readSavedData(artifact Artifact, presentation ErrorPresentation) (*SavedData, error) {
	what := fmt.Sprintf("backup file `%s`", artifact.label(presentation))
	content, err := limits.ReadFile(artifact.Path, limits.MaxJSONBackupBytes, what)
	if errors.Is(err, limits.ErrExceeded) {
		return nil, fmt.Errorf("⚠ %w", err)
	}
	if err != nil {
		redactedPath, redactedErr := presentation.path(artifact.Path), presentation.err(err)
		log.Printf("⚠ failed to read file(%s): %s", redactedPath, redactedErr)
		return nil, fmt.Errorf("⚠ failed to read file (%s): %s", redactedPath, redactedErr)
	}
	if err := limits.CheckJSONDepth(content, what); err != nil {
		return nil, fmt.Errorf("⚠ %w", err)
	}
	saveData := new(SavedData)
	if err := json.Unmarshal(content, saveData); err != nil {
		return nil, errors2.Wrapf(err, "⚠ invalid saveData format - is this an old backup file? (code: 1)")
	}
	return saveData, nil
}

// newestLegacyNonce returns the highest reshare nonce in one legacy vault entry, or only the
// override when it is set (and present). Returns -1 when no nonce qualifies.
func newestLegacyNonce(byNonce map[int]CipheredVault, nonceOverride int, useOverride bool) int {
	newest := -1
	for nonce := range byNonce {
		if useOverride && nonce != nonceOverride {
			continue
		}
		newest = max(newest, nonce)
	}
	return newest
}

// newestLegacyNonces picks, per legacy flat-nonce vault, the reshare nonce to recover: the
// highest one any input file holds for it. Legacy files carry no chain pointer, so this is the
// only signal of which reshare is current; files whose own newest nonce is older are set aside
// rather than mixed in. With vaultID set, only that vault is considered.
func newestLegacyNonces(saved map[int]*SavedData, vaultID string, nonceOverride int, useOverride bool) map[string]int {
	targets := make(map[string]int)
	for _, sd := range saved {
		for vID, entry := range sd.Vaults {
			if !entry.IsLegacy || (vaultID != "" && vID != vaultID) {
				continue
			}
			if newest := newestLegacyNonce(entry.LegacyByNonce, nonceOverride, useOverride); newest > -1 {
				if prev, ok := targets[vID]; !ok || newest > prev {
					targets[vID] = newest
				}
			}
		}
	}
	return targets
}

func legacyNonceSetAsideWarning(vID, source string, nonce, target int) Warning {
	return Warning{
		Code:    WarningReshareFallback,
		VaultID: vID,
		Message: fmt.Sprintf("set aside %s: its newest reshare nonce is %d, but another file is at reshare nonce %d "+
			"(it may belong to a signer removed by that reshare). To recover the older reshare instead, "+
			"set the reshare nonce override to %d with that reshare's threshold", source, nonce, target, nonce),
	}
}

// recordOrigins notes the input file every share in shares came from.
func recordOrigins[T any](origins shareOrigins, shares []*T, source string) {
	for _, s := range shares {
		origins[s] = source
	}
}

// processDRFile decrypts a Virtual Signer .dr file and folds its shares into the same per-vault
// share pools the legacy mnemonic-encrypted path populates, so a single recovery run can mix both
// file formats for the same vault. The warnings it returns report envelope metadata that
// disagrees with the authenticated payload.
func processDRFile(artifact Artifact, privateKeysPEM [][]byte, vaultID string, justListingVaults bool,
	drSharesByVault map[string]drReshareChain, origins shareOrigins, presentation ErrorPresentation) ([]Warning, error) {

	path := artifact.Path
	source := artifact.label(presentation)
	if len(privateKeysPEM) == 0 {
		return nil, fmt.Errorf("⚠ %s %w", source, ErrPrivateKeyRequired)
	}

	raw, err := limits.ReadFile(path, limits.MaxDRFileBytes, fmt.Sprintf(".dr file `%s`", source))
	if errors.Is(err, limits.ErrExceeded) {
		return nil, fmt.Errorf("⚠ %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("⚠ failed to read file(%s): %s", source, presentation.err(err))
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
	// The decrypted shares are cleared unless they are added to the chain below.
	kept := false
	defer func() {
		if !kept {
			wipeParsedDR(parsed)
		}
	}()
	if parsed == nil {
		if len(privateKeysPEM) > 1 {
			return nil, fmt.Errorf("⚠ failed to decrypt %s: %s (tried %d keys)",
				source, presentation.err(firstErr), len(privateKeysPEM))
		}
		return nil, fmt.Errorf("⚠ failed to decrypt %s: %s", source, presentation.err(firstErr))
	}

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
		return nil, nil
	}
	if vID == "" {
		return nil, fmt.Errorf("⚠ %s does not carry a vault id in its encrypted payload", source)
	}
	if threshold < 1 {
		return nil, fmt.Errorf("⚠ %s does not carry a valid threshold", source)
	}

	// The payload decides; a different envelope vault id is reported so the user can see that
	// the file was relabelled or mixed up, but the share is kept.
	var warnings []Warning
	if parsed.Envelope.VaultId != vID {
		warnings = append(warnings, Warning{
			Code: WarningEnvelopeMismatch, SourceID: artifact.SourceID, VaultID: vID,
			Message: fmt.Sprintf("%s: the file's envelope names vault %q but its encrypted payload belongs to vault %s; "+
				"using the payload's vault id", source, ui.PlainText(parsed.Envelope.VaultId), vID),
		})
	}

	requestID := parsed.Envelope.RequestId
	if requestID == "" {
		return warnings, fmt.Errorf("⚠ %s does not carry a requestId", source)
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
		return warnings, fmt.Errorf("⚠ %s: threshold %d disagrees with another .dr file at the same request %s for vault %s (%d)",
			source, threshold, requestID, vID, entry.threshold)
	} else if entry.previousRequestId != parsed.Envelope.PreviousRequestId {
		return warnings, fmt.Errorf("⚠ %s: previous request id %q disagrees with another .dr file at the same request %s for vault %s (%q)",
			source, parsed.Envelope.PreviousRequestId, requestID, vID, entry.previousRequestId)
	}

	switch parsed.Kind {
	case dr.KindECDSA:
		shares, err := parsed.ECDSA.ToECDSASaveData()
		if err != nil {
			return warnings, fmt.Errorf("⚠ %s: %s", source, err)
		}
		recordOrigins(origins, shares, source)
		entry.ecdsa = append(entry.ecdsa, shares...)
		kept = true
	case dr.KindEdDSA:
		shares, err := parsed.EdDSA.ToEdDSASaveData()
		if err != nil {
			return warnings, fmt.Errorf("⚠ %s: %s", source, err)
		}
		recordOrigins(origins, shares, source)
		entry.eddsa = append(entry.eddsa, shares...)
		entry.hasEdDSA = true
		kept = true
	}
	return warnings, nil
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

// legacyShareSource names where the shares of one curve of a legacy backup come from, for errors.
func legacyShareSource(source, vaultID, algo string) string {
	return fmt.Sprintf("%s shares of vault %s in backup file `%s`", algo, vaultID, source)
}

// inflateSharesForCurve inflates shares for a specific curve. The share strings come from the
// decrypted vault JSON and cannot be cleared; the byte buffers decoded from them here are. where
// names the shares (see legacyShareSource); an error starts with it and the 1-based position of
// the share that failed.
func inflateSharesForCurve[T SaveData](shares []string, justListingVaults bool, where string) (_ []*T, welp error) {
	shareDatas := make([]*T, len(shares))
	failed := 0
	defer func() {
		if welp != nil {
			wipeSaveData(shareDatas)
			welp = fmt.Errorf("%s, share %d of %d: %w", where, failed+1, len(shares), welp)
		}
	}()
	for j, strShare := range shares {
		failed = j
		var shareJSON []byte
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
				// DecodeString returns what it decoded before the bad character.
				wipe(deflated[:cap(deflated)])
				err2 := errors2.Wrapf(err, "failed to decode base64 part of V2 save data")
				return nil, err2
			}
			inflated, err := data.InflateSaveDataJSON(deflated)
			wipe(deflated)
			if err != nil {
				return nil, err // InflateSaveDataJSON returns no data with an error and clears what it read
			}
			if err := limits.CheckJSONDepth(inflated, "share"); err != nil {
				wipe(inflated)
				return nil, err
			}
			// shareID integrity check
			abridgedData := new(struct {
				ShareID *big.Int `json:"shareID"`
			})
			if err = json.Unmarshal(inflated, abridgedData); err != nil {
				wipe(inflated)
				return nil, dr.DecodeError("invalid data format - is this an old backup file? (code: 4)", err)
			}
			if abridgedData.ShareID.String() != expShareID {
				wipe(inflated)
				err = fmt.Errorf("share ID mismatch in V2 save data with ShareID %s", abridgedData.ShareID)
				return nil, err
			}
			shareJSON = inflated

			// log deflated vs inflated sizes in KB
			if !justListingVaults {
				fmt.Printf("Processing V2 share %s.\t %.1f KB → %.1f KB\n",
					abridgedData.ShareID, float64(len(deflated))/1024, float64(len(inflated))/1024)
			}
		}
		if shareJSON == nil {
			shareJSON = []byte(strShare)
		}
		// proceed with regular json unmarshal
		if err := limits.CheckJSONDepth(shareJSON, "share"); err != nil {
			wipe(shareJSON)
			return nil, err
		}
		shareData := new(T)
		err := json.Unmarshal(shareJSON, shareData)
		wipe(shareJSON)
		// Recorded before the error check: a share that failed halfway may already hold Xi, and
		// the deferred wipe above clears it with the others.
		shareDatas[j] = shareData
		if err != nil {
			return nil, dr.DecodeError("invalid data format - is this an old backup file? (code: 4)", err)
		}
	}
	return shareDatas, nil
}

// mnemonicError keeps the words out of a mnemonic decoding error. go-bip39 names a word it does
// not know, which may be a mistyped word of the real phrase; only its fixed errors are passed on,
// and for unknown words their 1-based positions in mnemonic, never the words.
func mnemonicError(err error, mnemonic string) error {
	if errors.Is(err, bip39.ErrInvalidMnemonic) || errors.Is(err, bip39.ErrChecksumIncorrect) {
		return err
	}
	var unknown []string
	// go-bip39 splits the phrase the same way.
	for i, word := range strings.Fields(mnemonic) {
		if _, ok := bip39.GetWordIndex(word); !ok {
			unknown = append(unknown, strconv.Itoa(i+1))
		}
	}
	switch len(unknown) {
	case 0:
		return errors.New("a word is not in the BIP-39 English word list")
	case 1:
		return fmt.Errorf("word %s is not in the BIP-39 English word list", unknown[0])
	default:
		return fmt.Errorf("words %s are not in the BIP-39 English word list", strings.Join(unknown, ", "))
	}
}
