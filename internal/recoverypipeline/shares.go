// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"fmt"
	"math/big"

	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
)

// Shares that the same signer contributed more than once (the same backup re-exported, or a
// re-encrypted .dr file) must collapse to one: byte-identical files are already dropped by
// dedupArtifacts, but different encodings of one share slip through, inflate the counts the
// reshare selection compares against thresholds, and make VSS reconstruction invert zero and
// panic. The same ShareID with a different Xi means the files come from different reshares.

func ecdsaSecrets(s *ecdsa_keygen.LocalPartySaveData) (shareID, xi *big.Int) { return s.ShareID, s.Xi }
func eddsaSecrets(s *eddsa_keygen.LocalPartySaveData) (shareID, xi *big.Int) { return s.ShareID, s.Xi }

// dedupShares collapses repeated signers in one ECDSA/EdDSA pool pair and reports how many
// signers were dropped. The kept shares are returned even alongside an error, so a listing pass
// can stay best-effort.
func dedupShares(ecdsaShares []*ecdsa_keygen.LocalPartySaveData, eddsaShares []*eddsa_keygen.LocalPartySaveData) (
	[]*ecdsa_keygen.LocalPartySaveData, []*eddsa_keygen.LocalPartySaveData, int, error) {

	keptECDSA, droppedECDSA, errECDSA := dedupByShareID(ecdsaShares, ecdsaSecrets)
	keptEDDSA, droppedEDDSA, errEDDSA := dedupByShareID(eddsaShares, eddsaSecrets)
	dropped := max(droppedECDSA, droppedEDDSA)
	if errECDSA != nil {
		return keptECDSA, keptEDDSA, dropped, fmt.Errorf("ECDSA %w", errECDSA)
	}
	if errEDDSA != nil {
		return keptECDSA, keptEDDSA, dropped, fmt.Errorf("EdDSA %w", errEDDSA)
	}
	return keptECDSA, keptEDDSA, dropped, nil
}

// dedupByShareID keeps the first share for each ShareID (input order) and reports how many were
// dropped. Shares without a ShareID are kept so reconstruction reports them as before.
func dedupByShareID[T any](shares []*T, secrets func(*T) (shareID, xi *big.Int)) ([]*T, int, error) {
	seen := make(map[string]*big.Int, len(shares))
	kept := make([]*T, 0, len(shares))
	var conflict error
	for _, s := range shares {
		shareID, xi := secrets(s)
		if shareID == nil {
			kept = append(kept, s)
			continue
		}
		key := shareID.String()
		prevXi, ok := seen[key]
		if !ok {
			seen[key] = xi
			kept = append(kept, s)
			continue
		}
		if conflict == nil && (prevXi == nil || xi == nil || prevXi.Cmp(xi) != 0) {
			conflict = fmt.Errorf("shares from the same signer differ between files. " +
				"Make sure all supplied files are from the same vault epoch")
		}
	}
	return kept, len(shares) - len(kept), conflict
}

// shareIDs returns the set of ShareIDs in a pool, for counting signers shared with another pool.
func shareIDs[T any](shares []*T, secrets func(*T) (shareID, xi *big.Int)) map[string]bool {
	ids := make(map[string]bool, len(shares))
	for _, s := range shares {
		if shareID, _ := secrets(s); shareID != nil {
			ids[shareID.String()] = true
		}
	}
	return ids
}

// countShared counts the shares in a pool whose ShareID is already in ids.
func countShared[T any](ids map[string]bool, shares []*T, secrets func(*T) (shareID, xi *big.Int)) int {
	if len(ids) == 0 {
		return 0
	}
	n := 0
	for _, s := range shares {
		if shareID, _ := secrets(s); shareID != nil && ids[shareID.String()] {
			n++
		}
	}
	return n
}

func duplicateShareMessage(dropped int) string {
	return fmt.Sprintf("ignored %d duplicate share(s): the same signer was supplied in more than one file", dropped)
}

func duplicateShareWarning(vID string, dropped int) Warning {
	return Warning{Code: WarningDuplicateShare, Message: duplicateShareMessage(dropped), VaultID: vID}
}
