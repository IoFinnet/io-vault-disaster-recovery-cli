// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"fmt"
	"math/big"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/secret"
	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/tss"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
)

// Shares that the same signer contributed more than once (the same backup re-exported, or a
// re-encrypted .dr file) must collapse to one: byte-identical files are already dropped by
// dedupArtifacts, but different encodings of one share slip through, inflate the counts the
// reshare selection compares against thresholds, and make VSS reconstruction invert zero and
// panic. The same ShareID with a different Xi means the files come from different reshares, and
// with a different public key that they come from different vaults: either way the copies are
// compared before one is dropped, so the outcome never depends on which file came first.
//
// Share IDs are compared modulo the curve order, because that is how reconstruction uses them:
// two IDs that differ by a multiple of the order are the same evaluation point.

// maxShareIDBits bounds a share ID. Real IDs are 256-bit party keys; anything far longer is not
// a share ID and would only make the modular arithmetic slow.
const maxShareIDBits = 512

func ecdsaSecrets(s *ecdsa_keygen.LocalPartySaveData) (shareID, xi *big.Int) { return s.ShareID, s.Xi }
func eddsaSecrets(s *eddsa_keygen.LocalPartySaveData) (shareID, xi *big.Int) { return s.ShareID, s.Xi }

// ecdsaOrder and eddsaOrder are the group orders share IDs and secrets are reduced by: n for
// secp256k1 and L for edwards25519.
func ecdsaOrder() *big.Int { return tss.S256().Params().N }
func eddsaOrder() *big.Int { return tss.Edwards().Params().N }

// shareOrigins names the input file each decoded share came from, keyed by the share's pointer,
// so an error about a share can name the files involved.
type shareOrigins map[any]string

func (o shareOrigins) of(share any) string {
	if name, ok := o[share]; ok && name != "" {
		return name
	}
	return "an input file"
}

// dedupShares checks and collapses one ECDSA/EdDSA pool pair. It drops repeated signers
// (reporting how many) and invalid shares (reporting the first as the error). The kept shares
// are returned even alongside an error, so a listing pass can stay best-effort.
func dedupShares(ecdsaShares []*ecdsa_keygen.LocalPartySaveData, eddsaShares []*eddsa_keygen.LocalPartySaveData, origins shareOrigins) (
	[]*ecdsa_keygen.LocalPartySaveData, []*eddsa_keygen.LocalPartySaveData, int, error) {

	keptECDSA, droppedECDSA, errECDSA := dedupByShareID(ecdsaShares, ecdsaSecrets, ecdsaPub, ecdsaOrder(), origins)
	keptEDDSA, droppedEDDSA, errEDDSA := dedupByShareID(eddsaShares, eddsaSecrets, eddsaPub, eddsaOrder(), origins)
	dropped := max(droppedECDSA, droppedEDDSA)
	if errECDSA != nil {
		return keptECDSA, keptEDDSA, dropped, fmt.Errorf("ECDSA %w", errECDSA)
	}
	if errEDDSA != nil {
		return keptECDSA, keptEDDSA, dropped, fmt.Errorf("EdDSA %w", errEDDSA)
	}
	return keptECDSA, keptEDDSA, dropped, nil
}

// shareIDKey reduces a share ID modulo order, or says why it is not a usable share ID: missing,
// negative, too long, or zero modulo the order (the point where the secret itself sits).
func shareIDKey(shareID, order *big.Int) (string, error) {
	switch {
	case shareID == nil:
		return "", fmt.Errorf("has no share ID")
	case shareID.Sign() < 0:
		return "", fmt.Errorf("has a negative share ID")
	case shareID.BitLen() > maxShareIDBits:
		return "", fmt.Errorf("has a share ID longer than %d bits", maxShareIDBits)
	}
	reduced := new(big.Int).Mod(shareID, order)
	if reduced.Sign() == 0 {
		return "", fmt.Errorf("has a share ID of zero (modulo the curve order)")
	}
	return reduced.String(), nil
}

// checkSecret says why a share's secret value cannot be used.
func checkSecret(xi *big.Int) error {
	switch {
	case xi == nil:
		return fmt.Errorf("has no secret value")
	case xi.Sign() < 0:
		return fmt.Errorf("has a negative secret value")
	case xi.BitLen() > maxShareIDBits:
		return fmt.Errorf("has a secret value longer than %d bits", maxShareIDBits)
	}
	return nil
}

// wipeReducedXi clears the reduced copies of share secrets that dedupByShareID makes to compare
// shares. It is separate from wipeInt, which tests record by value to see which shares were
// cleared: these copies hold the same values as shares that are still in use.
var wipeReducedXi = secret.WipeInt

// dedupByShareID keeps the first valid share for each share ID (input order), drops repeats of
// it and drops invalid shares. It reports how many repeats were dropped, and as its error the
// first invalid share or the first share ID whose copies carry different secrets or different
// public keys. A repeat is compared with the kept copy before it is dropped, so a conflict is
// reported whichever file comes first.
func dedupByShareID[T any](shares []*T, secrets func(*T) (shareID, xi *big.Int), pub func(*T) *crypto.ECPoint,
	order *big.Int, origins shareOrigins) ([]*T, int, error) {
	type seenShare struct {
		share *T
		xi    *big.Int
	}
	seen := make(map[string]seenShare, len(shares))
	kept := make([]*T, 0, len(shares))
	dropped := 0
	var firstErr error
	defer func() {
		for _, prev := range seen {
			wipeReducedXi(prev.xi)
		}
	}()
	for _, s := range shares {
		shareID, xi := secrets(s)
		key, err := shareIDKey(shareID, order)
		if err == nil {
			err = checkSecret(xi)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("share from %s %w", origins.of(s), err)
			}
			continue
		}
		xi = new(big.Int).Mod(xi, order)
		prev, ok := seen[key]
		if !ok {
			seen[key] = seenShare{share: s, xi: xi}
			kept = append(kept, s)
			continue
		}
		dropped++
		sameSecret := prev.xi.Cmp(xi) == 0
		wipeReducedXi(xi)
		if firstErr != nil {
			continue
		}
		switch {
		case !sameSecret:
			firstErr = fmt.Errorf("share ID %s is in both %s and %s with different secret values: "+
				"they come from different reshares or vaults. Make sure all supplied files are from the same vault epoch",
				key, origins.of(prev.share), origins.of(s))
		case !samePublicKey(pub(prev.share), pub(s)):
			firstErr = fmt.Errorf("share ID %s is in both %s and %s with different public keys: "+
				"they belong to different vaults. Make sure all supplied files are from the same vault",
				key, origins.of(prev.share), origins.of(s))
		}
	}
	return kept, dropped, firstErr
}

// samePublicKey reports whether two shares carry the same public key, or both carry none.
func samePublicKey(a, b *crypto.ECPoint) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equals(b)
}

// shareIDs returns the set of share IDs in a pool (reduced modulo order), for counting signers
// shared with another pool.
func shareIDs[T any](shares []*T, secrets func(*T) (shareID, xi *big.Int), order *big.Int) map[string]bool {
	ids := make(map[string]bool, len(shares))
	for _, s := range shares {
		shareID, _ := secrets(s)
		if key, err := shareIDKey(shareID, order); err == nil {
			ids[key] = true
		}
	}
	return ids
}

// countShared counts the shares in a pool whose share ID is already in ids.
func countShared[T any](ids map[string]bool, shares []*T, secrets func(*T) (shareID, xi *big.Int), order *big.Int) int {
	if len(ids) == 0 {
		return 0
	}
	n := 0
	for _, s := range shares {
		shareID, _ := secrets(s)
		if key, err := shareIDKey(shareID, order); err == nil && ids[key] {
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
