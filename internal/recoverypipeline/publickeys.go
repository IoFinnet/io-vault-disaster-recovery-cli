// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"crypto/elliptic"
	"fmt"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/reconstruct"
	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/tss"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
)

// Every share carries the vault's public key. Before reconstruction the shares of the selected
// vault must all carry the same key on the right curve; after reconstruction the key derived
// from the recovered secret must equal it. Checking every share, not only the first, is what
// catches one share from another vault or reshare among otherwise good ones.

func ecdsaPub(s *ecdsa_keygen.LocalPartySaveData) *crypto.ECPoint { return s.ECDSAPub }
func eddsaPub(s *eddsa_keygen.LocalPartySaveData) *crypto.ECPoint { return s.EDDSAPub }

// onCurve reports whether p is a point of curve, which is tss.S256() or tss.Edwards().
func onCurve(p *crypto.ECPoint, curve elliptic.Curve) bool {
	if p == nil || p.Curve() == nil || p.X() == nil || p.Y() == nil {
		return false
	}
	got, ok := tss.GetCurveName(p.Curve())
	want, _ := tss.GetCurveName(curve)
	return ok && got == want && p.IsOnCurve()
}

// checkSharePublicKeys errors unless every share carries a public key on curve and all of them
// are the same key. algo names the pool in the error.
func checkSharePublicKeys[T any](shares []*T, pub func(*T) *crypto.ECPoint, curve elliptic.Curve, algo string, origins shareOrigins) error {
	var first *T
	for _, s := range shares {
		p := pub(s)
		if !onCurve(p, curve) {
			return fmt.Errorf("⚠ the %s share from %s carries no valid %s public key", algo, origins.of(s), curve.Params().Name)
		}
		if first == nil {
			first = s
			continue
		}
		if !p.Equals(pub(first)) {
			return fmt.Errorf("⚠ the %s shares from %s and %s carry different public keys: they belong to different vaults. "+
				"Make sure all supplied files are from the same vault", algo, origins.of(first), origins.of(s))
		}
	}
	return nil
}

// VerifyRecoveredKeys errors unless the public keys derived from the recovered secrets equal the
// public key in every share of vaultID that was used. eddsaPK is nil when the vault has no EdDSA
// key. MasterKeys runs it on every key it rebuilds, so a frontend that gets its keys from
// MasterKeys does not call it again.
func (r *Result) VerifyRecoveredKeys(vaultID string, ecdsaPK, eddsaPK *crypto.ECPoint) error {
	if err := verifyRecovered(r.SharesECDSA[vaultID], ecdsaPub, ecdsaPK, "ECDSA", r.origins); err != nil {
		return err
	}
	if r.HasEdDSA[vaultID] {
		return verifyRecovered(r.SharesEdDSA[vaultID], eddsaPub, eddsaPK, "EdDSA", r.origins)
	}
	return nil
}

// MasterKeys rebuilds the master private keys of vaultID from its selected shares with a
// threshold of quorum signers and checks them with VerifyRecoveredKeys, against the public key in
// every share used. It is the one way a frontend gets keys. The keys are the caller's to clear
// (Keys.Wipe); on an error they are cleared here and none are returned. The shares stay in r and
// are cleared by r.Wipe.
func (r *Result) MasterKeys(vaultID string, quorum int) (reconstruct.Keys, error) {
	var eddsaShares []*eddsa_keygen.LocalPartySaveData
	if r.HasEdDSA[vaultID] {
		eddsaShares = r.SharesEdDSA[vaultID]
	}
	return reconstruct.MasterKeys(r.SharesECDSA[vaultID], eddsaShares, quorum,
		func(ecdsaPK, eddsaPK *crypto.ECPoint) error {
			return r.VerifyRecoveredKeys(vaultID, ecdsaPK, eddsaPK)
		})
}

func verifyRecovered[T any](shares []*T, pub func(*T) *crypto.ECPoint, recovered *crypto.ECPoint, algo string, origins shareOrigins) error {
	if recovered == nil {
		return fmt.Errorf("⚠ no recovered %s public key to check", algo)
	}
	for _, s := range shares {
		if !recovered.Equals(pub(s)) {
			return fmt.Errorf("⚠ recovered %s public key does not match the public key in the share from %s! "+
				"did you input the right threshold?", algo, origins.of(s))
		}
	}
	return nil
}
