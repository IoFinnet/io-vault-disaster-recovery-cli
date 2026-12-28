// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"math/big"
	"strings"
	"testing"

	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
)

func ecdsaShare(id, xi int64) *ecdsa_keygen.LocalPartySaveData {
	s := &ecdsa_keygen.LocalPartySaveData{}
	s.ShareID, s.Xi = big.NewInt(id), big.NewInt(xi)
	return s
}

func eddsaShare(id, xi int64) *eddsa_keygen.LocalPartySaveData {
	s := &eddsa_keygen.LocalPartySaveData{}
	s.ShareID, s.Xi = big.NewInt(id), big.NewInt(xi)
	return s
}

func TestDedupShares_DropsRepeatedSigner(t *testing.T) {
	ec := []*ecdsa_keygen.LocalPartySaveData{ecdsaShare(1, 10), ecdsaShare(2, 20), ecdsaShare(1, 10)}
	ed := []*eddsa_keygen.LocalPartySaveData{eddsaShare(5, 50), eddsaShare(6, 60), eddsaShare(5, 50)}

	keptEC, keptED, dropped, err := dedupShares(ec, ed, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keptEC) != 2 || keptEC[0] != ec[0] || keptEC[1] != ec[1] {
		t.Errorf("ECDSA: want first two shares kept in order, got %d", len(keptEC))
	}
	if len(keptED) != 2 || keptED[0] != ed[0] || keptED[1] != ed[1] {
		t.Errorf("EdDSA: want first two shares kept in order, got %d", len(keptED))
	}
	if dropped != 1 {
		t.Errorf("want 1 dropped signer, got %d", dropped)
	}
}

func TestDedupShares_NoDuplicates(t *testing.T) {
	ec := []*ecdsa_keygen.LocalPartySaveData{ecdsaShare(1, 10), ecdsaShare(2, 20)}

	keptEC, keptED, dropped, err := dedupShares(ec, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(keptEC) != 2 || len(keptED) != 0 || dropped != 0 {
		t.Errorf("want shares untouched, got ec=%d ed=%d dropped=%d", len(keptEC), len(keptED), dropped)
	}
}

func TestDedupShares_ConflictingSecret(t *testing.T) {
	ec := []*ecdsa_keygen.LocalPartySaveData{ecdsaShare(1, 10), ecdsaShare(1, 11), ecdsaShare(2, 20)}

	keptEC, _, _, err := dedupShares(ec, nil, nil)
	if err == nil {
		t.Fatal("want error for one ShareID carrying two different secrets")
	}
	// The kept shares still come back so a listing pass can ignore the error.
	if len(keptEC) != 2 {
		t.Errorf("want 2 shares kept alongside the error, got %d", len(keptEC))
	}
}

// A repeat with the same ID and secret but another public key is an error naming both files in
// either order, and the repeat is still dropped so a listing pass sees one signer.
func TestDedupShares_ConflictingPublicKey(t *testing.T) {
	for _, foreignFirst := range []bool{false, true} {
		good, foreign := ecdsaShare(1, 10), ecdsaShare(1, 10)
		good.ECDSAPub, foreign.ECDSAPub = scalarBasePoint(t, 7), scalarBasePoint(t, 8)
		origins := shareOrigins{good: "good.dr", foreign: "foreign.dr"}
		ec := []*ecdsa_keygen.LocalPartySaveData{good, foreign, ecdsaShare(2, 20)}
		if foreignFirst {
			ec[0], ec[1] = foreign, good
		}

		keptEC, _, dropped, err := dedupShares(ec, nil, origins)
		if err == nil {
			t.Fatalf("foreignFirst=%v: want an error for one signer carrying two public keys", foreignFirst)
		}
		for _, want := range []string{"good.dr", "foreign.dr", "different public keys"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("foreignFirst=%v: error %q does not mention %q", foreignFirst, err, want)
			}
		}
		if len(keptEC) != 2 || dropped != 1 {
			t.Errorf("foreignFirst=%v: kept=%d dropped=%d, want 2 and 1", foreignFirst, len(keptEC), dropped)
		}
	}
}
