// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package reconstruct

import (
	"math/big"
	"testing"

	"filippo.io/edwards25519"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/require"
)

// clearedModN is a secp256k1 scalar handed to zeroModN: its value at the time of the call and the
// scalar itself.
type clearedModN struct {
	before secp256k1.ModNScalar
	ptr    *secp256k1.ModNScalar
}

// clearedEd is the same for an edwards25519 scalar.
type clearedEd struct {
	before edwards25519.Scalar
	ptr    *edwards25519.Scalar
}

// recordScalarClears routes zeroModN and zeroEd through recorders for the rest of the test.
func recordScalarClears(t *testing.T) (*[]clearedModN, *[]clearedEd) {
	t.Helper()
	var ec []clearedModN
	var ed []clearedEd
	origModN, origEd := zeroModN, zeroEd
	zeroModN = func(s *secp256k1.ModNScalar) { ec = append(ec, clearedModN{*s, s}); origModN(s) }
	zeroEd = func(s *edwards25519.Scalar) {
		r := clearedEd{ptr: s}
		r.before.Set(s)
		ed = append(ed, r)
		origEd(s)
	}
	t.Cleanup(func() { zeroModN, zeroEd = origModN, origEd })
	return &ec, &ed
}

func modN(x *big.Int) secp256k1.ModNScalar {
	var s secp256k1.ModNScalar
	s.SetByteSlice(padded(new(big.Int).Mod(x, secp256k1N)))
	return s
}

func edScalar(t *testing.T, x *big.Int) *edwards25519.Scalar {
	t.Helper()
	s, err := edwards25519.NewScalar().SetCanonicalBytes(reversed(padded(new(big.Int).Mod(x, ed25519L))))
	require.NoError(t, err)
	return s
}

// lagrangeTerm is share i's term of the interpolation at 0: value_i times the product over j != i
// of id_j / (id_j - id_i), modulo order.
func lagrangeTerm(ids []*big.Int, i int, value, order *big.Int) *big.Int {
	num, den := big.NewInt(1), big.NewInt(1)
	for j := range ids {
		if j == i {
			continue
		}
		num.Mul(num, ids[j])
		den.Mul(den, new(big.Int).Sub(ids[j], ids[i]))
	}
	den.Mod(den, order)
	t := num.Mul(num, den.ModInverse(den, order))
	t.Mul(t, value)
	return t.Mod(t, order)
}

// requireModNCleared checks a scalar holding want was handed to zeroModN and is zero now.
func requireModNCleared(t *testing.T, got []clearedModN, want secp256k1.ModNScalar, what string) {
	t.Helper()
	require.False(t, want.IsZero(), "%s: test value is zero", what)
	for _, c := range got {
		if c.before.Equals(&want) {
			require.True(t, c.ptr.IsZero(), "%s was not zero after the clear", what)
			return
		}
	}
	t.Fatalf("%s was not cleared", what)
}

func requireEdCleared(t *testing.T, got []clearedEd, want *edwards25519.Scalar, what string) {
	t.Helper()
	require.Zero(t, want.Equal(edwards25519.NewScalar()), "%s: test value is zero", what)
	for _, c := range got {
		if c.before.Equal(want) == 1 {
			require.Equal(t, 1, c.ptr.Equal(edwards25519.NewScalar()), "%s was not zero after the clear", what)
			return
		}
	}
	t.Fatalf("%s was not cleared", what)
}

// MasterKeys clears the scalars that held the keys, and the interpolation clears the last share
// value and Lagrange term it worked on (the earlier ones were overwritten by later shares).
func TestMasterKeys_ClearsScalars(t *testing.T) {
	v := newVault(t, 2, 3)
	ec := []*big.Int{v.ec[0].ShareID, v.ec[2].ShareID}
	ed := []*big.Int{v.ed[0].ShareID, v.ed[2].ShareID}
	ecShares := append(v.ec[:1:1], v.ec[2])
	edShares := append(v.ed[:1:1], v.ed[2])

	gotEC, gotED := recordScalarClears(t)
	keys, err := MasterKeys(ecShares, edShares, 2, everyShare(ecShares, edShares))
	require.NoError(t, err)
	defer keys.Wipe()
	require.Equal(t, padded(v.ecSecret), keys.ECDSA)

	requireModNCleared(t, *gotEC, modN(v.ecSecret), "the ECDSA key scalar")
	requireModNCleared(t, *gotEC, modN(v.ec[2].Xi), "the last ECDSA share value")
	requireModNCleared(t, *gotEC, modN(lagrangeTerm(ec, 1, v.ec[2].Xi, secp256k1N)), "the last ECDSA term")
	require.Len(t, *gotEC, 3)

	edKey := edScalar(t, v.edSecret)
	requireEdCleared(t, *gotED, edKey, "the EdDSA key scalar")
	requireEdCleared(t, *gotED, edScalar(t, v.ed[2].Xi), "the last EdDSA share value")
	requireEdCleared(t, *gotED, edScalar(t, lagrangeTerm(ed, 1, v.ed[2].Xi, ed25519L)), "the last EdDSA term")
	// The sum in ed25519Key and the scalar EdDSAPublicKey derives the public key from.
	n := 0
	for _, c := range *gotED {
		if c.before.Equal(edKey) == 1 {
			n++
		}
	}
	require.Equal(t, 2, n, "both EdDSA key scalars should be cleared")
	require.Len(t, *gotED, 4)
}

// EdDSAPublicKey clears the scalar it derives the public key from.
func TestEdDSAPublicKey_ClearsScalar(t *testing.T) {
	x := big.NewInt(0x1234)
	gotEC, gotED := recordScalarClears(t)
	_, err := EdDSAPublicKey(padded(x))
	require.NoError(t, err)
	require.Empty(t, *gotEC)
	require.Len(t, *gotED, 1)
	requireEdCleared(t, *gotED, edScalar(t, x), "the scalar")
}
