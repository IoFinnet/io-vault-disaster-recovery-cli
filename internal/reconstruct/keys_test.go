// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package reconstruct

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/decred/dcrd/dcrec/edwards/v2"
	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/crypto/vss"
	"github.com/iofinnet/tss-lib/v3/tss"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
	"github.com/stretchr/testify/require"
)

// EdDSAPublicKey gives the same public key as edwards.PrivKeyFromScalar, used before, for random
// scalars and the edges of the range.
func TestEdDSAPublicKey_MatchesPrivKeyFromScalar(t *testing.T) {
	scalars := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(255), new(big.Int).Sub(ed25519L, big.NewInt(1))}
	for i := 0; i < 50; i++ {
		s := randInt(t, ed25519L)
		if i%10 == 0 {
			s.Rsh(s, uint(8*(i%31))) // leading zero bytes
		}
		if s.Sign() > 0 {
			scalars = append(scalars, s)
		}
	}
	for _, s := range scalars {
		sk := padded(s)
		_, want, err := edwards.PrivKeyFromScalar(sk)
		require.NoError(t, err)
		got, err := EdDSAPublicKey(sk)
		require.NoError(t, err)
		require.Equal(t, want.SerializeCompressed(), got.SerializeCompressed(), "scalar %x", sk)
		require.Zero(t, want.X.Cmp(got.X))
		require.Zero(t, want.Y.Cmp(got.Y))
		require.Equal(t, padded(s), sk, "the scalar was modified")
	}

	for _, bad := range [][]byte{make([]byte, 32), make([]byte, 31), padded(ed25519L), bytes.Repeat([]byte{0xff}, 32)} {
		_, err := EdDSAPublicKey(bad)
		require.Error(t, err, "%x", bad)
	}
}

// The scalar's byte copy is cleared.
func TestEdDSAPublicKey_ClearsCopy(t *testing.T) {
	var wiped [][]byte
	orig := wipe
	wipe = func(b []byte) { wiped = append(wiped, b); orig(b) }
	t.Cleanup(func() { wipe = orig })

	_, err := EdDSAPublicKey(padded(big.NewInt(0x1234)))
	require.NoError(t, err)
	require.Len(t, wiped, 1)
	require.Equal(t, make([]byte, 32), wiped[0])
}

type vault struct {
	ecSecret, edSecret *big.Int
	ec                 []*ecdsa_keygen.LocalPartySaveData
	ed                 []*eddsa_keygen.LocalPartySaveData
}

func newVault(t *testing.T, quorum, n int) vault {
	t.Helper()
	ids := make([]*big.Int, n)
	for i := range ids {
		ids[i] = big.NewInt(int64(i + 1))
	}
	v := vault{ecSecret: randInt(t, secp256k1N), edSecret: randInt(t, ed25519L)}
	ecV, ecShares, err := vss.Create(tss.S256(), quorum-1, v.ecSecret, ids)
	require.NoError(t, err)
	edV, edShares, err := vss.Create(tss.Edwards(), quorum-1, v.edSecret, ids)
	require.NoError(t, err)
	for i := 0; i < n; i++ {
		v.ec = append(v.ec, &ecdsa_keygen.LocalPartySaveData{
			LocalSecrets: ecdsa_keygen.LocalSecrets{Xi: ecShares[i].Share, ShareID: ecShares[i].ID}, ECDSAPub: ecV[0]})
		v.ed = append(v.ed, &eddsa_keygen.LocalPartySaveData{
			LocalSecrets: eddsa_keygen.LocalSecrets{Xi: edShares[i].Share, ShareID: edShares[i].ID}, EDDSAPub: edV[0]})
	}
	return v
}

var (
	errECDSAMismatch = errors.New("ECDSA public key mismatch")
	errEdDSAMismatch = errors.New("EdDSA public key mismatch")
)

// everyShare is the check recoverypipeline.Result.VerifyRecoveredKeys does, without the file
// names: the derived keys must equal the public key in every share.
func everyShare(ec []*ecdsa_keygen.LocalPartySaveData, ed []*eddsa_keygen.LocalPartySaveData) VerifyFunc {
	return func(ecPub, edPub *crypto.ECPoint) error {
		for _, s := range ec {
			if !ecPub.Equals(s.ECDSAPub) {
				return errECDSAMismatch
			}
		}
		for _, s := range ed {
			if !edPub.Equals(s.EDDSAPub) {
				return errEdDSAMismatch
			}
		}
		return nil
	}
}

func TestMasterKeys(t *testing.T) {
	v := newVault(t, 2, 3)

	keys, err := MasterKeys(v.ec[:2], v.ed[:2], 2, everyShare(v.ec[:2], v.ed[:2]))
	require.NoError(t, err)
	require.Equal(t, padded(v.ecSecret), keys.ECDSA)
	require.Equal(t, padded(v.edSecret), keys.EdDSA)
	pub := v.ec[0].ECDSAPub
	require.Zero(t, keys.ECDSAPub.X().Cmp(pub.X()))
	require.Zero(t, keys.ECDSAPub.Y().Cmp(pub.Y()))

	// The shares are not touched.
	require.NotZero(t, v.ec[0].Xi.Sign())
	require.NotZero(t, v.ed[0].Xi.Sign())

	keys.Wipe()
	require.Nil(t, keys.ECDSA)
	require.Nil(t, keys.EdDSA)

	// A vault without EdDSA shares.
	keys, err = MasterKeys(v.ec, nil, 2, everyShare(v.ec, nil))
	require.NoError(t, err)
	require.Equal(t, padded(v.ecSecret), keys.ECDSA)
	require.Nil(t, keys.EdDSA)
}

// recordWipes routes wipe through a recorder that keeps what each buffer held.
func recordWipes(t *testing.T) *[][2][]byte {
	t.Helper()
	var calls [][2][]byte
	orig := wipe
	wipe = func(b []byte) { calls = append(calls, [2][]byte{bytes.Clone(b), b}); orig(b) }
	t.Cleanup(func() { wipe = orig })
	return &calls
}

func wipedBuffer(calls [][2][]byte, content []byte) bool {
	for _, c := range calls {
		if bytes.Equal(c[0], content) && bytes.Equal(c[1], make([]byte, len(c[1]))) {
			return true
		}
	}
	return false
}

// A wrong threshold rebuilds the wrong keys. They fail the public key check, are cleared and are
// not returned.
func TestMasterKeys_WrongThresholdClearsKeys(t *testing.T) {
	v := newVault(t, 3, 3)

	// Two shares of a 3-of-3 vault with a threshold of 2: a key comes out, but not the vault's.
	wrongEC, err := secp256k1Key([]Share{{v.ec[0].ShareID, v.ec[0].Xi}, {v.ec[1].ShareID, v.ec[1].Xi}}, 1)
	require.NoError(t, err)
	wrongED, err := ed25519Key([]Share{{v.ed[0].ShareID, v.ed[0].Xi}, {v.ed[1].ShareID, v.ed[1].Xi}}, 1)
	require.NoError(t, err)

	calls := recordWipes(t)
	keys, err := MasterKeys(v.ec[:2], v.ed[:2], 2, everyShare(v.ec[:2], v.ed[:2]))
	require.ErrorIs(t, err, errECDSAMismatch)
	require.Nil(t, keys.ECDSA)
	require.Nil(t, keys.EdDSA)
	require.Nil(t, keys.ECDSAPub)
	require.True(t, wipedBuffer(*calls, wrongEC), "the wrong ECDSA key was not cleared")
	require.True(t, wipedBuffer(*calls, wrongED), "the wrong EdDSA key was not cleared")

	// Right ECDSA shares, wrong EdDSA ones.
	other := newVault(t, 2, 3)
	mixed := []*eddsa_keygen.LocalPartySaveData{other.ed[0], other.ed[1]}
	mixed[0].EDDSAPub = v.ed[0].EDDSAPub
	ecV := newVault(t, 2, 3)
	keys, err = MasterKeys(ecV.ec[:2], mixed, 2, everyShare(ecV.ec[:2], mixed))
	require.ErrorIs(t, err, errEdDSAMismatch)
	require.Nil(t, keys.ECDSA)
	require.True(t, wipedBuffer(*calls, padded(ecV.ecSecret)), "the ECDSA key was not cleared on the EdDSA error")
	require.True(t, wipedBuffer(*calls, padded(other.edSecret)), "the EdDSA key was not cleared")
}

func TestMasterKeys_Errors(t *testing.T) {
	v := newVault(t, 2, 3)
	_, err := MasterKeys(nil, nil, 1, everyShare(nil, nil))
	require.ErrorIs(t, err, ErrNotEnoughShares)
	_, err = MasterKeys(v.ec[:2], nil, 3, everyShare(v.ec[:2], nil))
	require.ErrorIs(t, err, ErrNotEnoughShares)

	dup := []*ecdsa_keygen.LocalPartySaveData{v.ec[0], v.ec[0]}
	_, err = MasterKeys(dup, nil, 2, everyShare(dup, nil))
	require.ErrorIs(t, err, ErrDuplicateShareID)

	// The ECDSA key is cleared when the EdDSA shares fail.
	calls := recordWipes(t)
	dupED := []*eddsa_keygen.LocalPartySaveData{v.ed[0], v.ed[0]}
	_, err = MasterKeys(v.ec[:2], dupED, 2, everyShare(v.ec[:2], dupED))
	require.ErrorIs(t, err, ErrDuplicateShareID)
	require.True(t, wipedBuffer(*calls, padded(v.ecSecret)))

	// No check given: nothing is rebuilt.
	_, err = MasterKeys(v.ec[:2], nil, 2, nil)
	require.ErrorIs(t, err, ErrNoKeyCheck)

	// No public key recorded with the first share.
	noPub := []*ecdsa_keygen.LocalPartySaveData{{LocalSecrets: v.ec[0].LocalSecrets}, v.ec[1]}
	_, err = MasterKeys(noPub, nil, 2, everyShare(noPub, nil))
	require.ErrorIs(t, err, errECDSAMismatch)
}

// Keys.Wipe zeroes both private keys in place and drops them.
func TestKeys_Wipe(t *testing.T) {
	ec, ed := bytes.Repeat([]byte{0xaa}, 32), bytes.Repeat([]byte{0xbb}, 32)
	k := Keys{ECDSA: ec, EdDSA: ed}
	k.Wipe()
	require.Nil(t, k.ECDSA)
	require.Nil(t, k.EdDSA)
	require.Equal(t, make([]byte, 32), ec, "the ECDSA key was not cleared")
	require.Equal(t, make([]byte, 32), ed, "the EdDSA key was not cleared")
}
