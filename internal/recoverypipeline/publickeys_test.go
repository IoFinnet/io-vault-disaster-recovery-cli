// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"math/big"
	"testing"

	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/crypto/vss"
	"github.com/iofinnet/tss-lib/v3/tss"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	"github.com/stretchr/testify/require"
)

func scalarBasePoint(t *testing.T, k int64) *crypto.ECPoint {
	t.Helper()
	x, y := tss.S256().ScalarBaseMult(big.NewInt(k).Bytes())
	p, err := crypto.NewECPoint(tss.S256(), x, y)
	require.NoError(t, err)
	return p
}

// VerifyRecoveredKeys compares the recovered key with every share, so a mismatch in the last
// share is caught even when the first one matches.
func TestVerifyRecoveredKeys_ChecksEveryShare(t *testing.T) {
	good, bad := scalarBasePoint(t, 7), scalarBasePoint(t, 8)
	shares := []*ecdsa_keygen.LocalPartySaveData{{ECDSAPub: good}, {ECDSAPub: good}, {ECDSAPub: bad}}
	res := &Result{
		SharesECDSA: VaultAllSharesECDSA{"v": shares},
		origins:     shareOrigins{shares[2]: "third.dr"},
	}
	err := res.VerifyRecoveredKeys("v", good, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "third.dr")

	shares[2].ECDSAPub = good
	require.NoError(t, res.VerifyRecoveredKeys("v", good, nil))
	require.Error(t, res.VerifyRecoveredKeys("v", nil, nil))
}

func TestCheckSharePublicKeys(t *testing.T) {
	good, bad := scalarBasePoint(t, 7), scalarBasePoint(t, 8)
	origins := shareOrigins{}
	missing := &ecdsa_keygen.LocalPartySaveData{}
	origins[missing] = "no-key.json"

	require.NoError(t, checkSharePublicKeys([]*ecdsa_keygen.LocalPartySaveData{{ECDSAPub: good}, {ECDSAPub: good}}, ecdsaPub, tss.S256(), "ECDSA", origins))
	err := checkSharePublicKeys([]*ecdsa_keygen.LocalPartySaveData{{ECDSAPub: good}, missing}, ecdsaPub, tss.S256(), "ECDSA", origins)
	require.ErrorContains(t, err, "no-key.json")
	err = checkSharePublicKeys([]*ecdsa_keygen.LocalPartySaveData{{ECDSAPub: good}, {ECDSAPub: bad}}, ecdsaPub, tss.S256(), "ECDSA", origins)
	require.ErrorContains(t, err, "different public keys")
	err = checkSharePublicKeys([]*ecdsa_keygen.LocalPartySaveData{{ECDSAPub: good}}, ecdsaPub, tss.Edwards(), "EdDSA", origins)
	require.ErrorContains(t, err, "no valid")
}

// Result.MasterKeys rebuilds the key and runs VerifyRecoveredKeys on it: a share whose public key
// is not the vault's fails the rebuild, even when it is not the first, and no key comes back.
func TestResultMasterKeys_ChecksEveryShare(t *testing.T) {
	secret := big.NewInt(7)
	ids := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3)}
	_, shares, err := vss.Create(tss.S256(), 1, secret, ids)
	require.NoError(t, err)
	good := scalarBasePoint(t, 7)
	saves := make([]*ecdsa_keygen.LocalPartySaveData, len(shares))
	for i, s := range shares {
		saves[i] = &ecdsa_keygen.LocalPartySaveData{
			LocalSecrets: ecdsa_keygen.LocalSecrets{Xi: s.Share, ShareID: s.ID}, ECDSAPub: good}
	}
	res := &Result{
		SharesECDSA: VaultAllSharesECDSA{"v": saves},
		origins:     shareOrigins{saves[2]: "third.dr"},
	}

	keys, err := res.MasterKeys("v", 2)
	require.NoError(t, err)
	require.Equal(t, secret.FillBytes(make([]byte, 32)), keys.ECDSA)
	require.Nil(t, keys.EdDSA)
	keys.Wipe()

	saves[2].ECDSAPub = scalarBasePoint(t, 8)
	keys, err = res.MasterKeys("v", 2)
	require.ErrorContains(t, err, "recovered ECDSA public key does not match the public key in the share from third.dr")
	require.Nil(t, keys.ECDSA)
	require.Nil(t, keys.ECDSAPub)
}
