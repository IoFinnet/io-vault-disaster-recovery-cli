// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"math/big"
	"testing"

	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
	"github.com/stretchr/testify/require"
	"github.com/tyler-smith/go-bip39"
)

// fixtureSecret stands in for a share value. A test fails if it shows up in an error.
const fixtureSecret = "73120568390148726390187263901872639018726390187263901872639018726390"

func deflateForTest(t *testing.T, b []byte) string {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	require.NoError(t, err)
	_, err = w.Write(b)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// A legacy share that does not decode is reported without its value, in the plain and the
// compressed V2 form.
func TestInflateSharesForCurve_ErrorDoesNotQuoteShare(t *testing.T) {
	plain := `{"Xi":"` + fixtureSecret + `z","ShareID":1}`
	shares := []string{
		plain,
		`{"Xi":` + fixtureSecret + `q}`,
		v2MagicPrefix + "1_" + deflateForTest(t, []byte(plain)),
		v2MagicPrefix + "1_" + deflateForTest(t, []byte(`{"shareID":"`+fixtureSecret+`z"}`)),
	}
	for i, share := range shares {
		_, err := inflateSharesForCurve[ecdsa_keygen.LocalPartySaveData]([]string{share}, true, "test shares")
		require.Error(t, err, "share %d", i)
		require.Contains(t, err.Error(), "(code: 4)")
		require.Contains(t, err.Error(), "test shares, share 1 of 1: ")
		require.NotContains(t, err.Error(), fixtureSecret, "share %d", i)

		_, err = inflateSharesForCurve[eddsa_keygen.LocalPartySaveData]([]string{share}, true, "test shares")
		require.Error(t, err, "share %d", i)
		require.NotContains(t, err.Error(), fixtureSecret, "share %d", i)
	}
}

// go-bip39 names a word it does not know; that word stays out of the error, which gives the
// positions of the unknown words instead.
func TestMnemonicError_DropsTheWord(t *testing.T) {
	one := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon secretword"
	_, err := bip39.EntropyFromMnemonic(one)
	require.Error(t, err)
	require.Contains(t, err.Error(), "secretword", "go-bip39 no longer quotes the word")
	require.EqualError(t, mnemonicError(err, one), "word 12 is not in the BIP-39 English word list")

	two := "abandon  abandon secretone abandon abandon abandon abandon abandon abandon abandon abandon secrettwo"
	_, err = bip39.EntropyFromMnemonic(two)
	require.Error(t, err)
	got := mnemonicError(err, two).Error()
	require.Equal(t, "words 3, 12 are not in the BIP-39 English word list", got)
	require.NotContains(t, got, "secret")

	require.Equal(t, bip39.ErrInvalidMnemonic, mnemonicError(bip39.ErrInvalidMnemonic, ""))
	require.Equal(t, bip39.ErrChecksumIncorrect, mnemonicError(bip39.ErrChecksumIncorrect, ""))
}

// When a legacy share does not decode, the shares before it and the value already read from it
// are cleared.
func TestInflateSharesForCurve_WipesPartialSharesOnError(t *testing.T) {
	wiped := recordWipedInts(t)
	_, err := inflateSharesForCurve[ecdsa_keygen.LocalPartySaveData]([]string{
		`{"Xi":777,"ShareID":1}`,
		`{"Xi":888,"ShareID":"bad"}`,
	}, true, "test shares")
	require.Error(t, err)
	require.True(t, containsValue(*wiped, big.NewInt(777)), "the decoded share was not wiped")
	require.True(t, containsValue(*wiped, big.NewInt(888)), "the half-decoded share was not wiped")
}

// A share that fails is named by its position among the shares of its curve.
func TestInflateSharesForCurve_ErrorNamesShare(t *testing.T) {
	_, err := inflateSharesForCurve[ecdsa_keygen.LocalPartySaveData]([]string{
		`{"Xi":1,"ShareID":1}`, `{"Xi":2,"ShareID":2}`, `{"Xi":"` + fixtureSecret + `z"}`,
	}, true, legacyShareSource("backup.json", "vault-a", "ECDSA"))
	require.EqualError(t, err, "ECDSA shares of vault vault-a in backup file `backup.json`, share 3 of 3: "+
		"invalid data format - is this an old backup file? (code: 4): a value could not be decoded")
}
