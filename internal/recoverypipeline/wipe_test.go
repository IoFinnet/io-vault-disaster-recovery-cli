// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/vsbundletest"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
	"github.com/stretchr/testify/require"
)

// legacyFixtures are public test fixtures (see test-files/README.md) with their mnemonics.
var legacyFixtures = []ui.VaultsDataFile{
	{File: "../../test-files/new_bvn.json", Mnemonics: "domain damp hill depth label eye erode dutch impulse betray floor donate bonus hover bitter ring unfold poet identify capital combine question profit april"},
	{File: "../../test-files/new_x2q.json", Mnemonics: "found midnight praise exhibit weather neutral inmate strong grass famous blind pet frozen shock avocado ring fringe planet opera license stand coil beauty capable"},
	{File: "../../test-files/new_u44.json", Mnemonics: "aerobic foam smooth immune card tragic window myth planet notice piece agree add target tortoise weather kite track spot dish dignity twice gadget spell"},
}

// backingWords returns the whole array behind x, so a test can check it after x is wiped.
func backingWords(x *big.Int) []big.Word {
	w := x.Bits()
	return w[:cap(w)]
}

func requireZeroWords(t *testing.T, words []big.Word, msgAndArgs ...any) {
	t.Helper()
	for _, w := range words {
		require.Zero(t, w, msgAndArgs...)
	}
}

// recordWipedInts routes wipeInt through a recorder that keeps the value each integer held.
func recordWipedInts(t *testing.T) *[]*big.Int {
	t.Helper()
	var values []*big.Int
	orig := wipeInt
	wipeInt = func(x *big.Int) {
		if x != nil {
			values = append(values, new(big.Int).Set(x))
		}
		orig(x)
	}
	t.Cleanup(func() { wipeInt = orig })
	return &values
}

func containsValue(values []*big.Int, v *big.Int) bool {
	for _, x := range values {
		if x.Cmp(v) == 0 {
			return true
		}
	}
	return false
}

func TestResultWipe_ClearsEveryShare(t *testing.T) {
	inputs, err := Discover(legacyFixtures, ErrorPresentation{})
	require.NoError(t, err)
	defer inputs.Close()

	res, err := Prepare(inputs, Options{})
	require.NoError(t, err)

	var words [][]big.Word
	withPreParams := 0
	for _, pool := range res.SharesECDSA {
		for _, s := range pool {
			require.NotZero(t, s.Xi.Sign())
			words = append(words, backingWords(s.Xi))
			if s.PaillierSK != nil {
				withPreParams++
				for _, x := range []*big.Int{s.PaillierSK.LambdaN, s.PaillierSK.PhiN, s.P, s.Q, s.Alpha, s.Beta} {
					require.NotNil(t, x)
					words = append(words, backingWords(x))
				}
			}
		}
	}
	for _, pool := range res.SharesEdDSA {
		for _, s := range pool {
			words = append(words, backingWords(s.Xi))
		}
	}
	require.NotEmpty(t, words)
	require.NotZero(t, withPreParams, "no fixture share carries Paillier and range-proof secrets")

	res.Wipe()

	for _, pool := range res.SharesECDSA {
		for _, s := range pool {
			require.Zero(t, s.Xi.Sign())
		}
	}
	for i, w := range words {
		requireZeroWords(t, w, "secret %d still in memory", i)
	}

	var nilResult *Result
	nilResult.Wipe()
}

// Shares Prepare decodes but does not return (another vault's .dr file, a duplicate of a signer)
// are cleared before Prepare returns; the ones it returns stay intact until Result.Wipe.
func TestPrepare_WipesSharesItDoesNotReturn(t *testing.T) {
	priv, keyPEM := vsbundletest.NewKey(t)
	pub := priv.EncapsulationKey()
	roundA := vsbundletest.NewECDSARound(t, 2, 3)
	roundB := vsbundletest.NewECDSARound(t, 2, 3)

	dir := t.TempDir()
	var files []ui.VaultsDataFile
	write := func(name string, f vsbundletest.File) {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, f.Data, 0o600))
		files = append(files, ui.VaultsDataFile{File: path})
	}
	write("a0.dr", roundA.ShareFile(t, pub, 0, "vault-a", "s0", "req-a", ""))
	write("a1.dr", roundA.ShareFile(t, pub, 1, "vault-a", "s1", "req-a", ""))
	write("a1-again.dr", roundA.ShareFile(t, pub, 1, "vault-a", "s1", "req-a", "")) // re-encrypted copy
	write("b0.dr", roundB.ShareFile(t, pub, 0, "vault-b", "s0", "req-b", ""))

	inputs, err := Discover(files, ErrorPresentation{})
	require.NoError(t, err)
	defer inputs.Close()

	wiped := recordWipedInts(t)
	res, err := Prepare(inputs, Options{VaultID: "vault-a", PrivateKeysPEM: [][]byte{keyPEM}})
	require.NoError(t, err)

	require.True(t, containsValue(*wiped, roundB.Shares[0].Share), "the other vault's share was not wiped")
	require.True(t, containsValue(*wiped, roundA.Shares[1].Share), "the duplicate share was not wiped")
	require.False(t, containsValue(*wiped, roundA.Shares[0].Share), "a returned share was wiped too early")

	pool := res.SharesECDSA["vault-a"]
	require.Len(t, pool, 2)
	for _, s := range pool {
		require.NotZero(t, s.Xi.Sign(), "a returned share was wiped too early")
	}

	res.Wipe()
	for _, s := range pool {
		require.Zero(t, s.Xi.Sign())
	}
}

// When Prepare fails, every share it decoded is cleared.
func TestPrepare_WipesAllSharesOnError(t *testing.T) {
	priv, keyPEM := vsbundletest.NewKey(t)
	pub := priv.EncapsulationKey()
	round := vsbundletest.NewECDSARound(t, 2, 3)
	other := vsbundletest.NewECDSARound(t, 2, 3)

	dir := t.TempDir()
	var files []ui.VaultsDataFile
	for i, f := range []vsbundletest.File{
		round.ShareFile(t, pub, 0, "vault-a", "s0", "req-a", ""),
		// Same signer and reshare, different secret: Prepare rejects the set.
		other.ShareFile(t, pub, 0, "vault-a", "s0", "req-a", ""),
	} {
		path := filepath.Join(dir, string(rune('a'+i))+".dr")
		require.NoError(t, os.WriteFile(path, f.Data, 0o600))
		files = append(files, ui.VaultsDataFile{File: path})
	}
	inputs, err := Discover(files, ErrorPresentation{})
	require.NoError(t, err)
	defer inputs.Close()

	wiped := recordWipedInts(t)
	_, err = Prepare(inputs, Options{VaultID: "vault-a", PrivateKeysPEM: [][]byte{keyPEM}})
	require.Error(t, err)
	require.True(t, containsValue(*wiped, round.Shares[0].Share))
	require.True(t, containsValue(*wiped, other.Shares[0].Share))
}

func TestDecodedShares_WipeUnusedWithoutResult(t *testing.T) {
	ec, ed := ecdsaShare(1, 11), eddsaShare(1, 22)
	var d decodedShares
	d.add(nil, nil)
	d.add([]*ecdsa_keygen.LocalPartySaveData{ec}, []*eddsa_keygen.LocalPartySaveData{ed})
	d.wipeUnused(nil)
	require.Zero(t, ec.Xi.Sign())
	require.Zero(t, ed.Xi.Sign())
	require.Equal(t, int64(1), ec.ShareID.Int64(), "share IDs are public and stay")
}
