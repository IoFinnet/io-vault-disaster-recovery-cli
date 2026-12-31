// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"bytes"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/secret"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/crypto/vss"
	"github.com/stretchr/testify/require"
)

// drVault is an ECDSA and EdDSA vault written as one .dr file per signer and curve.
type drVault struct {
	id                 string
	files              []ui.VaultsDataFile
	keyPEM             []byte
	ecSecret, edSecret *big.Int
	shareValues        []*big.Int // every share value in the files
}

// newDRVault writes the .dr files of signers 0..given-1 of a quorum-of-n vault.
func newDRVault(t *testing.T, quorum, n, given int) drVault {
	t.Helper()
	return newDRVaultClaiming(t, quorum, quorum, n, given)
}

// newDRVaultClaiming is newDRVault with files that state fileQuorum as the vault's threshold.
func newDRVaultClaiming(t *testing.T, quorum, fileQuorum, n, given int) drVault {
	t.Helper()
	dir := t.TempDir()
	priv, keyPEM := genMLKEMKeyPEM(t)
	v := drVault{id: "wipe-test-vault", keyPEM: keyPEM}

	var ecPub *crypto.ECPoint
	var ecShares vss.Shares
	// A coordinate with a leading zero byte serializes short and fails to parse, for reasons
	// unrelated to these tests. Draw again rather than inherit that flake.
	for {
		v.ecSecret, ecPub, ecShares = makeVSSSharesS256(t, quorum, n)
		if len(ecPub.X().Bytes()) == 32 && len(ecPub.Y().Bytes()) == 32 {
			break
		}
	}
	var edPub *crypto.ECPoint
	var edShares vss.Shares
	v.edSecret, edPub, edShares = makeVSSSharesEdwards(t, quorum, n)

	for i := 0; i < given; i++ {
		ec := &dr.ECDSASharesAndVaultId{
			Data:    []*dr.ECDSAShare{{Xi: ecShares[i].Share, ShareID: ecShares[i].ID, ECDSAPub: ecPointMirror("secp256k1", ecPub)}},
			VaultId: v.id, Threshold: fileQuorum,
		}
		ed := &dr.EdDSASharesAndVaultId{
			Data:    []*dr.EdDSAShare{{Xi: edShares[i].Share, ShareID: edShares[i].ID, EDDSAPub: ecPointMirror("ed25519", edPub)}},
			VaultId: v.id, Threshold: fileQuorum,
		}
		ecPath := writeDRFile(t, dir, fmt.Sprintf("d%d.ecdsa.dr", i), priv.EncapsulationKey(),
			dr.FileEnvelope{VaultId: v.id, RequestId: "keygen-1", Algo: "ECDSA", Curve: "secp256k1"}, ec)
		edPath := writeDRFile(t, dir, fmt.Sprintf("d%d.eddsa.dr", i), priv.EncapsulationKey(),
			dr.FileEnvelope{VaultId: v.id, RequestId: "keygen-1", Algo: "EDDSA", Curve: "ed25519"}, ed)
		v.files = append(v.files, ui.VaultsDataFile{File: ecPath}, ui.VaultsDataFile{File: edPath})
		v.shareValues = append(v.shareValues, ecShares[i].Share, edShares[i].Share)
	}
	return v
}

// wipeRecord is what the wipe hooks saw: a copy of each buffer or integer before it was cleared,
// and the buffer itself.
type wipeRecord struct {
	bufs   [][2][]byte
	shares []*big.Int // cleared through recoverypipeline, by Result.Wipe and Prepare
	// encrypted are the key buffers handed to encryptDataV3: a copy as passed, and the buffer.
	encrypted [][2][]byte
	// auths are the password buffers handed to encryptDataV3, the same way.
	auths [][2][]byte
}

func (r *wipeRecord) wiped(t *testing.T, content []byte) bool {
	t.Helper()
	for _, b := range r.bufs {
		if bytes.Equal(b[0], content) {
			require.Equal(t, make([]byte, len(b[1])), b[1], "a wiped buffer is not zero")
			return true
		}
	}
	return false
}

// encryptedKeyWiped reports whether sk was handed to encryptDataV3, and fails the test if the
// buffer it was handed in was not zero afterwards.
func (r *wipeRecord) encryptedKeyWiped(t *testing.T, sk []byte) bool {
	t.Helper()
	for _, e := range r.encrypted {
		if bytes.Equal(e[0], sk) {
			require.Equal(t, make([]byte, len(e[1])), e[1], "the key buffer handed to encryptDataV3 is not zero")
			return true
		}
	}
	return false
}

// passwordWiped reports whether password was handed to encryptDataV3, and fails the test if the
// buffer it was handed in was not zero afterwards.
func (r *wipeRecord) passwordWiped(t *testing.T, password string) bool {
	t.Helper()
	for _, a := range r.auths {
		if string(a[0]) == password {
			require.Equal(t, make([]byte, len(a[1])), a[1], "the password buffer handed to encryptDataV3 is not zero")
			return true
		}
	}
	return false
}

func hasInt(values []*big.Int, v *big.Int) bool {
	for _, x := range values {
		if x.Cmp(v) == 0 {
			return true
		}
	}
	return false
}

// recordAllWipes routes the wipe hooks of this package and of recoverypipeline through a recorder
// for the rest of the test.
func recordAllWipes(t *testing.T) *wipeRecord {
	t.Helper()
	r := &wipeRecord{}
	origWipe, origEncrypt := wipe, encryptDataV3
	wipe = func(b []byte) { r.bufs = append(r.bufs, [2][]byte{bytes.Clone(b), b}); origWipe(b) }
	encryptDataV3 = func(data, auth []byte, _, _ int) (keystore.CryptoJSON, error) {
		r.encrypted = append(r.encrypted, [2][]byte{bytes.Clone(data), data})
		r.auths = append(r.auths, [2][]byte{bytes.Clone(auth), auth})
		// These tests only check what is cleared, so the light scrypt cost is enough. The
		// standard cost is checked once, in TestRunTool_ExportDecryptsToRecoveredKey.
		return origEncrypt(data, auth, keystore.LightScryptN, keystore.LightScryptP)
	}
	restore := recoverypipeline.SetWipeIntForTest(func(x *big.Int) {
		if x != nil {
			r.shares = append(r.shares, new(big.Int).Set(x))
		}
		secret.WipeInt(x)
	})
	t.Cleanup(func() { wipe, encryptDataV3 = origWipe, origEncrypt; restore() })
	return r
}

// After a recovery, and after listing the vaults, every share runTool read is cleared.
func TestRunTool_ClearsShares(t *testing.T) {
	v := newDRVault(t, 2, 3, 3)

	r := recordAllWipes(t)
	_, ecSK, edSK, _, _, err := runToolFiles(v.files, v.id, 0, false, "", 0, "", "", [][]byte{v.keyPEM})
	require.NoError(t, err)
	require.Equal(t, leftPadTo32Bytes(v.ecSecret), ecSK)
	require.Equal(t, leftPadTo32Bytes(v.edSecret), edSK)
	for i, x := range v.shareValues {
		require.True(t, hasInt(r.shares, x), "share %d was not cleared after the recovery", i)
	}

	r = recordAllWipes(t)
	_, _, _, vaults, _, err := runToolFiles(v.files, "", 0, false, "", 0, "", "", [][]byte{v.keyPEM})
	require.NoError(t, err)
	require.Len(t, vaults, 1)
	for i, x := range v.shareValues {
		require.True(t, hasInt(r.shares, x), "share %d was not cleared after listing", i)
	}
}

// When runTool fails after the keys were rebuilt, here because the wallet file cannot be written,
// it clears them and returns none. The key copy made for the wallet export is cleared as well.
func TestRunTool_ErrorAfterRecoveryClearsKeys(t *testing.T) {
	v := newDRVault(t, 2, 3, 2)
	unwritable := filepath.Join(t.TempDir(), "missing-dir", "wallet.json")

	r := recordAllWipes(t)
	_, ecSK, edSK, _, _, err := runToolFiles(v.files, v.id, 0, false, "", 0, unwritable, "password", [][]byte{v.keyPEM})
	require.ErrorContains(t, err, "could not write the wallet v3 file")
	require.Nil(t, ecSK)
	require.Nil(t, edSK)
	require.True(t, r.wiped(t, leftPadTo32Bytes(v.ecSecret)), "the ECDSA key was not cleared")
	require.True(t, r.wiped(t, leftPadTo32Bytes(v.edSecret)), "the EdDSA key was not cleared")
	require.True(t, r.encryptedKeyWiped(t, leftPadTo32Bytes(v.ecSecret)), "the wallet export's key copy was not cleared")
	require.True(t, r.passwordWiped(t, "password"), "the wallet export's password copy was not cleared")
	for i, x := range v.shareValues {
		require.True(t, hasInt(r.shares, x), "share %d was not cleared", i)
	}
}

// A successful wallet export clears its copy of the key too, and returns the keys.
func TestRunTool_ExportClearsKeyCopy(t *testing.T) {
	v := newDRVault(t, 2, 3, 2)
	walletPath := filepath.Join(t.TempDir(), "wallet.json")

	r := recordAllWipes(t)
	_, ecSK, _, _, exported, err := runToolFiles(v.files, v.id, 0, false, "", 0, walletPath, "password", [][]byte{v.keyPEM})
	require.NoError(t, err)
	require.NotNil(t, exported)
	require.Equal(t, leftPadTo32Bytes(v.ecSecret), ecSK)
	require.True(t, r.encryptedKeyWiped(t, leftPadTo32Bytes(v.ecSecret)), "the wallet export's key copy was not cleared")
	require.True(t, r.passwordWiped(t, "password"), "the wallet export's password copy was not cleared")
}

// Too few shares for the vault's real threshold, in files that understate it: the keys come out
// wrong, fail the public key check, and none is returned.
func TestRunTool_WrongThresholdReturnsNoKeys(t *testing.T) {
	v := newDRVaultClaiming(t, 3, 2, 3, 2)

	r := recordAllWipes(t)
	_, ecSK, edSK, _, _, err := runToolFiles(v.files, v.id, 0, false, "", 0, "", "", [][]byte{v.keyPEM})
	require.ErrorContains(t, err, "recovered ECDSA public key does not match the public key in the share from")
	require.Nil(t, ecSK)
	require.Nil(t, edSK)
	for i, x := range v.shareValues {
		require.True(t, hasInt(r.shares, x), "share %d was not cleared", i)
	}
}
