// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/crypto/vss"
	"github.com/iofinnet/tss-lib/v3/tss"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	"github.com/stretchr/testify/require"
)

// Share validation across every input format (BONY-1948, BONY-1966, BONY-713). Every share and
// key here is generated per run.

// legacyShareJSON renders one ECDSA share the way a legacy flat-nonce backup stores it.
func legacyShareJSON(t *testing.T, share *vss.Share, pub *crypto.ECPoint) string {
	t.Helper()
	raw, err := json.Marshal(&ecdsa_keygen.LocalPartySaveData{
		LocalSecrets: ecdsa_keygen.LocalSecrets{Xi: share.Share, ShareID: share.ID},
		ECDSAPub:     pub,
	})
	require.NoError(t, err)
	return string(raw)
}

// otherSecret returns a copy of share whose secret value differs.
func otherSecret(share *vss.Share) *vss.Share {
	return &vss.Share{Threshold: share.Threshold, ID: share.ID, Share: new(big.Int).Add(share.Share, big.NewInt(1))}
}

// recoverNoPanic runs a recovery and fails the test, rather than crashing it, on a panic.
func recoverNoPanic(t *testing.T, files []ui.VaultsDataFile, vaultID string, keys [][]byte) (ecSK []byte, out string, err error) {
	t.Helper()
	panicked := any(nil)
	out = captureStdout(t, func() {
		defer func() { panicked = recover() }()
		_, ecSK, _, _, _, err = runToolFiles(files, vaultID, 0, false, "", 0, "", "", keys)
	})
	require.Nil(t, panicked, "recovery panicked")
	return ecSK, out, err
}

func TestShareValidation_DR(t *testing.T) {
	const vaultID, threshold = "share-validation-dr", 2
	priv, privPEM := genMLKEMKeyPEM(t)
	secret, pub, shares := makeVSSSharesS256(t, threshold, 3)
	n := tss.S256().Params().N

	file := func(dir, name string, share *vss.Share) ui.VaultsDataFile {
		return writeECDSADRShare(t, dir, name, priv, vaultID, "keygen-1", "", threshold, share, pub)
	}

	t.Run("same ID and secret is kept once", func(t *testing.T) {
		dir := t.TempDir()
		ecSK, out, err := recoverNoPanic(t, []ui.VaultsDataFile{
			file(dir, "a.dr", shares[0]), file(dir, "a-again.dr", shares[0]), file(dir, "b.dr", shares[1]),
		}, vaultID, [][]byte{privPEM})
		require.NoError(t, err)
		require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(secret)), hex.EncodeToString(ecSK))
		require.Contains(t, out, "ignored 1 duplicate share(s)")
	})

	t.Run("same ID with a different secret names both files", func(t *testing.T) {
		dir := t.TempDir()
		ecSK, _, err := recoverNoPanic(t, []ui.VaultsDataFile{
			file(dir, "first.dr", shares[0]), file(dir, "conflicting.dr", otherSecret(shares[0])), file(dir, "b.dr", shares[1]),
		}, vaultID, [][]byte{privPEM})
		require.Error(t, err)
		require.Contains(t, err.Error(), "first.dr")
		require.Contains(t, err.Error(), "conflicting.dr")
		require.Contains(t, err.Error(), "different secret values")
		require.Nil(t, ecSK)
	})

	t.Run("IDs equal modulo the curve order are one signer", func(t *testing.T) {
		dir := t.TempDir()
		aliased := &vss.Share{ID: new(big.Int).Add(shares[0].ID, n), Share: shares[0].Share}
		ecSK, out, err := recoverNoPanic(t, []ui.VaultsDataFile{
			file(dir, "a.dr", shares[0]), file(dir, "a-aliased.dr", aliased), file(dir, "b.dr", shares[1]),
		}, vaultID, [][]byte{privPEM})
		require.NoError(t, err)
		require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(secret)), hex.EncodeToString(ecSK))
		require.Contains(t, out, "ignored 1 duplicate share(s)")
	})

	t.Run("aliased ID alone does not reach the threshold", func(t *testing.T) {
		dir := t.TempDir()
		aliased := &vss.Share{ID: new(big.Int).Add(shares[0].ID, n), Share: shares[0].Share}
		_, _, err := recoverNoPanic(t, []ui.VaultsDataFile{file(dir, "a.dr", shares[0]), file(dir, "a-aliased.dr", aliased)},
			vaultID, [][]byte{privPEM})
		require.Error(t, err)
		require.Contains(t, err.Error(), "not enough shares")
	})

	invalid := map[string]*vss.Share{
		"no share ID":                 {ID: nil, Share: shares[1].Share},
		"zero share ID":               {ID: big.NewInt(0), Share: shares[1].Share},
		"share ID equal to the order": {ID: new(big.Int).Set(n), Share: shares[1].Share},
		"negative share ID":           {ID: big.NewInt(-1), Share: shares[1].Share},
		"no secret":                   {ID: shares[1].ID, Share: nil},
	}
	for name, bad := range invalid {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			ecSK, _, err := recoverNoPanic(t, []ui.VaultsDataFile{file(dir, "a.dr", shares[0]), file(dir, "bad.dr", bad), file(dir, "c.dr", shares[2])},
				vaultID, [][]byte{privPEM})
			require.Error(t, err)
			require.Contains(t, err.Error(), "bad.dr")
			require.Nil(t, ecSK)
		})
	}
}

func TestShareValidation_EdDSAModuloL(t *testing.T) {
	const vaultID, threshold = "share-validation-eddsa", 2
	priv, privPEM := genMLKEMKeyPEM(t)
	ecSecret, ecPub, ecShares := makeVSSSharesS256(t, threshold, 2)
	_, edPub, edShares := makeVSSSharesEdwards(t, threshold, 2)
	dir := t.TempDir()

	edFile := func(name string, share *vss.Share) ui.VaultsDataFile {
		payload := &dr.EdDSASharesAndVaultId{
			Data:    []*dr.EdDSAShare{{Xi: share.Share, ShareID: share.ID, EDDSAPub: ecPointMirror("ed25519", edPub)}},
			VaultId: vaultID, Threshold: threshold,
		}
		meta := dr.FileEnvelope{VaultId: vaultID, RequestId: "keygen-1", Algo: "EDDSA", Curve: "ed25519"}
		return ui.VaultsDataFile{File: writeDRFile(t, dir, name, priv.EncapsulationKey(), meta, payload)}
	}
	aliased := &vss.Share{ID: new(big.Int).Add(edShares[0].ID, tss.Edwards().Params().N), Share: edShares[0].Share}
	files := []ui.VaultsDataFile{
		writeECDSADRShare(t, dir, "ec0.dr", priv, vaultID, "keygen-1", "", threshold, ecShares[0], ecPub),
		writeECDSADRShare(t, dir, "ec1.dr", priv, vaultID, "keygen-1", "", threshold, ecShares[1], ecPub),
		edFile("ed0.dr", edShares[0]),
		edFile("ed0-aliased.dr", aliased),
	}
	// The aliased EdDSA share is the same signer as ed0, so the vault has 2 ECDSA but only 1
	// distinct EdDSA share: a clear count error, not a panic in reconstruction.
	ecSK, _, err := recoverNoPanic(t, files, vaultID, [][]byte{privPEM})
	require.Error(t, err)
	require.Contains(t, err.Error(), "not enough shares")
	require.Nil(t, ecSK)

	files = append(files, edFile("ed1.dr", edShares[1]))
	ecSK, _, err = recoverNoPanic(t, files, vaultID, [][]byte{privPEM})
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(ecSecret)), hex.EncodeToString(ecSK))
}

func TestShareValidation_Mobile(t *testing.T) {
	const vaultID, threshold = "share-validation-mobile", 2
	secret, pub, shares := makeVSSSharesS256(t, threshold, 3)

	mobile := func(dir, name string, share *vss.Share) ui.VaultsDataFile {
		return ui.VaultsDataFile{File: writeMobileVaultFile(t, dir, name, mmV2, vaultID, "keygen-1", map[string]mobileRequestFixture{
			"keygen-1": {threshold: threshold, ecdsa: mobileECDSAPayload(vaultID, share, pub)},
		}), Mnemonics: mmV2}
	}

	t.Run("same share twice", func(t *testing.T) {
		dir := t.TempDir()
		ecSK, out, err := recoverNoPanic(t, []ui.VaultsDataFile{
			mobile(dir, "a.json", shares[0]), mobile(dir, "a-again.json", shares[0]), mobile(dir, "b.json", shares[1]),
		}, vaultID, nil)
		require.NoError(t, err)
		require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(secret)), hex.EncodeToString(ecSK))
		require.Contains(t, out, "ignored 1 duplicate share(s)")
	})

	t.Run("conflicting share", func(t *testing.T) {
		dir := t.TempDir()
		_, _, err := recoverNoPanic(t, []ui.VaultsDataFile{
			mobile(dir, "first.json", shares[0]), mobile(dir, "conflicting.json", otherSecret(shares[0])), mobile(dir, "b.json", shares[1]),
		}, vaultID, nil)
		require.Error(t, err)
		require.Contains(t, err.Error(), "first.json")
		require.Contains(t, err.Error(), "conflicting.json")
	})
}

func TestShareValidation_Legacy(t *testing.T) {
	const vaultID, threshold = "share-validation-legacy", 2
	secret, pub, shares := makeVSSSharesS256(t, threshold, 3)

	legacy := func(dir, name string, nonce int, share *vss.Share, sharePub *crypto.ECPoint) ui.VaultsDataFile {
		return ui.VaultsDataFile{File: writeLegacyVaultFile(t, dir, name, mmV2, vaultID, nonce, threshold,
			[]string{legacyShareJSON(t, share, sharePub)}), Mnemonics: mmV2}
	}

	t.Run("same share twice", func(t *testing.T) {
		dir := t.TempDir()
		ecSK, out, err := recoverNoPanic(t, []ui.VaultsDataFile{
			legacy(dir, "a.json", 3, shares[0], pub), legacy(dir, "a-again.json", 3, shares[0], pub), legacy(dir, "b.json", 3, shares[1], pub),
		}, vaultID, nil)
		require.NoError(t, err)
		require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(secret)), hex.EncodeToString(ecSK))
		require.Contains(t, out, "ignored 1 duplicate share(s)")
	})

	t.Run("conflicting share", func(t *testing.T) {
		dir := t.TempDir()
		_, _, err := recoverNoPanic(t, []ui.VaultsDataFile{
			legacy(dir, "first.json", 3, shares[0], pub), legacy(dir, "conflicting.json", 3, otherSecret(shares[0]), pub), legacy(dir, "b.json", 3, shares[1], pub),
		}, vaultID, nil)
		require.Error(t, err)
		require.Contains(t, err.Error(), "first.json")
		require.Contains(t, err.Error(), "conflicting.json")
	})

	// BONY-713: a signer removed by the latest reshare still has a file at the previous nonce.
	// Its share must not be mixed into the current reshare, whatever the file order.
	t.Run("older reshare nonce is set aside", func(t *testing.T) {
		_, oldPub, oldShares := makeVSSSharesS256(t, threshold, 3)
		dir := t.TempDir()
		removed := legacy(dir, "removed-signer.json", 2, oldShares[2], oldPub)
		current := []ui.VaultsDataFile{legacy(dir, "s0.json", 3, shares[0], pub), legacy(dir, "s1.json", 3, shares[1], pub)}
		for _, files := range [][]ui.VaultsDataFile{
			append([]ui.VaultsDataFile{removed}, current...),
			append(append([]ui.VaultsDataFile{}, current...), removed),
		} {
			ecSK, out, err := recoverNoPanic(t, files, vaultID, nil)
			require.NoError(t, err)
			require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(secret)), hex.EncodeToString(ecSK))
			require.Contains(t, out, "removed-signer.json: its newest reshare nonce is 2")
		}
	})

	// BONY-1966: the nonce override picks the older reshare, and files without it drop out.
	t.Run("nonce override selects an older reshare", func(t *testing.T) {
		oldSecret, oldPub, oldShares := makeVSSSharesS256(t, threshold, 2)
		dir := t.TempDir()
		files := []ui.VaultsDataFile{
			legacy(dir, "old0.json", 2, oldShares[0], oldPub),
			legacy(dir, "old1.json", 2, oldShares[1], oldPub),
			legacy(dir, "new0.json", 3, shares[0], pub),
		}
		var ecSK []byte
		var err error
		captureStdout(t, func() {
			_, ecSK, _, _, _, err = runToolFiles(files, vaultID, 2, true, "", threshold, "", "", nil)
		})
		require.NoError(t, err)
		require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(oldSecret)), hex.EncodeToString(ecSK))
	})
}

// BONY-1966: the envelope's vault id is unauthenticated. When it disagrees with the payload the
// share is kept under the payload's vault and the user is told.
func TestShareValidation_EnvelopeVaultMismatchWarns(t *testing.T) {
	const vaultID, threshold = "share-validation-envelope", 2
	priv, privPEM := genMLKEMKeyPEM(t)
	secret, pub, shares := makeVSSSharesS256(t, threshold, 2)
	dir := t.TempDir()

	payload := &dr.ECDSASharesAndVaultId{
		Data:    []*dr.ECDSAShare{{Xi: shares[0].Share, ShareID: shares[0].ID, ECDSAPub: ecPointMirror("secp256k1", pub)}},
		VaultId: vaultID, Threshold: threshold,
	}
	relabelled := writeDRFile(t, dir, "relabelled.dr", priv.EncapsulationKey(),
		dr.FileEnvelope{VaultId: "some-other-vault", RequestId: "keygen-1", Algo: "ECDSA", Curve: "secp256k1"}, payload)
	files := []ui.VaultsDataFile{{File: relabelled}, writeECDSADRShare(t, dir, "b.dr", priv, vaultID, "keygen-1", "", threshold, shares[1], pub)}

	ecSK, out, err := recoverNoPanic(t, files, vaultID, [][]byte{privPEM})
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(secret)), hex.EncodeToString(ecSK))
	require.Contains(t, out, "[input.envelope-mismatch]")
	require.Contains(t, out, `envelope names vault "some-other-vault"`)
	require.Contains(t, out, vaultID)
}

// BONY-1966: an unreadable input and a malformed JSON backup fail with an error, not a panic.
func TestPrepare_UnreadableAndMalformedInputs(t *testing.T) {
	dir := t.TempDir()

	unreadable := filepath.Join(dir, "a-directory.json")
	require.NoError(t, os.Mkdir(unreadable, 0o700))
	_, _, err := recoverNoPanic(t, []ui.VaultsDataFile{{File: unreadable, Mnemonics: mmV2}}, "", nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "failed to read file")

	malformed := filepath.Join(dir, "malformed.json")
	require.NoError(t, os.WriteFile(malformed, []byte(`{"vaults": {"v": [1, 2`), 0o600))
	_, _, err = recoverNoPanic(t, []ui.VaultsDataFile{{File: malformed, Mnemonics: mmV2}}, "", nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid saveData format")
}

// SR-31: one share carrying another vault's public key, in any position, stops the recovery.
func TestShareValidation_PublicKeyDisagreesInNonFirstShare(t *testing.T) {
	const vaultID, threshold = "share-validation-pubkey", 2
	priv, privPEM := genMLKEMKeyPEM(t)
	_, pub, shares := makeVSSSharesS256(t, threshold, 3)
	_, otherPub, _ := makeVSSSharesS256(t, threshold, 3)
	dir := t.TempDir()

	files := []ui.VaultsDataFile{
		writeECDSADRShare(t, dir, "good0.dr", priv, vaultID, "keygen-1", "", threshold, shares[0], pub),
		writeECDSADRShare(t, dir, "good1.dr", priv, vaultID, "keygen-1", "", threshold, shares[1], pub),
		writeECDSADRShare(t, dir, "foreign.dr", priv, vaultID, "keygen-1", "", threshold, shares[2], otherPub),
	}
	ecSK, _, err := recoverNoPanic(t, files, vaultID, [][]byte{privPEM})
	require.Error(t, err)
	require.Contains(t, err.Error(), "foreign.dr")
	require.Contains(t, err.Error(), "different public keys")
	require.Nil(t, ecSK)
}

// A repeated signer (same share ID and secret) whose copy carries another public key stops the
// recovery with both files named, whichever of the two comes first: the copies are compared
// before one is dropped, so the order of the files cannot hide the conflict.
func TestShareValidation_DuplicateShareWithOtherPublicKey(t *testing.T) {
	const vaultID, threshold = "share-validation-dup-pubkey", 2
	priv, privPEM := genMLKEMKeyPEM(t)
	_, pub, shares := makeVSSSharesS256(t, threshold, 3)
	_, otherPub, _ := makeVSSSharesS256(t, threshold, 3)

	for _, foreignFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "good copy first", true: "foreign copy first"}[foreignFirst], func(t *testing.T) {
			dir := t.TempDir()
			good := writeECDSADRShare(t, dir, "a.dr", priv, vaultID, "keygen-1", "", threshold, shares[0], pub)
			foreign := writeECDSADRShare(t, dir, "a-foreign.dr", priv, vaultID, "keygen-1", "", threshold, shares[0], otherPub)
			pair := []ui.VaultsDataFile{good, foreign}
			if foreignFirst {
				pair = []ui.VaultsDataFile{foreign, good}
			}
			files := append(pair,
				writeECDSADRShare(t, dir, "b.dr", priv, vaultID, "keygen-1", "", threshold, shares[1], pub),
				writeECDSADRShare(t, dir, "c.dr", priv, vaultID, "keygen-1", "", threshold, shares[2], pub))

			ecSK, _, err := recoverNoPanic(t, files, vaultID, [][]byte{privPEM})
			require.Error(t, err)
			require.Contains(t, err.Error(), "a.dr")
			require.Contains(t, err.Error(), "a-foreign.dr")
			require.Contains(t, err.Error(), "different public keys")
			require.Nil(t, ecSK)
		})
	}
}

// A share set that agrees on a public key the shares do not reconstruct to (a forged set) fails
// the check after reconstruction, and no key is returned.
func TestShareValidation_RecoveredKeyMustMatchShares(t *testing.T) {
	const vaultID, threshold = "share-validation-forged", 2
	priv, privPEM := genMLKEMKeyPEM(t)
	_, _, shares := makeVSSSharesS256(t, threshold, 2)
	_, otherPub, _ := makeVSSSharesS256(t, threshold, 2)
	dir := t.TempDir()

	files := []ui.VaultsDataFile{
		writeECDSADRShare(t, dir, "s0.dr", priv, vaultID, "keygen-1", "", threshold, shares[0], otherPub),
		writeECDSADRShare(t, dir, "s1.dr", priv, vaultID, "keygen-1", "", threshold, shares[1], otherPub),
	}
	ecSK, _, err := recoverNoPanic(t, files, vaultID, [][]byte{privPEM})
	require.Error(t, err)
	require.Contains(t, err.Error(), "recovered ECDSA public key does not match")
	require.Nil(t, ecSK)
}

// A .dr ECDSA share whose public key is an ed25519 point is refused when the file is read.
func TestShareValidation_PublicKeyOnWrongCurve(t *testing.T) {
	const vaultID, threshold = "share-validation-curve", 2
	priv, privPEM := genMLKEMKeyPEM(t)
	_, pub, shares := makeVSSSharesS256(t, threshold, 2)
	_, edPub, _ := makeVSSSharesEdwards(t, threshold, 2)
	dir := t.TempDir()

	payload := &dr.ECDSASharesAndVaultId{
		Data:    []*dr.ECDSAShare{{Xi: shares[1].Share, ShareID: shares[1].ID, ECDSAPub: ecPointMirror("ed25519", edPub)}},
		VaultId: vaultID, Threshold: threshold,
	}
	wrong := writeDRFile(t, dir, "wrong-curve.dr", priv.EncapsulationKey(),
		dr.FileEnvelope{VaultId: vaultID, RequestId: "keygen-1", Algo: "ECDSA", Curve: "secp256k1"}, payload)
	files := []ui.VaultsDataFile{writeECDSADRShare(t, dir, "s0.dr", priv, vaultID, "keygen-1", "", threshold, shares[0], pub), {File: wrong}}

	_, _, err := recoverNoPanic(t, files, vaultID, [][]byte{privPEM})
	require.Error(t, err)
	require.Contains(t, err.Error(), "wrong-curve.dr")
	require.Contains(t, err.Error(), `expected "secp256k1"`)
}
