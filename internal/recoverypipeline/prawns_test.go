// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/iofinnet/tss-lib/v4/tss"
	"github.com/stretchr/testify/require"
	"github.com/tyler-smith/go-bip39"
)

type testPKCS8 struct {
	Version   int
	Algorithm struct {
		Algorithm asn1.ObjectIdentifier
	}
	PrivateKey []byte
}

func testMLKEMPEM(t *testing.T, key *mlkem.DecapsulationKey768) []byte {
	t.Helper()
	info := testPKCS8{PrivateKey: key.Bytes()}
	info.Algorithm.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	der, err := asn1.Marshal(info)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func sealDRTest(t *testing.T, public *mlkem.EncapsulationKey768, plaintext []byte) []byte {
	t.Helper()
	secret, capsule := public.Encapsulate()
	block, err := aes.NewCipher(secret)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)
	nonce := make([]byte, gcm.NonceSize())
	_, err = io.ReadFull(rand.Reader, nonce)
	require.NoError(t, err)
	return append(capsule, gcm.Seal(nonce, nonce, plaintext, nil)...)
}

func mobileCipherTest(t *testing.T, key, plaintext []byte) CipheredVault {
	t.Helper()
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)
	nonce := make([]byte, gcm.NonceSize())
	_, err = io.ReadFull(rand.Reader, nonce)
	require.NoError(t, err)
	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	tagAt := len(sealed) - gcm.Overhead()
	digest := sha512.Sum512(plaintext)
	return CipheredVault{CipherTextB64: base64.StdEncoding.EncodeToString(sealed[:tagAt]), Cipher: "aes-256-gcm", Hash: hex.EncodeToString(digest[:]),
		CipherParams: CipherParams{IV: base64.StdEncoding.EncodeToString(nonce), Tag: base64.StdEncoding.EncodeToString(sealed[tagAt:])}}
}

func mobileECDSAShareForTest(t *testing.T, vaultID string) dr.MobileShare {
	t.Helper()
	curve := tss.S256()
	payload, err := json.Marshal(dr.ECDSASharesAndVaultId{
		VaultId:   vaultID,
		Threshold: 1,
		Data: []*dr.ECDSAShare{{
			Xi:      big.NewInt(1),
			ShareID: big.NewInt(2),
			ECDSAPub: &dr.ECPoint{
				Curve:  "secp256k1",
				Coords: [2]*big.Int{curve.Params().Gx, curve.Params().Gy},
			},
		}},
	})
	require.NoError(t, err)
	return dr.MobileShare{Algorithm: "ECDSA", Curve: "secp256k1", Data: base64.StdEncoding.EncodeToString(payload)}
}

func TestLoadPRAWNSFromDRAndMobileDiscovery(t *testing.T) {
	vectorBytes, err := os.ReadFile("testdata/t01-recovery.json")
	require.NoError(t, err)
	var vectors struct {
		Payloads []json.RawMessage `json:"payloads"`
	}
	require.NoError(t, json.Unmarshal(vectorBytes, &vectors))
	require.Len(t, vectors.Payloads, 2)
	var identity struct {
		Entries []struct {
			VaultID string `json:"vaultId"`
		} `json:"entries"`
	}
	require.NoError(t, json.Unmarshal(vectors.Payloads[0], &identity))
	require.NotEmpty(t, identity.Entries)
	vaultID := identity.Entries[0].VaultID
	requestID := "synthetic-request"
	dir := t.TempDir()

	private, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	drEnvelope := dr.FileEnvelope{FormatVersion: dr.SupportedFormatVersion, KEMSuite: dr.SupportedKEMSuite, VaultId: vaultID,
		RequestId: requestID, Algo: "PRAWNS", Curve: "PqcLeanSphincsProfile",
		DataB64: base64.StdEncoding.EncodeToString(sealDRTest(t, private.EncapsulationKey(), vectors.Payloads[0]))}
	drBytes, err := json.Marshal(drEnvelope)
	require.NoError(t, err)
	drPath := filepath.Join(dir, "holder-vs.dr")
	require.NoError(t, os.WriteFile(drPath, drBytes, 0o600))

	entropy := make([]byte, 32)
	_, err = io.ReadFull(rand.Reader, entropy)
	require.NoError(t, err)
	mnemonic, err := bip39.NewMnemonic(entropy)
	require.NoError(t, err)
	clearMobile, err := json.Marshal(dr.MobileSharePayload{Threshold: 3, Shares: []dr.MobileShare{{Algorithm: "PRAWNS", Curve: "PqcLeanSphincsProfile", Data: base64.StdEncoding.EncodeToString(vectors.Payloads[1])}}})
	require.NoError(t, err)
	mobile := map[string]any{"vaults": map[string]any{vaultID: map[string]any{"currentRequestId": requestID,
		"requests": map[string]CipheredVault{requestID: mobileCipherTest(t, entropy, clearMobile)}}}}
	mobileBytes, err := json.Marshal(mobile)
	require.NoError(t, err)
	mobilePath := filepath.Join(dir, "holder-mobile.json")
	require.NoError(t, os.WriteFile(mobilePath, mobileBytes, 0o600))

	inputs, err := Discover([]ui.VaultsDataFile{{File: drPath}, {File: mobilePath, Mnemonics: mnemonic}}, ErrorPresentation{})
	require.NoError(t, err)
	defer inputs.Close()
	set, err := LoadPRAWNS(inputs, PRAWNSOptions{VaultID: vaultID, PrivateKeysPEM: [][]byte{testMLKEMPEM(t, private)}})
	require.NoError(t, err)
	defer set.Zero()
	require.Equal(t, []uint8{0, 1, 2}, set.Slots())
	require.Equal(t, vaultID, set.VaultID())

	// Different extracted paths from one original bundle are one backup source,
	// not two independently held backups.
	oneBundle := &InputSet{artifacts: []Artifact{
		{Path: drPath, SourceID: "one-backup.zip"},
		{Path: mobilePath, Mnemonics: mnemonic, SourceID: "one-backup.zip"},
	}}
	_, err = LoadPRAWNS(oneBundle, PRAWNSOptions{VaultID: vaultID, PrivateKeysPEM: [][]byte{testMLKEMPEM(t, private)}})
	require.ErrorContains(t, err, "at least two distinct backup files")
}

func TestPrepareSkipsPRAWNSOnlyMobileVaultAndKeepsMixedClassicalVault(t *testing.T) {
	const (
		pqVaultID        = "pq-only-vault"
		classicalVaultID = "mixed-classical-vault"
		pqRequestID      = "pq-request"
		mixedRequestID   = "mixed-request"
	)
	entropy := make([]byte, 32)
	_, err := io.ReadFull(rand.Reader, entropy)
	require.NoError(t, err)
	mnemonic, err := bip39.NewMnemonic(entropy)
	require.NoError(t, err)
	prawnsShare := dr.MobileShare{
		Algorithm: "PRAWNS",
		Curve:     "PqcLeanSphincsProfile",
		Data:      base64.StdEncoding.EncodeToString([]byte(`{"package":"opaque"}`)),
	}
	pqPayload, err := json.Marshal(dr.MobileSharePayload{Threshold: 3, Shares: []dr.MobileShare{prawnsShare}})
	require.NoError(t, err)
	mixedPayload, err := json.Marshal(dr.MobileSharePayload{Threshold: 1, Shares: []dr.MobileShare{
		prawnsShare,
		mobileECDSAShareForTest(t, classicalVaultID),
	}})
	require.NoError(t, err)

	mobile := map[string]any{"vaults": map[string]any{
		pqVaultID: map[string]any{
			"currentRequestId": pqRequestID,
			"requests":         map[string]CipheredVault{pqRequestID: mobileCipherTest(t, entropy, pqPayload)},
		},
		classicalVaultID: map[string]any{
			"currentRequestId": mixedRequestID,
			"requests":         map[string]CipheredVault{mixedRequestID: mobileCipherTest(t, entropy, mixedPayload)},
		},
	}}
	mobileBytes, err := json.Marshal(mobile)
	require.NoError(t, err)
	mobilePath := filepath.Join(t.TempDir(), "mixed-mobile.json")
	require.NoError(t, os.WriteFile(mobilePath, mobileBytes, 0o600))
	inputs, err := Discover([]ui.VaultsDataFile{{File: mobilePath, Mnemonics: mnemonic}}, ErrorPresentation{})
	require.NoError(t, err)
	defer inputs.Close()

	listed, err := Prepare(inputs, Options{})
	require.NoError(t, err)
	require.NotContains(t, listed.Vaults, pqVaultID)
	require.Contains(t, listed.Vaults, classicalVaultID)
	require.Len(t, listed.SharesECDSA[classicalVaultID], 1)
	require.Len(t, listed.OrderedVaults, 1)
	require.Equal(t, classicalVaultID, listed.OrderedVaults[0].VaultID)

	pqOnly, err := Prepare(inputs, Options{VaultID: pqVaultID})
	require.NoError(t, err)
	require.Empty(t, pqOnly.Vaults)
	require.Empty(t, pqOnly.SharesECDSA)
}
