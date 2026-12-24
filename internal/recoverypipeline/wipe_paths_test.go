// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/data"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/vsbundletest"
	"github.com/iofinnet/tss-lib/v3/tss"
	"github.com/stretchr/testify/require"
	"github.com/tyler-smith/go-bip39"
)

// otherMnemonic is a valid phrase that decrypts none of the fixtures.
const otherMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

// recordWipedBuffers routes wipe through a recorder that keeps what each buffer held and the
// buffer itself.
func recordWipedBuffers(t *testing.T) *[][2][]byte {
	t.Helper()
	var calls [][2][]byte
	orig := wipe
	wipe = func(b []byte) {
		calls = append(calls, [2][]byte{bytes.Clone(b), b})
		orig(b)
	}
	t.Cleanup(func() { wipe = orig })
	return &calls
}

// wipedOnce reports whether content was wiped, and checks the buffer is zero now.
func wipedOnce(t *testing.T, calls [][2][]byte, content []byte) bool {
	t.Helper()
	for _, c := range calls {
		if bytes.Equal(c[0], content) {
			require.Equal(t, make([]byte, len(c[1])), c[1], "a wiped buffer is not zero")
			return true
		}
	}
	return false
}

// encryptVault encrypts plaintext the way the mobile app does, with the mnemonic's entropy as the
// AES-256-GCM key. hash is the stored hash; empty means the real SHA-512 of plaintext.
func encryptVault(t *testing.T, mnemonic string, plaintext []byte, hash string) CipheredVault {
	t.Helper()
	key, err := bip39.EntropyFromMnemonic(mnemonic)
	require.NoError(t, err)
	blk, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(blk)
	require.NoError(t, err)
	nonce := make([]byte, gcm.NonceSize())
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	ct, tag := sealed[:len(sealed)-gcm.Overhead()], sealed[len(sealed)-gcm.Overhead():]
	if hash == "" {
		sum := sha512.Sum512(plaintext)
		hash = hex.EncodeToString(sum[:])
	}
	return CipheredVault{
		CipherTextB64: base64.StdEncoding.EncodeToString(ct),
		CipherParams:  CipherParams{IV: hex.EncodeToString(nonce), Tag: hex.EncodeToString(tag)},
		Cipher:        "aes-256-gcm",
		Hash:          hash,
	}
}

// writeVaultFile writes a backup file with one vault entry: the legacy flat shape keyed by nonce
// 0, or the v4/v5 shape with one request.
func writeVaultFile(t *testing.T, dir, name, vaultID string, cv CipheredVault, legacy bool) ui.VaultsDataFile {
	t.Helper()
	entry := map[string]any{"0": cv}
	if !legacy {
		entry = map[string]any{"currentRequestId": "req-1", "requests": map[string]any{"req-1": cv}}
	}
	raw, err := json.Marshal(map[string]any{"vaults": map[string]any{vaultID: entry}})
	require.NoError(t, err)
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return ui.VaultsDataFile{File: path}
}

func prepare(t *testing.T, files []ui.VaultsDataFile, opts Options) (*Result, error) {
	t.Helper()
	inputs, err := Discover(files, ErrorPresentation{})
	require.NoError(t, err)
	t.Cleanup(func() { inputs.Close() })
	return Prepare(inputs, opts)
}

// The decrypted vault of every fixture is wiped, identified by the hash the file stores for it,
// and so is the JSON of every share decoded from it.
func TestPrepare_WipesDecryptedLegacyPlaintext(t *testing.T) {
	calls := recordWipedBuffers(t)
	res, err := prepare(t, legacyFixtures, Options{})
	require.NoError(t, err)
	defer res.Wipe()

	byHash := map[string][]byte{}
	for _, c := range *calls {
		sum := sha512.Sum512(c[0])
		byHash[hex.EncodeToString(sum[:])] = c[0]
	}

	// Prepare decrypts a legacy vault only in the files at its newest reshare nonce across all
	// files; a file behind it is set aside unread (see newestLegacyNonces).
	saved := make(map[int]*SavedData, len(legacyFixtures))
	for i, f := range legacyFixtures {
		raw, err := os.ReadFile(f.File)
		require.NoError(t, err)
		saved[i] = new(SavedData)
		require.NoError(t, json.Unmarshal(raw, saved[i]))
	}
	targets := newestLegacyNonces(saved, "", 0, false)

	vaults := 0
	for i, f := range legacyFixtures {
		for vID, entry := range saved[i].Vaults {
			last := -1
			for nonce := range entry.LegacyByNonce {
				last = max(last, nonce)
			}
			if last < targets[vID] {
				continue
			}
			plaintext, ok := byHash[entry.LegacyByNonce[last].Hash]
			require.True(t, ok, "%s: decrypted vault %s was not wiped", f.File, vID)
			require.True(t, wipedOnce(t, *calls, plaintext))
			vaults++

			var cv ClearVault
			require.NoError(t, json.Unmarshal(plaintext, &cv))
			shares := cv.SharesLegacy
			for _, c := range cv.Curves {
				shares = append(shares, c.Shares...)
			}
			require.NotEmpty(t, shares)
			for i, s := range shares {
				shareJSON := []byte(s)
				if rest, ok := strings.CutPrefix(s, v2MagicPrefix); ok {
					_, b64, _ := strings.Cut(rest, "_")
					deflated, err := base64.StdEncoding.DecodeString(b64)
					require.NoError(t, err)
					shareJSON, err = data.InflateSaveDataJSON(deflated)
					require.NoError(t, err)
				}
				require.True(t, wipedOnce(t, *calls, shareJSON), "%s: share %d of vault %s was not wiped", f.File, i, vID)
			}
		}
	}
	require.Greater(t, vaults, 10)
}

// A decrypted vault is wiped when the file is then rejected, here for a hash that does not match.
func TestPrepare_WipesPlaintextOnLaterError(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		plaintext := []byte(`{"name":"tampered","threshold":2,"curves":[]}`)
		file := writeVaultFile(t, t.TempDir(), "v.json", "vault-a",
			encryptVault(t, otherMnemonic, plaintext, strings.Repeat("00", 64)), legacy)
		file.Mnemonics = otherMnemonic

		calls := recordWipedBuffers(t)
		_, err := prepare(t, []ui.VaultsDataFile{file}, Options{})
		require.ErrorContains(t, err, "hash mismatch")
		require.True(t, wipedOnce(t, *calls, plaintext), "legacy=%v: the decrypted vault was not wiped", legacy)
	}
}

// shareValues returns copies of every share value in res, and wipes res.
func shareValues(t *testing.T, res *Result) []*big.Int {
	t.Helper()
	var out []*big.Int
	for _, pool := range res.SharesECDSA {
		for _, s := range pool {
			out = append(out, new(big.Int).Set(s.Xi))
		}
	}
	for _, pool := range res.SharesEdDSA {
		for _, s := range pool {
			out = append(out, new(big.Int).Set(s.Xi))
		}
	}
	require.NotEmpty(t, out)
	res.Wipe()
	return out
}

// When a later file fails, the shares decoded from earlier files are wiped: legacy, mobile and
// .dr shares alike.
func TestPrepare_WipesEarlierSharesWhenALaterFileFails(t *testing.T) {
	dir := t.TempDir()
	bad := writeVaultFile(t, dir, "bad.json", "vault-a", encryptVault(t, legacyFixtures[0].Mnemonics, []byte(`{}`), ""), true)
	bad.Mnemonics = otherMnemonic // does not decrypt it

	priv, keyPEM := vsbundletest.NewKey(t)
	round := vsbundletest.NewECDSARound(t, 2, 3)
	drPath := filepath.Join(dir, "a0.dr")
	require.NoError(t, os.WriteFile(drPath, round.ShareFile(t, priv.EncapsulationKey(), 0, "vault-a", "s0", "req-a", "").Data, 0o600))

	mobileShare, err := json.Marshal(&dr.ECDSASharesAndVaultId{
		Data:      []*dr.ECDSAShare{{Xi: round.Shares[1].Share, ShareID: round.Shares[1].ID, ECDSAPub: &dr.ECPoint{Curve: "secp256k1", Coords: [2]*big.Int{round.Pub.X(), round.Pub.Y()}}}},
		VaultId:   "vault-a",
		Threshold: 2,
	})
	require.NoError(t, err)
	mobilePayload, err := json.Marshal(dr.MobileSharePayload{Threshold: 2, Shares: []dr.MobileShare{{Algorithm: "ECDSA", Curve: "secp256k1", Data: base64.StdEncoding.EncodeToString(mobileShare)}}})
	require.NoError(t, err)
	mobile := writeVaultFile(t, dir, "mobile.json", "vault-a", encryptVault(t, otherMnemonic, mobilePayload, ""), false)
	mobile.Mnemonics = otherMnemonic

	t.Run("legacy", func(t *testing.T) {
		res, err := prepare(t, legacyFixtures[:1], Options{})
		require.NoError(t, err)
		values := shareValues(t, res)

		wiped := recordWipedInts(t)
		_, err = prepare(t, []ui.VaultsDataFile{legacyFixtures[0], bad}, Options{})
		require.Error(t, err)
		for i, v := range values {
			require.True(t, containsValue(*wiped, v), "legacy share %d was not wiped", i)
		}
	})
	t.Run("mobile", func(t *testing.T) {
		wiped := recordWipedInts(t)
		_, err := prepare(t, []ui.VaultsDataFile{mobile, bad}, Options{VaultID: "vault-a"})
		require.Error(t, err)
		require.True(t, containsValue(*wiped, round.Shares[1].Share), "mobile share was not wiped")
	})
	t.Run("dr", func(t *testing.T) {
		wiped := recordWipedInts(t)
		_, err := prepare(t, []ui.VaultsDataFile{{File: drPath}, bad}, Options{VaultID: "vault-a", PrivateKeysPEM: [][]byte{keyPEM}})
		require.Error(t, err)
		require.True(t, containsValue(*wiped, round.Shares[0].Share), ".dr share was not wiped")
	})
}

// An EdDSA .dr file of another vault is wiped as soon as it is read.
func TestPrepare_WipesOtherVaultsEdDSAShare(t *testing.T) {
	priv, keyPEM := vsbundletest.NewKey(t)
	ed := tss.Edwards().Params()
	secretValue := big.NewInt(0x5eed)
	file := vsbundletest.DRFile(t, priv.EncapsulationKey(),
		dr.FileEnvelope{VaultId: "vault-b", RequestId: "req-b", Algo: "EDDSA", Curve: "ed25519"},
		&dr.EdDSASharesAndVaultId{
			Data:      []*dr.EdDSAShare{{Xi: secretValue, ShareID: big.NewInt(1), EDDSAPub: &dr.ECPoint{Curve: "ed25519", Coords: [2]*big.Int{ed.Gx, ed.Gy}}}},
			VaultId:   "vault-b",
			Threshold: 1,
		})
	path := filepath.Join(t.TempDir(), "b.dr")
	require.NoError(t, os.WriteFile(path, file, 0o600))

	wiped := recordWipedInts(t)
	_, _ = prepare(t, []ui.VaultsDataFile{{File: path}}, Options{VaultID: "vault-a", PrivateKeysPEM: [][]byte{keyPEM}})
	require.True(t, containsValue(*wiped, secretValue))
}
