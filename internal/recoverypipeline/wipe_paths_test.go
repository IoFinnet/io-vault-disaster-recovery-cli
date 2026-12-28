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
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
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

// A V2 share whose ID does not match its prefix fails, and the shares decoded before it are wiped.
func TestInflateSharesForCurve_WipesEarlierSharesOnIDMismatch(t *testing.T) {
	wiped := recordWipedInts(t)
	_, err := inflateSharesForCurve[ecdsa_keygen.LocalPartySaveData]([]string{
		`{"Xi":777,"ShareID":1}`,
		v2MagicPrefix + "3_" + deflateForTest(t, []byte(`{"shareID":2,"Xi":888}`)),
	}, true, "test shares")
	require.ErrorContains(t, err, "share ID mismatch")
	require.True(t, containsValue(*wiped, big.NewInt(777)))
}

// A V2 share refused after it was inflated (nested too deeply, its share ID not matching the
// prefix), or a plain share nested too deeply, has its decoded bytes cleared.
func TestInflateSharesForCurve_ClearsRefusedShareBytes(t *testing.T) {
	deep := []byte(strings.Repeat("[", 70) + strings.Repeat("]", 70))
	mismatch := []byte(`{"shareID":2,"Xi":888}`)
	badJSON := []byte(`{"shareID":"` + fixtureSecret + `z"}`)
	for name, tc := range map[string]struct {
		share   string
		content []byte
		errText string
	}{
		"V2 too deep":         {v2MagicPrefix + "1_" + deflateForTest(t, deep), deep, "nesting depth"},
		"V2 share ID differs": {v2MagicPrefix + "3_" + deflateForTest(t, mismatch), mismatch, "share ID mismatch"},
		"V2 not decodable":    {v2MagicPrefix + "1_" + deflateForTest(t, badJSON), badJSON, "(code: 4)"},
		"plain too deep":      {string(deep), deep, "nesting depth"},
	} {
		t.Run(name, func(t *testing.T) {
			calls := recordWipedBuffers(t)
			_, err := inflateSharesForCurve[ecdsa_keygen.LocalPartySaveData]([]string{tc.share}, true, "test shares")
			require.ErrorContains(t, err, tc.errText)
			require.True(t, wipedOnce(t, *calls, tc.content), "the refused share's bytes were not cleared")
		})
	}
}

// A V2 share that does not inflate is refused with its compressed bytes cleared.
func TestInflateSharesForCurve_ClearsBadDeflate(t *testing.T) {
	compressed := []byte{0xff, 0xfe, 0xfd, 0xfc}
	calls := recordWipedBuffers(t)
	_, err := inflateSharesForCurve[ecdsa_keygen.LocalPartySaveData](
		[]string{v2MagicPrefix + "1_" + base64.StdEncoding.EncodeToString(compressed)}, true, "test shares")
	require.ErrorContains(t, err, "flate")
	require.True(t, wipedOnce(t, *calls, compressed))
}

// Errors from a legacy backup name the file: a mnemonic with unknown words (by position, never
// the word), and a decrypted vault that is not valid JSON (code 3).
func TestPrepare_LegacyErrorsNameTheFile(t *testing.T) {
	dir := t.TempDir()

	typo := writeVaultFile(t, dir, "typo.json", "vault-a", encryptVault(t, otherMnemonic, []byte(`{}`), ""), true)
	typo.Mnemonics = strings.Replace(otherMnemonic, "abandon art", "abandon secretwurd", 1)
	_, err := prepare(t, []ui.VaultsDataFile{typo}, Options{})
	require.ErrorContains(t, err, "typo.json")
	require.ErrorContains(t, err, "word 24 is not in the BIP-39 English word list")
	require.NotContains(t, err.Error(), "secretwurd")

	for _, legacy := range []bool{true, false} {
		name := "broken-mobile.json"
		if legacy {
			name = "broken-legacy.json"
		}
		broken := writeVaultFile(t, dir, name, "vault-a", encryptVault(t, otherMnemonic, []byte(`{"name":`+fixtureSecret+`q}`), ""), legacy)
		broken.Mnemonics = otherMnemonic
		_, err = prepare(t, []ui.VaultsDataFile{broken}, Options{})
		require.ErrorContains(t, err, "(code: 3)")
		require.ErrorContains(t, err, "vault vault-a in backup file `"+filepath.Join(dir, name)+"`")
		require.NotContains(t, err.Error(), fixtureSecret)
	}
}

// The EdDSA shares decoded before a legacy share that fails are cleared, as the ECDSA ones are.
func TestInflateSharesForCurve_WipesEarlierEdDSASharesOnError(t *testing.T) {
	wiped := recordWipedInts(t)
	_, err := inflateSharesForCurve[eddsa_keygen.LocalPartySaveData]([]string{
		`{"Xi":4242,"ShareID":1}`,
		`{"Xi":"bad","ShareID":2}`,
	}, true, "test shares")
	require.Error(t, err)
	require.True(t, containsValue(*wiped, big.NewInt(4242)), "the decoded EdDSA share was not wiped")
}

// A V2 share whose base64 breaks after valid data is refused, and the part decoded before the bad
// character is cleared.
func TestInflateSharesForCurve_ClearsPartialBase64(t *testing.T) {
	compressed := []byte("compressed-share-bytes-424242424242")
	calls := recordWipedBuffers(t)
	_, err := inflateSharesForCurve[ecdsa_keygen.LocalPartySaveData](
		[]string{v2MagicPrefix + "1_" + base64.StdEncoding.EncodeToString(compressed) + "!!!!"}, true, "test shares")
	require.ErrorContains(t, err, "base64")
	found := false
	for _, c := range *calls {
		if bytes.Contains(c[0], compressed[:len(compressed)-3]) {
			found = true
			require.Equal(t, make([]byte, len(c[1])), c[1], "the partly decoded share is not zero")
		}
	}
	require.True(t, found, "the partly decoded share was not wiped")
}
