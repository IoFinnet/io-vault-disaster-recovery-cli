// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/secret"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/vsbundletest"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/wif"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/crypto/vss"
	"github.com/iofinnet/tss-lib/v3/tss"
	"github.com/stretchr/testify/require"
)

// drVault is an ECDSA and EdDSA vault written as one .dr file per signer and curve.
type drVault struct {
	id                 string
	paths              []string
	keyPEM             []byte
	ecSecret, edSecret *big.Int
	shareValues        []*big.Int
}

func (v drVault) files() []ui.VaultsDataFile {
	var out []ui.VaultsDataFile
	for _, p := range v.paths {
		out = append(out, ui.VaultsDataFile{File: p})
	}
	return out
}

func vssShares(t *testing.T, ec elliptic.Curve, quorum, n int) (*big.Int, *crypto.ECPoint, vss.Shares) {
	t.Helper()
	secret, err := rand.Int(rand.Reader, ec.Params().N)
	require.NoError(t, err)
	ids := make([]*big.Int, n)
	for i := range ids {
		ids[i] = big.NewInt(int64(i + 1))
	}
	v, shares, err := vss.Create(ec, quorum-1, secret, ids)
	require.NoError(t, err)
	return secret, v[0], shares
}

// newDRVault writes the .dr files of signers 0..given-1 of a quorum-of-n vault whose files state
// fileQuorum as the threshold.
func newDRVault(t *testing.T, quorum, fileQuorum, n, given int) drVault {
	t.Helper()
	dir := t.TempDir()
	priv, keyPEM := vsbundletest.NewKey(t)
	v := drVault{id: "web-wipe-vault", keyPEM: keyPEM}
	var ecPub, edPub *crypto.ECPoint
	var ecShares, edShares vss.Shares
	// A coordinate with a leading zero byte fails the address check for reasons unrelated to
	// these tests; draw again.
	for {
		v.ecSecret, ecPub, ecShares = vssShares(t, tss.S256(), quorum, n)
		if len(ecPub.X().Bytes()) == 32 && len(ecPub.Y().Bytes()) == 32 {
			break
		}
	}
	v.edSecret, edPub, edShares = vssShares(t, tss.Edwards(), quorum, n)
	mirror := func(curve string, p *crypto.ECPoint) *dr.ECPoint {
		return &dr.ECPoint{Curve: curve, Coords: [2]*big.Int{p.X(), p.Y()}}
	}
	write := func(name string, env dr.FileEnvelope, payload any) {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, vsbundletest.DRFile(t, priv.EncapsulationKey(), env, payload), 0o600))
		v.paths = append(v.paths, path)
	}
	for i := 0; i < given; i++ {
		write(fmt.Sprintf("d%d.ecdsa.dr", i), dr.FileEnvelope{VaultId: v.id, RequestId: "keygen-1", Algo: "ECDSA", Curve: "secp256k1"},
			&dr.ECDSASharesAndVaultId{VaultId: v.id, Threshold: fileQuorum,
				Data: []*dr.ECDSAShare{{Xi: ecShares[i].Share, ShareID: ecShares[i].ID, ECDSAPub: mirror("secp256k1", ecPub)}}})
		write(fmt.Sprintf("d%d.eddsa.dr", i), dr.FileEnvelope{VaultId: v.id, RequestId: "keygen-1", Algo: "EDDSA", Curve: "ed25519"},
			&dr.EdDSASharesAndVaultId{VaultId: v.id, Threshold: fileQuorum,
				Data: []*dr.EdDSAShare{{Xi: edShares[i].Share, ShareID: edShares[i].ID, EDDSAPub: mirror("ed25519", edPub)}}})
		v.shareValues = append(v.shareValues, ecShares[i].Share, edShares[i].Share)
	}
	return v
}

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

func padded(x *big.Int) []byte { return x.FillBytes(make([]byte, 32)) }

func TestRunTool_ClearsShares(t *testing.T) {
	v := newDRVault(t, 2, 2, 3, 3)

	r := recordAllWipes(t)
	_, ecSK, edSK, _, _, _, err := runTool(v.files(), v.id, 0, false, "", 0, "", "", [][]byte{v.keyPEM})
	require.NoError(t, err)
	require.Equal(t, padded(v.ecSecret), ecSK)
	require.Equal(t, padded(v.edSecret), edSK)
	for i, x := range v.shareValues {
		require.True(t, hasInt(r.shares, x), "share %d was not cleared after the recovery", i)
	}

	r = recordAllWipes(t)
	_, _, _, vaults, _, _, err := runTool(v.files(), "", 0, false, "", 0, "", "", [][]byte{v.keyPEM})
	require.NoError(t, err)
	require.Len(t, vaults, 1)
	for i, x := range v.shareValues {
		require.True(t, hasInt(r.shares, x), "share %d was not cleared after listing", i)
	}
}

func TestRunTool_ErrorAfterRecoveryClearsKeys(t *testing.T) {
	v := newDRVault(t, 2, 2, 3, 2)
	unwritable := filepath.Join(t.TempDir(), "missing-dir", "wallet.json")

	r := recordAllWipes(t)
	_, ecSK, edSK, _, _, _, err := runTool(v.files(), v.id, 0, false, "", 0, unwritable, "password", [][]byte{v.keyPEM})
	require.ErrorContains(t, err, "could not write the wallet v3 file")
	require.Nil(t, ecSK)
	require.Nil(t, edSK)
	require.True(t, r.wiped(t, padded(v.ecSecret)), "the ECDSA key was not cleared")
	require.True(t, r.wiped(t, padded(v.edSecret)), "the EdDSA key was not cleared")
	require.True(t, r.encryptedKeyWiped(t, padded(v.ecSecret)), "the wallet export's key copy was not cleared")
	require.True(t, r.passwordWiped(t, "password"), "the wallet export's password copy was not cleared")
}

// A successful wallet export clears its copies of the key too, and returns the keys.
func TestRunTool_ExportClearsKeyCopy(t *testing.T) {
	v := newDRVault(t, 2, 2, 3, 2)
	walletPath := filepath.Join(t.TempDir(), "wallet.json")

	r := recordAllWipes(t)
	_, ecSK, _, _, exported, _, err := runTool(v.files(), v.id, 0, false, "", 0, walletPath, "password", [][]byte{v.keyPEM})
	require.NoError(t, err)
	require.NotNil(t, exported)
	require.Equal(t, padded(v.ecSecret), ecSK)
	require.True(t, r.encryptedKeyWiped(t, padded(v.ecSecret)), "the wallet export's key copy was not cleared")
	require.True(t, r.passwordWiped(t, "password"), "the wallet export's password copy was not cleared")
}

// The uploaded key file is read to its end, whatever size the form parser recorded for it. The
// read itself clears the buffers it outgrows; limits.ReadAllSecret's tests cover that.
func TestReadPrivateKeysPEM_ReadsTheFileNotTheRecordedSize(t *testing.T) {
	pem := []byte("-----BEGIN TEST KEY-----\nc2VjcmV0IGtleSBtYXRlcmlhbA==\n-----END TEST KEY-----\n")
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("privateKeyFile", "key.pem")
	require.NoError(t, err)
	_, err = fw.Write(pem)
	require.NoError(t, err)
	require.NoError(t, mw.Close())
	req := httptest.NewRequest(http.MethodPost, "/api/recover", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	require.NoError(t, req.ParseMultipartForm(1<<20))
	req.MultipartForm.File["privateKeyFile"][0].Size += 16

	keys, err := readPrivateKeysPEM(req)
	require.NoError(t, err)
	require.Equal(t, [][]byte{pem}, keys)
}

func TestRunTool_WrongThresholdReturnsNoKeys(t *testing.T) {
	v := newDRVault(t, 3, 2, 3, 2)

	r := recordAllWipes(t)
	_, ecSK, edSK, _, _, _, err := runTool(v.files(), v.id, 0, false, "", 0, "", "", [][]byte{v.keyPEM})
	require.ErrorContains(t, err, "recovered ECDSA public key does not match the public key in the share from")
	require.Nil(t, ecSK)
	require.Nil(t, edSK)
	for i, x := range v.shareValues {
		require.True(t, hasInt(r.shares, x), "share %d was not cleared", i)
	}
}

// The recovery handler clears the keys it received from runTool, the key text it wrote into the
// response, and the response buffers, once the response is written. Then, and only then, it
// returns the freed heap to the OS.
func TestHandleRecovery_ClearsKeys(t *testing.T) {
	v := newDRVault(t, 2, 2, 3, 2)
	var files []formFile
	for _, p := range v.paths {
		files = append(files, formFile{field: "files", path: p})
	}
	files = append(files, formFile{field: "privateKeyFile", path: "private.pem", data: v.keyPEM})

	srv := newTestServer(t)
	r := recordAllWipes(t)
	origFree := freeOSMemory
	freed, wipedBeforeFree := 0, 0
	freeOSMemory = func() { freed++; wipedBeforeFree = len(r.bufs); origFree() }
	t.Cleanup(func() { freeOSMemory = origFree })
	rec := postForm(t, srv, "/api/recover", files, map[string]string{"vaultId": v.id})
	var res RecoveryResult
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res), rec.Body.String())
	require.True(t, res.Success, res.ErrorMessage)

	ecSK, edSK := padded(v.ecSecret), padded(v.edSecret)
	require.Equal(t, hex.EncodeToString(ecSK), res.EcdsaPrivateKey)
	require.Equal(t, hex.EncodeToString(edSK), res.EddsaPrivateKey)

	require.True(t, r.wiped(t, ecSK), "the ECDSA key was not cleared")
	require.True(t, r.wiped(t, edSK), "the EdDSA key was not cleared")
	for _, text := range []string{res.EcdsaPrivateKey, res.EddsaPrivateKey, res.TestnetWIF, res.MainnetWIF} {
		require.True(t, r.wiped(t, []byte(text)), "key text %.6s... was not cleared", text)
	}
	require.Equal(t, wif.ToBitcoinWIF(ecSK, false, true), res.MainnetWIF)
	require.True(t, r.wiped(t, rec.Body.Bytes()), "the response buffer was not cleared")
	require.True(t, r.wiped(t, v.keyPEM), "the uploaded ML-KEM key was not cleared")
	for i, x := range v.shareValues {
		require.True(t, hasInt(r.shares, x), "share %d was not cleared", i)
	}
	require.Equal(t, 1, freed, "the freed heap was not returned to the OS")
	require.Equal(t, len(r.bufs), wipedBeforeFree, "a buffer was cleared after the freed heap was returned to the OS")
}

// The response carries each key once. A result that already holds key text is refused rather
// than written with the key twice.
func TestWriteRecoveryJSON_KeysOnce(t *testing.T) {
	ecSK := padded(big.NewInt(0x1234567))
	var out bytes.Buffer
	require.NoError(t, writeRecoveryJSON(&out, RecoveryResult{Success: true, Address: "0xabc"}, newRecoveredKeys(ecSK, ecSK)))
	for _, field := range []string{`"ecdsaPrivateKey"`, `"testnetWIF"`, `"mainnetWIF"`, `"eddsaPrivateKey"`} {
		require.Equal(t, 1, strings.Count(out.String(), field), field)
	}

	for _, result := range []RecoveryResult{
		{Success: true, EcdsaPrivateKey: "aa"},
		{Success: true, TestnetWIF: "aa"},
		{Success: true, MainnetWIF: "aa"},
		{Success: true, EddsaPrivateKey: "aa"},
	} {
		out.Reset()
		require.ErrorIs(t, writeRecoveryJSON(&out, result, newRecoveredKeys(ecSK, nil)), errKeyFieldsSet)
		require.Zero(t, out.Len())
	}
}

// The HD child keys are written into the response buffer, not through encoding/json, and that
// buffer is cleared after the write.
func TestWriteRecoveryJSON_ClearsHDKeys(t *testing.T) {
	result := RecoveryResult{Success: true, HDAddresses: []HDAddressResult{{Address: "a", Path: "m/1", PrivateKey: "c0ffee", WIF: "KwDiBf"}}}
	keys := newRecoveredKeys(padded(big.NewInt(7)), nil)
	want := result
	want.EcdsaPrivateKey = string(keys.ecdsaPrivateKey)
	want.TestnetWIF = string(keys.testnetWIF)
	want.MainnetWIF = string(keys.mainnetWIF)
	var encoded bytes.Buffer
	require.NoError(t, json.NewEncoder(&encoded).Encode(want))

	r := recordAllWipes(t)
	var out bytes.Buffer
	require.NoError(t, writeRecoveryJSON(&out, result, keys))
	require.Equal(t, encoded.String(), out.String())
	require.True(t, r.wiped(t, encoded.Bytes()), "the response buffer with the HD keys was not cleared")
}
