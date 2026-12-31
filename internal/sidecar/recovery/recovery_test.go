// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recovery

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/protocol"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/vsbundletest"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/wif"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Fixture phrases from tool_test.go. The fixtures are public test data.
const (
	mmNewBvn = "domain damp hill depth label eye erode dutch impulse betray floor donate bonus hover bitter ring unfold poet identify capital combine question profit april"
	mmNewX2q = "found midnight praise exhibit weather neutral inmate strong grass famous blind pet frozen shock avocado ring fringe planet opera license stand coil beauty capable"
	mmNewU44 = "aerobic foam smooth immune card tragic window myth planet notice piece agree add target tortoise weather kite track spot dish dignity twice gadget spell"

	vaultLqns    = "yz5x2a7zhwwt7r0lv4gklqns"
	lqnsAddress  = "0x620Ac72121234f1b313BD4e8b78C81323502679A"
	lqnsECDSAHex = "4cc05b1d3216da8ef91729744159019b25ea1ed5932e387199f1de6ff6667ac2"
	lqnsEdDSAHex = "0e6f0e12d72483d32255000d01242fa4e179b9bbfa060de26cfb9c84e1d02d9e"
)

var phrases = map[string]string{"new_bvn.json": mmNewBvn, "new_x2q.json": mmNewX2q, "new_u44.json": mmNewU44}

func testFile(t *testing.T, name string) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	path, err := filepath.Abs(filepath.Join(filepath.Dir(file), "..", "..", "..", "test-files", name))
	require.NoError(t, err)
	return path
}

func opCode(t *testing.T, err error) string {
	t.Helper()
	var perr *protocol.Error
	require.True(t, errors.As(err, &perr), "want a protocol error, got %v", err)
	return perr.Code
}

// addJSONFixtures adds the three mobile fixtures, with their phrases.
func addJSONFixtures(t *testing.T, b *Backend) []protocol.Input {
	t.Helper()
	ctx := context.Background()
	ins, _, err := b.AddInputs(ctx, []string{
		testFile(t, "new_bvn.json"), testFile(t, "new_x2q.json"), testFile(t, "new_u44.json"),
	})
	require.NoError(t, err)
	require.Len(t, ins, 3)
	for _, in := range ins {
		assert.True(t, in.NeedsMnemonic)
		require.NoError(t, b.SetMnemonic(ctx, in.ID, []byte(phrases[in.Name])))
	}
	return ins
}

func TestRecoverFromJSONBackups(t *testing.T) {
	ctx := context.Background()
	b := New()
	t.Cleanup(b.Reset)
	addJSONFixtures(t, b)

	vaults, _, err := b.Verify(ctx)
	require.NoError(t, err)
	assert.Len(t, vaults, 14)

	rec, _, err := b.Recover(ctx, protocol.RecoverArgs{Vault: vaultLqns})
	require.NoError(t, err)
	assert.Equal(t, vaultLqns, rec.Vault)
	assert.Equal(t, lqnsAddress, rec.ECDSA.EthereumAddress)
	assert.Regexp(t, `^0[23][0-9a-f]{64}$`, rec.ECDSA.PublicKey)
	require.NotNil(t, rec.EdDSA)
	assert.Regexp(t, `^[0-9a-f]{64}$`, rec.EdDSA.PublicKey)
	assert.Regexp(t, `^r[1-9A-HJ-NP-Za-km-z]{24,34}$`, rec.EdDSA.XRPLAddress)
	assert.Regexp(t, `^[1-9A-HJ-NP-Za-km-z]{32,44}$`, rec.EdDSA.SolanaAddress)

	secret, err := rec.ECDSA.Key.Reveal(protocol.FormatHex)
	require.NoError(t, err)
	assert.Equal(t, lqnsECDSAHex, string(secret))
	secret, err = rec.EdDSA.Key.Reveal(protocol.FormatHex)
	require.NoError(t, err)
	assert.Equal(t, lqnsEdDSAHex, string(secret))

	wif, err := rec.ECDSA.Key.Reveal(protocol.FormatWIFMainnet)
	require.NoError(t, err)
	assert.Regexp(t, `^[KL][1-9A-HJ-NP-Za-km-z]{51}$`, string(wif))
	_, err = rec.EdDSA.Key.Reveal(protocol.FormatWIFMainnet)
	assert.Equal(t, protocol.CodeInternal, opCode(t, err))

	rec.ECDSA.Key.Destroy()
	rec.EdDSA.Key.Destroy()
}

func TestExportKeystore(t *testing.T) {
	ctx := context.Background()
	b := New()
	t.Cleanup(b.Reset)
	addJSONFixtures(t, b)
	rec, _, err := b.Recover(ctx, protocol.RecoverArgs{Vault: vaultLqns})
	require.NoError(t, err)
	t.Cleanup(rec.ECDSA.Key.Destroy)

	path := filepath.Join(t.TempDir(), "wallet.json")
	require.NoError(t, rec.ECDSA.Key.Export(ctx, protocol.FormatKeystoreV3, path, []byte("test password")))

	info, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	key, err := keystore.DecryptKey(raw, "test password")
	require.NoError(t, err)
	want, err := hex.DecodeString(lqnsECDSAHex)
	require.NoError(t, err)
	assert.Equal(t, want, key.PrivateKey.D.FillBytes(make([]byte, 32)))
	assert.Equal(t, lqnsAddress, key.Address.Hex())

	err = rec.ECDSA.Key.Export(ctx, protocol.FormatKeystoreV3, path, []byte("test password"))
	assert.Equal(t, protocol.CodeExportExists, opCode(t, err))
	err = rec.EdDSA.Key.Export(ctx, protocol.FormatKeystoreV3, filepath.Join(t.TempDir(), "ed.json"), []byte("x"))
	assert.Equal(t, protocol.CodeExportFailed, opCode(t, err))
}

func TestPlainZipListsEachFile(t *testing.T) {
	ctx := context.Background()
	b := New()
	ins, _, err := b.AddInputs(ctx, []string{testFile(t, "test_vault_files.zip")})
	require.NoError(t, err)
	require.Len(t, ins, 3)
	for _, in := range ins {
		assert.Equal(t, "test_vault_files.zip", in.Source)
		assert.Equal(t, protocol.KindLegacy, in.Kind)
		require.NoError(t, b.SetMnemonic(ctx, in.ID, []byte(phrases[in.Name])))
	}
	require.Len(t, b.tempDirs, 1)
	dir := b.tempDirs[0]

	rec, _, err := b.Recover(ctx, protocol.RecoverArgs{Vault: vaultLqns})
	require.NoError(t, err)
	assert.Equal(t, lqnsAddress, rec.ECDSA.EthereumAddress)
	rec.ECDSA.Key.Destroy()
	rec.EdDSA.Key.Destroy()

	b.Reset()
	_, err = os.Stat(dir)
	assert.True(t, os.IsNotExist(err), "Reset removes the extracted files")
}

func TestPhraseErrors(t *testing.T) {
	ctx := context.Background()
	b := New()
	t.Cleanup(b.Reset)
	ins, _, err := b.AddInputs(ctx, []string{testFile(t, "new_bvn.json"), testFile(t, "new_x2q.json")})
	require.NoError(t, err)

	err = b.SetMnemonic(ctx, ins[0].ID, []byte("not a recovery phrase"))
	assert.Equal(t, protocol.CodeInvalidMnemonic, opCode(t, err))
	err = b.SetMnemonic(ctx, "00000000000000000000000000000000", []byte(mmNewBvn))
	assert.Equal(t, protocol.CodeUnknownInput, opCode(t, err))

	require.NoError(t, b.SetMnemonic(ctx, ins[0].ID, []byte(mmNewBvn)))
	_, _, err = b.Verify(ctx)
	assert.Equal(t, protocol.CodeMnemonicRequired, opCode(t, err), "new_x2q.json has no phrase yet")

	// A valid phrase from another backup: whitespace is normalised, decryption fails.
	require.NoError(t, b.SetMnemonic(ctx, ins[1].ID, []byte("  "+mmNewU44+"\n")))
	_, _, err = b.Verify(ctx)
	assert.Equal(t, protocol.CodeWrongMnemonic, opCode(t, err))
	assert.Contains(t, err.Error(), "new_x2q.json")

	require.NoError(t, b.SetMnemonic(ctx, ins[1].ID, []byte(mmNewX2q)))
	_, _, err = b.Verify(ctx)
	require.NoError(t, err)
}

func TestRecoverErrors(t *testing.T) {
	ctx := context.Background()
	b := New()
	t.Cleanup(b.Reset)

	_, _, err := b.Verify(ctx)
	assert.Equal(t, protocol.CodeNoInputs, opCode(t, err))

	addJSONFixtures(t, b)
	_, _, err = b.Recover(ctx, protocol.RecoverArgs{Vault: "no-such-vault"})
	assert.Equal(t, protocol.CodeUnknownVault, opCode(t, err))
	_, _, err = b.Recover(ctx, protocol.RecoverArgs{Vault: vaultLqns, Threshold: 4})
	assert.Equal(t, protocol.CodeNotEnoughShares, opCode(t, err))
}

func TestInputErrors(t *testing.T) {
	ctx := context.Background()
	b := New()
	t.Cleanup(b.Reset)
	dir := t.TempDir()

	_, _, err := b.AddInputs(ctx, []string{dir})
	assert.Equal(t, protocol.CodeBadPath, opCode(t, err))
	_, _, err = b.AddInputs(ctx, []string{filepath.Join(dir, "missing.json")})
	assert.Equal(t, protocol.CodeBadPath, opCode(t, err))

	notes := filepath.Join(dir, "notes.txt")
	require.NoError(t, os.WriteFile(notes, []byte("hello"), 0o600))
	_, _, err = b.AddInputs(ctx, []string{notes})
	assert.Equal(t, protocol.CodeUnsupportedInput, opCode(t, err))

	notBackup := filepath.Join(dir, "other.json")
	require.NoError(t, os.WriteFile(notBackup, []byte(`{"hello": "world"}`), 0o600))
	_, _, err = b.AddInputs(ctx, []string{notBackup})
	assert.Equal(t, protocol.CodeUnsupportedInput, opCode(t, err))

	// One bad file refuses the whole request.
	_, _, err = b.AddInputs(ctx, []string{testFile(t, "new_bvn.json"), notes})
	require.Error(t, err)
	assert.Empty(t, b.inputs)
}

func TestBundles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	scenario := vsbundletest.NewScenario(t, 1)
	zips := scenario.WriteZips(t, dir)

	b := New()
	t.Cleanup(b.Reset)
	ins, _, err := b.AddInputs(ctx, zips)
	require.NoError(t, err)
	require.Len(t, ins, 2)
	for _, in := range ins {
		assert.Equal(t, protocol.KindBundle, in.Kind)
		assert.False(t, in.NeedsMnemonic)
		err := b.SetMnemonic(ctx, in.ID, []byte(mmNewBvn))
		assert.Equal(t, protocol.CodeMnemonicNotNeeded, opCode(t, err))
	}

	_, _, err = b.Verify(ctx)
	assert.Equal(t, protocol.CodeKeyRequired, opCode(t, err))

	bad := filepath.Join(dir, "bad.pem")
	require.NoError(t, os.WriteFile(bad, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600))
	_, err = b.AddKeyFile(ctx, bad)
	assert.Equal(t, protocol.CodeBadKeyFile, opCode(t, err))

	// Another valid key decrypts nothing.
	_, otherPEM := vsbundletest.NewKey(t)
	other := filepath.Join(dir, "other.pem")
	require.NoError(t, os.WriteFile(other, otherPEM, 0o600))
	_, err = b.AddKeyFile(ctx, other)
	require.NoError(t, err)
	_, _, err = b.Verify(ctx)
	assert.Equal(t, protocol.CodeWrongKey, opCode(t, err))

	good := filepath.Join(dir, "vs.pem")
	require.NoError(t, os.WriteFile(good, scenario.KeyPEM, 0o600))
	_, err = b.AddKeyFile(ctx, good)
	require.NoError(t, err)

	vaults, _, err := b.Verify(ctx)
	require.NoError(t, err)
	require.Len(t, vaults, 1)
	assert.Equal(t, scenario.VaultID, vaults[0].ID)
	assert.Equal(t, 2, vaults[0].Threshold)
	assert.Equal(t, []string{"secp256k1"}, vaults[0].Curves)

	rec, _, err := b.Recover(ctx, protocol.RecoverArgs{Vault: scenario.VaultID})
	require.NoError(t, err)
	t.Cleanup(rec.ECDSA.Key.Destroy)
	assert.Nil(t, rec.EdDSA)
	want := secp256k1.NewPublicKey(fieldVal(scenario.Current.Pub.X().Bytes()), fieldVal(scenario.Current.Pub.Y().Bytes()))
	assert.Equal(t, hex.EncodeToString(want.SerializeCompressed()), rec.ECDSA.PublicKey)
}

func fieldVal(b []byte) *secp256k1.FieldVal {
	var f secp256k1.FieldVal
	f.SetByteSlice(b)
	return &f
}

func TestWIFMatchesTheToolsEncoding(t *testing.T) {
	keys := [][]byte{
		mustHex(t, lqnsECDSAHex),
		mustHex(t, "0000000000000000000000000000000000000000000000000000000000000001"),
		mustHex(t, "00000000000000ff00000000000000000000000000000000000000000000abcd"),
		mustHex(t, "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"),
	}
	for _, sk := range keys {
		k := &ecdsaKey{sk: append([]byte(nil), sk...)}
		main, err := k.Reveal(protocol.FormatWIFMainnet)
		require.NoError(t, err)
		test, err := k.Reveal(protocol.FormatWIFTestnet)
		require.NoError(t, err)
		assert.Equal(t, wif.ToBitcoinWIF(append([]byte(nil), sk...), false, true), string(main))
		assert.Equal(t, wif.ToBitcoinWIF(append([]byte(nil), sk...), true, true), string(test))
		assert.Equal(t, sk, k.sk, "Reveal leaves the key as it was")
	}
	assert.Equal(t, "11", string(base58([]byte{0, 0})))
	assert.Equal(t, "", string(base58(nil)))
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// writeDRShares writes each share of round as a loose .dr file encrypted to the scenario key.
func writeDRShares(t *testing.T, dir string, s *vsbundletest.Scenario, round vsbundletest.ECDSARound) []string {
	t.Helper()
	var paths []string
	for i := range round.Shares {
		f := round.ShareFile(t, s.Key.EncapsulationKey(), i, s.VaultID, "signer", vsbundletest.CurrentRequestID, "")
		path := filepath.Join(dir, filepath.Base(filepath.Dir(f.Path))+"-"+string(rune('a'+i))+".dr")
		require.NoError(t, os.WriteFile(path, f.Data, 0o600))
		paths = append(paths, path)
	}
	return paths
}

func TestKeyMismatch(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := vsbundletest.NewScenario(t, 1)
	// The shares say their vault key is another round's: the reconstructed key cannot match.
	round := vsbundletest.NewECDSARound(t, 2, 2)
	round.Pub = vsbundletest.NewECDSARound(t, 2, 2).Pub

	b := New()
	t.Cleanup(b.Reset)
	_, _, err := b.AddInputs(ctx, writeDRShares(t, dir, s, round))
	require.NoError(t, err)
	keyPath := filepath.Join(dir, "vs.pem")
	require.NoError(t, os.WriteFile(keyPath, s.KeyPEM, 0o600))
	_, err = b.AddKeyFile(ctx, keyPath)
	require.NoError(t, err)

	_, _, err = b.Verify(ctx)
	require.NoError(t, err)
	_, _, err = b.Recover(ctx, protocol.RecoverArgs{Vault: s.VaultID})
	assert.Equal(t, protocol.CodeKeyMismatch, opCode(t, err))
}

func TestDamagedDRFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := vsbundletest.NewScenario(t, 1)
	paths := writeDRShares(t, dir, s, s.Current)
	// Truncate one file's payload: not a wrong key, a damaged file.
	raw, err := os.ReadFile(paths[0])
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(paths[0], raw[:len(raw)/2], 0o600))

	b := New()
	t.Cleanup(b.Reset)
	_, _, err = b.AddInputs(ctx, paths)
	require.NoError(t, err)
	keyPath := filepath.Join(dir, "vs.pem")
	require.NoError(t, os.WriteFile(keyPath, s.KeyPEM, 0o600))
	_, err = b.AddKeyFile(ctx, keyPath)
	require.NoError(t, err)

	_, _, err = b.Verify(ctx)
	assert.Equal(t, protocol.CodeUnsupportedInput, opCode(t, err))
}

func TestSharesAreWipedAfterUse(t *testing.T) {
	b := New()
	t.Cleanup(b.Reset)
	addJSONFixtures(t, b)
	res, _, err := b.prepare(b.inputs, recoverypipeline.Options{})
	require.NoError(t, err)
	wipeShares(res)
	for _, shares := range res.SharesECDSA {
		for _, s := range shares {
			assert.Zero(t, s.Xi.Sign())
			for _, w := range s.Xi.Bits()[:cap(s.Xi.Bits())] {
				assert.Zero(t, w)
			}
		}
	}
}

// cancelAfter is a context whose Err turns to Canceled after n calls, to cancel a request at a
// known point between inputs.
type cancelAfter struct {
	context.Context
	n int
}

func (c *cancelAfter) Err() error {
	if c.n <= 0 {
		return context.Canceled
	}
	c.n--
	return nil
}

func TestVerifyStopsBetweenInputsWhenCancelled(t *testing.T) {
	b := New()
	t.Cleanup(b.Reset)
	addJSONFixtures(t, b)
	// Two inputs decode, then the cancel arrives: the third and the combined pass never start.
	_, _, err := b.Verify(&cancelAfter{Context: context.Background(), n: 2})
	assert.ErrorIs(t, err, context.Canceled)

	_, _, err = b.Verify(context.Background())
	require.NoError(t, err, "a cancelled verify leaves the session as it was")
}

func TestMobileVaultWithoutThresholdNeedsOne(t *testing.T) {
	const vault = "mobile-v4-vault"
	res := &recoverypipeline.Result{
		Vaults:              recoverypipeline.ClearVaultMap{vault: {Name: "v4", Quroum: 2}},
		SharesECDSA:         recoverypipeline.VaultAllSharesECDSA{vault: {&ecdsa_keygen.LocalPartySaveData{}}},
		MobileVaults:        map[string]bool{vault: true},
		MobileFileThreshold: map[string]bool{vault: false},
	}
	// The 2 above came from a .dr file for the same vault; a v4 mobile vault never borrows it.
	_, err := reconstruct(res, vault, 0)
	assert.Equal(t, protocol.CodeThresholdRequired, opCode(t, err))
	assert.Contains(t, err.Error(), "enter the vault's threshold")

	res.Vaults[vault].Quroum = 0
	res.MobileVaults[vault] = false
	_, err = reconstruct(res, vault, 0)
	assert.Equal(t, protocol.CodeThresholdRequired, opCode(t, err))
	assert.Contains(t, err.Error(), "has no threshold")
}

// One share of a two-share .dr round, with no request id given: the pipeline's reshare selection
// fails before reconstruction, and the answer is not_enough_shares, not internal.
func TestIncompleteDRRound(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s := vsbundletest.NewScenario(t, 1)
	paths := writeDRShares(t, dir, s, s.Current)

	b := New()
	t.Cleanup(b.Reset)
	_, _, err := b.AddInputs(ctx, paths[:1])
	require.NoError(t, err)
	keyPath := filepath.Join(dir, "vs.pem")
	require.NoError(t, os.WriteFile(keyPath, s.KeyPEM, 0o600))
	_, err = b.AddKeyFile(ctx, keyPath)
	require.NoError(t, err)

	_, _, err = b.Recover(ctx, protocol.RecoverArgs{Vault: s.VaultID})
	assert.Equal(t, protocol.CodeNotEnoughShares, opCode(t, err))
}
