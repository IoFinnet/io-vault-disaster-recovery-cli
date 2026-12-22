// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"
)

// TestTool_WalletV3Export recovers a test vault with -password set and opens the wallet v3 file
// it writes the way a wallet does, without the code that wrote it.
func TestTool_WalletV3Export(t *testing.T) {
	files := []ui.VaultsDataFile{
		{File: "./test-files/new_bvn.json", Mnemonics: mmNewBvn},
		{File: "./test-files/new_x2q.json", Mnemonics: mmNewX2q},
		{File: "./test-files/new_u44.json", Mnemonics: mmNewU44},
	}
	out := filepath.Join(t.TempDir(), "wallet.json")
	const password = "test password"

	address, ecSK, _, _, exported, err := runToolFiles(files, "yz5x2a7zhwwt7r0lv4gklqns", 0, false, "", 0, out, password, nil)
	require.NoError(t, err)
	require.NotNil(t, exported)
	require.Equal(t, out, *exported)
	require.Equal(t, "0x620Ac72121234f1b313BD4e8b78C81323502679A", address)

	info, err := os.Stat(out)
	require.NoError(t, err)
	if os.PathSeparator == '/' {
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
	raw, err := os.ReadFile(out)
	require.NoError(t, err)

	var ks struct {
		Address string `json:"address"`
		Crypto  struct {
			Cipher       string `json:"cipher"`
			CipherText   string `json:"ciphertext"`
			CipherParams struct {
				IV string `json:"iv"`
			} `json:"cipherparams"`
			KDF       string `json:"kdf"`
			KDFParams struct {
				DKLen int    `json:"dklen"`
				N     int    `json:"n"`
				P     int    `json:"p"`
				R     int    `json:"r"`
				Salt  string `json:"salt"`
			} `json:"kdfparams"`
			MAC string `json:"mac"`
		} `json:"crypto"`
		ID      string `json:"id"`
		Version int    `json:"version"`
	}
	require.NoError(t, json.Unmarshal(raw, &ks))
	require.Equal(t, 3, ks.Version)
	require.Equal(t, strings.ToLower(strings.TrimPrefix(address, "0x")), ks.Address)
	require.Equal(t, "aes-128-ctr", ks.Crypto.Cipher)
	require.Equal(t, "scrypt", ks.Crypto.KDF)
	p := ks.Crypto.KDFParams
	require.Equal(t, []int{32, 1 << 18, 1, 8}, []int{p.DKLen, p.N, p.P, p.R})
	require.Len(t, ks.ID, 36)

	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		require.NoError(t, err)
		return b
	}
	derived, err := scrypt.Key([]byte(password), unhex(p.Salt), p.N, p.R, p.P, p.DKLen)
	require.NoError(t, err)
	ct := unhex(ks.Crypto.CipherText)
	mac := sha3.NewLegacyKeccak256()
	mac.Write(derived[16:32])
	mac.Write(ct)
	require.Equal(t, ks.Crypto.MAC, hex.EncodeToString(mac.Sum(nil)))

	block, err := aes.NewCipher(derived[:16])
	require.NoError(t, err)
	key := make([]byte, len(ct))
	cipher.NewCTR(block, unhex(ks.Crypto.CipherParams.IV)).XORKeyStream(key, ct)
	require.Equal(t, hex.EncodeToString(ecSK), hex.EncodeToString(key))
}
