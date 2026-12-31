// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// jsonShape lists the keys of every JSON object in raw, in document order, each with the keys of
// the objects it sits in. Two files with the same shape have the same fields in the same order.
func jsonShape(t *testing.T, raw []byte) []string {
	t.Helper()
	var shape []string
	dec := json.NewDecoder(bytes.NewReader(raw))
	var value func(prefix string)
	value = func(prefix string) {
		tok, err := dec.Token()
		require.NoError(t, err)
		switch tok {
		case json.Delim('{'):
			for dec.More() {
				key, err := dec.Token()
				require.NoError(t, err)
				shape = append(shape, prefix+key.(string))
				value(prefix + key.(string) + ".")
			}
			_, err = dec.Token()
			require.NoError(t, err)
		case json.Delim('['):
			for dec.More() {
				value(prefix)
			}
			_, err = dec.Token()
			require.NoError(t, err)
		}
	}
	value("")
	return shape
}

// jsonShape follows nested objects and keeps the order of the keys.
func TestJSONShape(t *testing.T) {
	require.Equal(t, []string{"b", "b.y", "b.x", "a", "c"}, jsonShape(t, []byte(`{"b":{"y":1,"x":[2]},"a":"s","c":[{}]}`)))
}

// The exported wallet v3 file decrypts with go-ethereum's keystore to the recovered key and the
// printed address, uses the standard scrypt cost and a version 4 id, and has the fields, in the
// order, that keystore.EncryptKey writes. This is the one test here that pays the full scrypt cost.
func TestRunTool_ExportDecryptsToRecoveredKey(t *testing.T) {
	v := newDRVault(t, 2, 3, 2)
	walletPath := filepath.Join(t.TempDir(), "wallet.json")

	address, _, _, _, exported, err := runToolFiles(v.files, v.id, 0, false, "", 0, walletPath, "password", [][]byte{v.keyPEM})
	require.NoError(t, err)
	require.NotNil(t, exported)
	raw, err := os.ReadFile(walletPath)
	require.NoError(t, err)

	key, err := keystore.DecryptKey(raw, "password")
	require.NoError(t, err)
	require.Equal(t, leftPadTo32Bytes(v.ecSecret), ethcrypto.FromECDSA(key.PrivateKey))
	require.Equal(t, common.HexToAddress(address), key.Address)

	var file map[string]any
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, hex.EncodeToString(key.Address[:]), file["address"], "address is lowercase hex without 0x")
	require.Equal(t, key.Id.String(), file["id"])
	require.EqualValues(t, 3, file["version"])
	id, err := uuid.Parse(file["id"].(string))
	require.NoError(t, err)
	require.Equal(t, uuid.Version(4), id.Version())
	kdf := file["crypto"].(map[string]any)["kdfparams"].(map[string]any)
	require.EqualValues(t, keystore.StandardScryptN, kdf["n"])
	require.EqualValues(t, keystore.StandardScryptP, kdf["p"])

	// The file go-ethereum itself writes for the same key, address and id. The scrypt cost does not
	// change the fields, so the light cost keeps this cheap.
	ref, err := keystore.EncryptKey(&keystore.Key{Id: key.Id, Address: key.Address, PrivateKey: key.PrivateKey},
		"password", keystore.LightScryptN, keystore.LightScryptP)
	require.NoError(t, err)
	require.Equal(t, jsonShape(t, ref), jsonShape(t, raw))
}

// encryptWalletV3 rejects a key that is not 32 bytes rather than write a file that decrypts to a
// different key.
func TestEncryptWalletV3_RejectsShortKey(t *testing.T) {
	_, err := encryptWalletV3(make([]byte, 31), common.Address{}, uuid.New(), "password")
	require.ErrorContains(t, err, "invalid ECDSA key length 31")
}
