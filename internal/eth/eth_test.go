// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package eth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/scrypt"
)

// vectors.json was written by go-ethereum v1.17.0 (testdata/genvectors/main.go) before the tool
// stopped depending on it.
type vectorFile struct {
	Generator string `json:"generator"`
	Addresses []struct {
		PrivateKey string `json:"privateKey"`
		PublicKey  string `json:"publicKey"`
		Address    string `json:"address"`
	} `json:"addresses"`
	Keystores []struct {
		PrivateKey string `json:"privateKey"`
		Address    string `json:"address"`
		Password   string `json:"password"`
		ID         string `json:"id"`
		ScryptN    int    `json:"scryptN"`
		ScryptP    int    `json:"scryptP"`
		JSON       string `json:"json"`
	} `json:"keystores"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	require.NoError(t, err)
	var v vectorFile
	require.NoError(t, json.Unmarshal(raw, &v))
	require.Equal(t, "github.com/ethereum/go-ethereum v1.17.0", v.Generator)
	require.NotEmpty(t, v.Addresses)
	require.NotEmpty(t, v.Keystores)
	return v
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func TestAddressMatchesGoEthereum(t *testing.T) {
	for _, v := range loadVectors(t).Addresses {
		priv := secp256k1.PrivKeyFromBytes(mustHex(t, v.PrivateKey))
		pub, err := secp256k1.ParsePubKey(mustHex(t, v.PublicKey))
		require.NoError(t, err)
		require.True(t, pub.IsEqual(priv.PubKey()), "vector public key does not belong to its private key")

		addr := PubKeyToAddress(pub)
		require.Equal(t, v.Address, addr.Hex())
		require.Equal(t, v.Address, addr.String())

		parsed, err := ParseAddress(strings.ToLower(v.Address))
		require.NoError(t, err)
		require.Equal(t, addr, parsed)
	}
}

// TestAddressWellKnownKeys checks addresses that are published widely for the private keys 1,
// 2 and 3, so the result does not rest only on vectors.json.
func TestAddressWellKnownKeys(t *testing.T) {
	for scalar, want := range map[byte]string{
		1: "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
		2: "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF",
		3: "0x6813Eb9362372EEF6200f3b1dbC3f819671cBA69",
	} {
		priv := secp256k1.PrivKeyFromBytes([]byte{scalar})
		require.Equal(t, want, PubKeyToAddress(priv.PubKey()).Hex(), "private key %d", scalar)
	}
}

// TestAddressLeadingZeroCoordinates makes sure the vectors include public keys whose X or Y
// coordinate starts with a zero byte, which a variable-length encoding would get wrong.
func TestAddressLeadingZeroCoordinates(t *testing.T) {
	var zeroX, zeroY bool
	for _, v := range loadVectors(t).Addresses {
		pub := mustHex(t, v.PublicKey)
		zeroX = zeroX || pub[1] == 0
		zeroY = zeroY || pub[33] == 0
	}
	require.True(t, zeroX, "no vector has a public key with a leading zero byte in X")
	require.True(t, zeroY, "no vector has a public key with a leading zero byte in Y")
}

// Known EIP-55 examples from the EIP itself.
func TestAddressEIP55Examples(t *testing.T) {
	for _, want := range []string{
		"0x52908400098527886E0F7030069857D2E4169EE7",
		"0x8617E340B3D01FA5F11F306F4090FD50E238070D",
		"0xde709f2102306220921060314715629080e2fb77",
		"0x27b1fdb04752bbc536007a920d24acb045561c26",
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
		"0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
		"0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
	} {
		a, err := ParseAddress(want)
		require.NoError(t, err)
		require.Equal(t, want, a.Hex())
	}
}

func TestParseAddressRejectsMalformed(t *testing.T) {
	for _, s := range []string{
		"",
		"0x",
		"52908400098527886E0F7030069857D2E4169EE7",
		"0x52908400098527886E0F7030069857D2E4169EE",
		"0x52908400098527886E0F7030069857D2E4169EE700",
		"0x52908400098527886E0F7030069857D2E4169EEZ",
		"1x52908400098527886E0F7030069857D2E4169EE7",
	} {
		_, err := ParseAddress(s)
		require.Error(t, err, "%q", s)
	}
}

// replayReader returns the salt and IV of a go-ethereum vector in the order go-ethereum read
// them from crypto/rand, then fails.
func replayReader(t *testing.T, keystoreJSON string) *bytes.Reader {
	t.Helper()
	var ks keyJSONV3
	require.NoError(t, json.Unmarshal([]byte(keystoreJSON), &ks))
	salt := mustHex(t, ks.Crypto.KDFParams.Salt)
	iv := mustHex(t, ks.Crypto.CipherParams.IV)
	require.Len(t, salt, 32)
	require.Len(t, iv, aes.BlockSize)
	return bytes.NewReader(append(salt, iv...))
}

// TestKeystoreMatchesGoEthereum gives encryptKey the salt and IV that go-ethereum drew for each
// vector and checks the whole file comes out byte for byte the same.
func TestKeystoreMatchesGoEthereum(t *testing.T) {
	sawStandard := false
	for _, v := range loadVectors(t).Keystores {
		if v.ScryptN == StandardScryptN && v.ScryptP == StandardScryptP {
			sawStandard = true
			if testing.Short() {
				continue
			}
		}
		priv := secp256k1.PrivKeyFromBytes(mustHex(t, v.PrivateKey))
		require.Equal(t, v.Address, PubKeyToAddress(priv.PubKey()).Hex())
		id, err := uuid.Parse(v.ID)
		require.NoError(t, err)

		random := replayReader(t, v.JSON)
		got, err := encryptKey(random, priv, id, v.Password, v.ScryptN, v.ScryptP)
		require.NoError(t, err)
		require.Equal(t, v.JSON, string(got))
		require.Zero(t, random.Len(), "encryptKey must read exactly the salt and the IV")
	}
	require.True(t, sawStandard, "the vectors must cover the parameters the tool uses")
}

// decryptForTest opens a wallet v3 file the way a wallet does, independently of encryptKey.
func decryptForTest(t *testing.T, file []byte, password string) []byte {
	t.Helper()
	var ks keyJSONV3
	require.NoError(t, json.Unmarshal(file, &ks))
	require.Equal(t, 3, ks.Version)
	require.Equal(t, "aes-128-ctr", ks.Crypto.Cipher)
	require.Equal(t, "scrypt", ks.Crypto.KDF)
	p := ks.Crypto.KDFParams
	derived, err := scrypt.Key([]byte(password), mustHex(t, p.Salt), p.N, p.R, p.P, p.DKLen)
	require.NoError(t, err)
	ct := mustHex(t, ks.Crypto.CipherText)
	require.Equal(t, ks.Crypto.MAC, hex.EncodeToString(keccak256(derived[16:32], ct)), "MAC mismatch")
	block, err := aes.NewCipher(derived[:16])
	require.NoError(t, err)
	out := make([]byte, len(ct))
	cipher.NewCTR(block, mustHex(t, ks.Crypto.CipherParams.IV)).XORKeyStream(out, ct)
	return out
}

func TestKeystoreVectorsDecrypt(t *testing.T) {
	for _, v := range loadVectors(t).Keystores {
		if v.ScryptN == StandardScryptN && testing.Short() {
			continue
		}
		require.Equal(t, v.PrivateKey, hex.EncodeToString(decryptForTest(t, []byte(v.JSON), v.Password)))
	}
}

// TestEncryptKeyRandom checks the exported function: fresh salt and IV, and a file that opens.
func TestEncryptKeyRandom(t *testing.T) {
	priv := secp256k1.PrivKeyFromBytes(mustHex(t, "0000000000000000000000000000000000000000000000000000000000000001"))
	addr := PubKeyToAddress(priv.PubKey())
	id := uuid.MustParse("00000000-0000-4000-8000-000000000000")
	const n, p = 1 << 12, 6

	a, err := EncryptKey(priv, id, "pw", n, p)
	require.NoError(t, err)
	b, err := EncryptKey(priv, id, "pw", n, p)
	require.NoError(t, err)
	require.NotEqual(t, a, b, "salt and IV must be random")

	require.Equal(t, priv.Serialize(), decryptForTest(t, a, "pw"))
	var ks keyJSONV3
	require.NoError(t, json.Unmarshal(a, &ks))
	require.Equal(t, hex.EncodeToString(addr[:]), ks.Address)
	require.Equal(t, id.String(), ks.ID)
}

func TestEncryptKeyErrors(t *testing.T) {
	id := uuid.Nil
	_, err := EncryptKey(nil, id, "pw", 1<<12, 6)
	require.Error(t, err)

	priv := secp256k1.PrivKeyFromBytes([]byte{1})
	_, err = encryptKey(bytes.NewReader(make([]byte, 31)), priv, id, "pw", 1<<12, 6)
	require.ErrorContains(t, err, "salt")
	_, err = encryptKey(bytes.NewReader(make([]byte, 40)), priv, id, "pw", 1<<12, 6)
	require.ErrorContains(t, err, "IV")
	_, err = encryptKey(bytes.NewReader(make([]byte, 48)), priv, id, "pw", 3, 6) // N not a power of 2
	require.Error(t, err)
}
