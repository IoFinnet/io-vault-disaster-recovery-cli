// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package eth holds the two pieces of Ethereum code the recovery tool needs: the EIP-55
// address of a secp256k1 public key, and the "wallet v3" keystore file that MetaMask and
// other wallets import.
//
// It replaces github.com/ethereum/go-ethereum, which pulled a large tree of modules into the
// build for these two functions. The output is byte-for-byte the same as go-ethereum v1.17.0
// for the same inputs and random bytes: see testdata/vectors.json and eth_test.go.
package eth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/uuid"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"
)

// AddressLength is the length of an Ethereum address in bytes.
const AddressLength = 20

// Scrypt parameters of a wallet v3 file. The Standard values are the ones the recovery tool
// writes (256 MB of memory, about a second of CPU); go-ethereum and geth use the same.
const (
	StandardScryptN = 1 << 18
	StandardScryptP = 1

	scryptR     = 8
	scryptDKLen = 32
	keystoreVer = 3
)

// Address is a 20-byte Ethereum account address.
type Address [AddressLength]byte

// keccak256 is the legacy Keccak-256 that Ethereum uses (not the NIST SHA3-256, which pads
// differently and gives other hashes).
func keccak256(data ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, d := range data {
		h.Write(d)
	}
	return h.Sum(nil)
}

// PubKeyToAddress returns the address of a secp256k1 public key: the last 20 bytes of the
// Keccak-256 hash of the 64-byte uncompressed point (X || Y, without the 0x04 prefix).
func PubKeyToAddress(pub *secp256k1.PublicKey) Address {
	var a Address
	copy(a[:], keccak256(pub.SerializeUncompressed()[1:])[12:])
	return a
}

// Hex returns the address in EIP-55 checksum form: "0x" and 40 hex digits, where a letter is
// upper case when the matching nibble of Keccak-256(lower-case hex) is 8 or more.
func (a Address) Hex() string {
	buf := make([]byte, 2+2*AddressLength)
	copy(buf, "0x")
	hex.Encode(buf[2:], a[:])
	hash := keccak256(buf[2:])
	for i := 2; i < len(buf); i++ {
		nibble := hash[(i-2)/2]
		if i%2 == 0 {
			nibble >>= 4
		} else {
			nibble &= 0x0f
		}
		if buf[i] > '9' && nibble > 7 {
			buf[i] -= 'a' - 'A'
		}
	}
	return string(buf)
}

// String returns the EIP-55 form.
func (a Address) String() string { return a.Hex() }

// ParseAddress reads "0x" followed by exactly 40 hex digits, in any case. The checksum is not
// checked: the tool only parses addresses it computed itself.
func ParseAddress(s string) (Address, error) {
	var a Address
	if len(s) != 2+2*AddressLength || (s[:2] != "0x" && s[:2] != "0X") {
		return a, fmt.Errorf("not an Ethereum address: want 0x and %d hex digits", 2*AddressLength)
	}
	if _, err := hex.Decode(a[:], []byte(s[2:])); err != nil {
		return a, fmt.Errorf("not an Ethereum address: %w", err)
	}
	return a, nil
}

// The JSON layout of a wallet v3 file. Field order matches go-ethereum's output: struct fields
// in declaration order and, for kdfparams (a map there), keys in sorted order.
type keyJSONV3 struct {
	Address string     `json:"address"`
	Crypto  cryptoJSON `json:"crypto"`
	ID      string     `json:"id"`
	Version int        `json:"version"`
}

type cryptoJSON struct {
	Cipher       string           `json:"cipher"`
	CipherText   string           `json:"ciphertext"`
	CipherParams cipherParamsJSON `json:"cipherparams"`
	KDF          string           `json:"kdf"`
	KDFParams    scryptParamsJSON `json:"kdfparams"`
	MAC          string           `json:"mac"`
}

type cipherParamsJSON struct {
	IV string `json:"iv"`
}

type scryptParamsJSON struct {
	DKLen int    `json:"dklen"`
	N     int    `json:"n"`
	P     int    `json:"p"`
	R     int    `json:"r"`
	Salt  string `json:"salt"`
}

// EncryptKey returns a wallet v3 JSON file holding the private key, encrypted with the
// password: scrypt derives 32 bytes from the password and a random 32-byte salt, the first 16
// encrypt the key with AES-128-CTR under a random IV, and the MAC is
// Keccak-256(derived[16:32] || ciphertext). The address in the file is derived from the key.
//
// The salt and IV come from crypto/rand. scryptN and scryptP are normally StandardScryptN and
// StandardScryptP.
func EncryptKey(priv *secp256k1.PrivateKey, id uuid.UUID, password string, scryptN, scryptP int) ([]byte, error) {
	return encryptKey(rand.Reader, priv, id, password, scryptN, scryptP)
}

// encryptKey is EncryptKey with the source of the salt and IV as a parameter, so tests can
// replay the random bytes of a go-ethereum vector. It reads the salt first, then the IV, as
// go-ethereum does.
func encryptKey(random io.Reader, priv *secp256k1.PrivateKey, id uuid.UUID, password string, scryptN, scryptP int) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("no private key")
	}
	addr := PubKeyToAddress(priv.PubKey())
	keyBytes := priv.Serialize() // 32 bytes, big-endian, zero-padded
	defer clear(keyBytes)

	salt := make([]byte, 32)
	if _, err := io.ReadFull(random, salt); err != nil {
		return nil, fmt.Errorf("could not read random salt: %w", err)
	}
	derived, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, scryptDKLen)
	if err != nil {
		return nil, err
	}
	defer clear(derived)

	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(random, iv); err != nil {
		return nil, fmt.Errorf("could not read random IV: %w", err)
	}
	block, err := aes.NewCipher(derived[:16])
	if err != nil {
		return nil, err
	}
	cipherText := make([]byte, len(keyBytes))
	cipher.NewCTR(block, iv).XORKeyStream(cipherText, keyBytes)

	mac := keccak256(derived[16:32], cipherText)

	return json.Marshal(keyJSONV3{
		Address: hex.EncodeToString(addr[:]),
		Crypto: cryptoJSON{
			Cipher:       "aes-128-ctr",
			CipherText:   hex.EncodeToString(cipherText),
			CipherParams: cipherParamsJSON{IV: hex.EncodeToString(iv)},
			KDF:          "scrypt",
			KDFParams: scryptParamsJSON{
				DKLen: scryptDKLen,
				N:     scryptN,
				P:     scryptP,
				R:     scryptR,
				Salt:  hex.EncodeToString(salt),
			},
			MAC: hex.EncodeToString(mac),
		},
		ID:      id.String(),
		Version: keystoreVer,
	})
}
