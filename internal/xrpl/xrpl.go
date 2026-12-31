// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package xrpl

import (
	"crypto/sha256"
	"fmt"
	"math/big"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/edpub"
	"golang.org/x/crypto/ripemd160"
)

// Constants for XRPL
const (
	AccountIDPrefix  byte = 0x00
	FamilySeedPrefix byte = 0x21 // 's' in XRPL's base58 encoding
	Ed25519KeyPrefix byte = 0xED // marks a 33-byte XRPL public key as Ed25519
)

// XRPL specific base58 alphabet that starts with 'r' instead of '1'
const xrplBase58Alphabet = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"

// DeriveXRPLAddress derives the XRPL classic address of an Ed25519 public key.
//
// pubKey must be the canonical 32-byte encoding of an Ed25519 point (see edpub.Validate). Any
// other input, including a key that already carries XRPL's 0xED prefix or a secp256k1 key, is
// rejected: the address is a hash of the exact bytes, so accepting a second encoding of the same
// key would print a different address for it.
//
// The derivation follows the XRPL account ID rules:
// 1. Prepend the Ed25519 key type prefix 0xED
// 2. SHA-256 hash of the prefixed key
// 3. RIPEMD-160 hash of the result
// 4. Add prefix 0x00 (AccountID prefix)
// 5. Calculate checksum (first 4 bytes of double SHA-256)
// 6. Append checksum
// 7. Base58 encode the result using XRPL's alphabet
func DeriveXRPLAddress(pubKey []byte) (string, error) {
	if err := edpub.Validate(pubKey); err != nil {
		return "", fmt.Errorf("cannot derive an XRPL address: %w", err)
	}

	// Step 1: XRPL marks an Ed25519 key with the 0xED prefix
	formattedPubKey := append([]byte{Ed25519KeyPrefix}, pubKey...)

	// Step 2: SHA-256 hash
	sha256Hash := sha256.Sum256(formattedPubKey)

	// Step 3: RIPEMD-160 hash
	ripemd160Hasher := ripemd160.New()
	if _, err := ripemd160Hasher.Write(sha256Hash[:]); err != nil {
		return "", fmt.Errorf("failed to hash public key: %v", err)
	}
	ripemd160Hash := ripemd160Hasher.Sum(nil)

	// Step 4: Add prefix 0x00 (AccountID prefix)
	prefixedHash := append([]byte{AccountIDPrefix}, ripemd160Hash...)

	// Step 5: Calculate checksum (first 4 bytes of double SHA-256)
	firstHash := sha256.Sum256(prefixedHash)
	secondHash := sha256.Sum256(firstHash[:])
	checksum := secondHash[:4]

	// Step 6: Append checksum to prefixed hash
	addressBytes := append(prefixedHash, checksum...)

	// Step 7: Base58 encode the result using XRPL's alphabet
	address := encodeBase58WithXRPLAlphabet(addressBytes)

	return address, nil
}

// encodeBase58WithXRPLAlphabet encodes a byte slice to base58 using XRPL's alphabet
func encodeBase58WithXRPLAlphabet(b []byte) string {
	x := new(big.Int)
	x.SetBytes(b)

	// Initialize
	answer := make([]byte, 0, len(b)*136/100)
	mod := new(big.Int)

	for x.Sign() > 0 {
		// Convert to base58
		x.DivMod(x, big.NewInt(58), mod)
		answer = append(answer, xrplBase58Alphabet[mod.Int64()])
	}

	// Leading zeros
	for _, i := range b {
		if i != 0 {
			break
		}
		answer = append(answer, xrplBase58Alphabet[0])
	}

	// Reverse
	alen := len(answer)
	for i := 0; i < alen/2; i++ {
		answer[i], answer[alen-1-i] = answer[alen-1-i], answer[i]
	}

	return string(answer)
}

// ValidateXRPLAddress function removed - unused
