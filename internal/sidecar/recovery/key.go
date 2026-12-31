// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/protocol"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/google/uuid"
)

// ecdsaKey is a reconstructed secp256k1 key, 32 bytes big-endian.
type ecdsaKey struct{ sk []byte }

func (k *ecdsaKey) Reveal(format string) ([]byte, error) {
	switch format {
	case protocol.FormatHex:
		return hexBytes(k.sk), nil
	case protocol.FormatWIFMainnet:
		return wifBytes(k.sk, 0x80), nil
	case protocol.FormatWIFTestnet:
		return wifBytes(k.sk, 0xef), nil
	}
	return nil, protocol.OpError(protocol.CodeInternal, "format %s does not apply to the ECDSA key", format)
}

// Export writes an Ethereum wallet v3 keystore to a new file readable only by the user.
//
// The keystore library takes the password as a string, which cannot be overwritten.
func (k *ecdsaKey) Export(ctx context.Context, format, path string, password []byte) error {
	name := filepath.Base(path)
	if format != protocol.FormatKeystoreV3 {
		return protocol.OpError(protocol.CodeExportFailed, "format %s is not supported", format)
	}
	if err := checkLocal(path); err != nil {
		return err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return err
	}
	var scalar secp256k1.ModNScalar
	scalar.SetByteSlice(k.sk)
	priv := secp256k1.NewPrivateKey(&scalar)
	defer priv.Zero()
	scalar.Zero()
	ecdsaPriv := priv.ToECDSA()
	defer wipeInt(ecdsaPriv.D)

	keyJSON, err := keystore.EncryptKey(&keystore.Key{
		Id:         id,
		Address:    ethcrypto.PubkeyToAddress(ecdsaPriv.PublicKey),
		PrivateKey: ecdsaPriv,
	}, string(password), keystore.StandardScryptN, keystore.StandardScryptP)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := fileutils.WriteToNewFile(path, keyJSON, fileutils.PermissionOwnerRW); err != nil {
		if errors.Is(err, fileutils.ErrExists) {
			return protocol.OpError(protocol.CodeExportExists, "%s already exists, and the app never replaces a file: pick a new name", name)
		}
		return protocol.OpError(protocol.CodeExportFailed, "cannot write %s", name)
	}
	return nil
}

func (k *ecdsaKey) Destroy() { clear(k.sk) }

// eddsaKey is a reconstructed Ed25519 scalar, 32 bytes big-endian.
type eddsaKey struct{ sk []byte }

func (k *eddsaKey) Reveal(format string) ([]byte, error) {
	if format == protocol.FormatHex {
		return hexBytes(k.sk), nil
	}
	return nil, protocol.OpError(protocol.CodeInternal, "format %s does not apply to the EdDSA key", format)
}

func (k *eddsaKey) Export(context.Context, string, string, []byte) error {
	return protocol.OpError(protocol.CodeExportFailed, "only the ECDSA key can be exported as a keystore file")
}

func (k *eddsaKey) Destroy() { clear(k.sk) }

// hexBytes encodes b as lowercase hex into a new slice, which the session overwrites after use.
func hexBytes(b []byte) []byte {
	out := make([]byte, hex.EncodedLen(len(b)))
	hex.Encode(out, b)
	return out
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// wifBytes is the Wallet Import Format of a 32-byte key for compressed public keys, as
// wif.ToBitcoinWIF writes it, built in byte slices that are overwritten here or by the session
// (wif.ToBitcoinWIF goes through big.Int and returns a string, neither of which can be cleared).
// version is 0x80 for mainnet and 0xef for testnet.
func wifBytes(sk []byte, version byte) []byte {
	payload := make([]byte, 0, 1+len(sk)+1+4)
	payload = append(payload, version)
	payload = append(payload, sk...)
	payload = append(payload, 0x01) // compressed public key
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	payload = append(payload, second[:4]...)
	clear(first[:])
	out := base58(payload)
	clear(payload)
	return out
}

// base58 encodes b with the Bitcoin alphabet, keeping leading zero bytes as '1'.
func base58(b []byte) []byte {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	// Each byte adds log(256)/log(58) < 1.37 digits.
	digits := make([]byte, len(b)*137/100+1)
	n := 0
	for _, v := range b[zeros:] {
		carry := int(v)
		for i := 0; i < n; i++ {
			carry += int(digits[i]) << 8
			digits[i] = byte(carry % 58)
			carry /= 58
		}
		for carry > 0 {
			digits[n] = byte(carry % 58)
			n++
			carry /= 58
		}
	}
	out := make([]byte, zeros+n)
	for i := 0; i < zeros; i++ {
		out[i] = '1'
	}
	for i := 0; i < n; i++ {
		out[zeros+i] = base58Alphabet[digits[n-1-i]]
	}
	clear(digits)
	return out
}
