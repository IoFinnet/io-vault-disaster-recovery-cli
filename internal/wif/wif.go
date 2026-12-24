// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package wif

import "github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/secret"

// wipe clears secret buffers. Tests swap it to see what was cleared.
var wipe = secret.Wipe

// ToBitcoinWIF converts a private key to Bitcoin Wallet Import Format (WIF). The result is a
// string, which cannot be cleared; use ToBitcoinWIFBytes where the caller can clear the result.
func ToBitcoinWIF(privKey []byte, testNet, compressed bool) string {
	b := ToBitcoinWIFBytes(privKey, testNet, compressed)
	s := string(b)
	wipe(b)
	return s
}

// ToBitcoinWIFBytes converts a private key to Bitcoin Wallet Import Format (WIF) and returns the
// text as bytes the caller owns and should clear after use. privKey is not modified, and every
// intermediate buffer is cleared before returning.
func ToBitcoinWIFBytes(privKey []byte, testNet, compressed bool) []byte {
	// Version 0x80 (mainnet) or 0xef (testnet), then the key, then 0x01 to tell the wallet to use
	// compressed public keys.
	ver := uint8(0x80)
	if testNet {
		ver = 0xef
	}
	payload := make([]byte, 0, 1+len(privKey)+1)
	payload = append(payload, ver)
	payload = append(payload, privKey...)
	if compressed {
		payload = append(payload, 0x01)
	}
	out := b58checkencode(payload)
	wipe(payload)
	return out
}
