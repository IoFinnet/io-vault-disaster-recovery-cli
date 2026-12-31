// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package solana

import (
	"fmt"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/edpub"
	"github.com/btcsuite/btcd/btcutil/base58"
)

// Constants for Solana
const (
	SolanaAddressLength = 44 // Base58 encoded public key length
)

// DeriveSolanaAddress derives the Solana address of an Ed25519 public key: the Base58 encoding
// of its 32 bytes.
//
// pubKey must be the canonical 32-byte encoding of an Ed25519 point (see edpub.Validate). Any
// other input is rejected rather than encoded, so the address printed is always the key's own.
func DeriveSolanaAddress(pubKey []byte) (string, error) {
	if err := edpub.Validate(pubKey); err != nil {
		return "", fmt.Errorf("cannot derive a Solana address: %w", err)
	}
	return base58.Encode(pubKey), nil
}
