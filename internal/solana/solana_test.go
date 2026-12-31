// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package solana

import (
	"encoding/hex"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/edpub"
	"github.com/stretchr/testify/require"
)

func TestDeriveSolanaAddress(t *testing.T) {
	// The Ed25519 base point; its Solana address is its 32 bytes in Base58 (checked with a
	// separate Base58 implementation).
	pub, err := hex.DecodeString("5866666666666666666666666666666666666666666666666666666666666666")
	require.NoError(t, err)

	addr, err := DeriveSolanaAddress(pub)
	require.NoError(t, err)
	require.Equal(t, "6x5SYnLroiN7WYq8NQYU9KHcH4YjpBbwpUfVu3EB7ieH", addr)
}

// Only the 32-byte key itself has an address; any other encoding is an error, never an address.
func TestDeriveSolanaAddress_RejectsOtherEncodings(t *testing.T) {
	pub, err := hex.DecodeString("5866666666666666666666666666666666666666666666666666666666666666")
	require.NoError(t, err)
	identity := make([]byte, 32)
	identity[0] = 1

	for name, tc := range map[string]struct {
		pub  []byte
		want error
	}{
		"empty":            {nil, edpub.ErrLength},
		"XRPL 0xED prefix": {append([]byte{0xED}, pub...), edpub.ErrLength},
		"truncated":        {pub[:31], edpub.ErrLength},
		"identity":         {identity, edpub.ErrSmallOrder},
	} {
		t.Run(name, func(t *testing.T) {
			addr, err := DeriveSolanaAddress(tc.pub)
			require.ErrorIs(t, err, tc.want)
			require.Empty(t, addr)
		})
	}
}
