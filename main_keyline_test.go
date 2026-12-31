// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/wif"
	"github.com/stretchr/testify/require"
)

// printKeyLine prints exactly what the string-based output printed, and clears the key text it
// was given.
func TestPrintKeyLine_SameOutputAndClearsKey(t *testing.T) {
	sk, err := hex.DecodeString("4cc05b1d3216da8ef91729744159019b25ea1ed5932e387199f1de6ff6667ac2")
	require.NoError(t, err)

	for _, tc := range []struct {
		label string
		text  []byte
		want  string
	}{
		{"Recovered ECDSA private key (for MetaMask, Phantom, TronLink): ", hex.AppendEncode(nil, sk), hex.EncodeToString(sk)},
		{"Recovered testnet WIF (for BTC/Electrum Wallet): ", wif.ToBitcoinWIFBytes(sk, true, true), wif.ToBitcoinWIF(sk, true, true)},
		{"Recovered mainnet WIF (for BTC/Electrum Wallet): ", wif.ToBitcoinWIFBytes(sk, false, true), wif.ToBitcoinWIF(sk, false, true)},
	} {
		var out retainingWriter
		printKeyLine(&out, tc.label, tc.text)
		require.Equal(t, tc.label+ui.Bold(tc.want)+"\n", string(out.copied))
		require.Equal(t, make([]byte, len(tc.text)), tc.text, "key text was not cleared")
		require.Equal(t, make([]byte, len(out.given)), out.given, "the line buffer was not cleared")
	}
}

// retainingWriter keeps the slice it was given, not only a copy, so a test can see whether the
// caller cleared its buffer after the write.
type retainingWriter struct {
	given, copied []byte
}

func (w *retainingWriter) Write(p []byte) (int, error) {
	w.given = p
	w.copied = bytes.Clone(p)
	return len(p), nil
}
