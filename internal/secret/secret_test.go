// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package secret

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWipe(t *testing.T) {
	b := []byte{1, 2, 3, 4, 5}
	Wipe(b)
	require.Equal(t, []byte{0, 0, 0, 0, 0}, b)

	// Only the slice's length is the caller's data; the rest of the array is untouched.
	backing := []byte{9, 9, 9, 9}
	Wipe(backing[:2])
	require.Equal(t, []byte{0, 0, 9, 9}, backing)

	Wipe(nil)
	Wipe([]byte{})
}

func TestWipeInt_ClearsBackingWords(t *testing.T) {
	x, ok := new(big.Int).SetString("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210", 16)
	require.True(t, ok)
	words := x.Bits()
	full := words[:cap(words)]
	require.NotEmpty(t, full)

	WipeInt(x)

	require.Zero(t, x.Sign())
	require.Empty(t, x.Bits())
	for i, w := range full {
		require.Zerof(t, w, "word %d of the backing array still holds data", i)
	}
}

// SetInt64(0) alone is not enough: it leaves the old words in the backing array. This pins down
// why WipeInt exists, so a later "simplification" to SetInt64(0) fails here.
func TestSetInt64LeavesWords(t *testing.T) {
	x := new(big.Int).Lsh(big.NewInt(0x1234), 200)
	words := x.Bits()
	full := words[:cap(words)]
	x.SetInt64(0)

	nonZero := false
	for _, w := range full {
		if w != 0 {
			nonZero = true
		}
	}
	require.True(t, nonZero, "math/big changed: SetInt64(0) now clears the backing array")
}

func TestWipeInt_NegativeAndNil(t *testing.T) {
	x := big.NewInt(-12345)
	words := x.Bits()
	WipeInt(x)
	require.Zero(t, x.Sign())
	for _, w := range words[:cap(words)] {
		require.Zero(t, w)
	}

	WipeInt(nil)
}

// A big.Int can keep old words past its length, for example after a right shift. WipeInt clears
// them too.
func TestWipeInt_ClearsWordsPastLength(t *testing.T) {
	x := new(big.Int).Lsh(big.NewInt(0x1234), 300)
	x.Rsh(x, 250)
	words := x.Bits()
	full := words[:cap(words)]
	require.Len(t, words, 1)
	stale := false
	for _, w := range full[len(words):] {
		stale = stale || w != 0
	}
	require.True(t, stale, "math/big changed: no stale word past the length to test with")

	WipeInt(x)
	for i, w := range full {
		require.Zerof(t, w, "word %d of the backing array still holds data", i)
	}
}

// ScrubStack cannot be observed from Go: this only checks it runs, from a deep stack too.
func TestScrubStack_Runs(t *testing.T) {
	ScrubStack()
	var recurse func(int)
	recurse = func(n int) {
		if n > 0 {
			recurse(n - 1)
			return
		}
		ScrubStack()
	}
	recurse(100)
}
