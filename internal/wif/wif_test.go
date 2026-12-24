// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package wif

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// referenceWIF is the big.Int and string based encoder this package used before, kept to show
// the byte-buffer encoder gives the same output.
func referenceWIF(privKey []byte, testNet, compressed bool) string {
	payload := append([]byte(nil), privKey...)
	if compressed {
		payload = append(payload, 0x01)
	}
	ver := byte(0x80)
	if testNet {
		ver = 0xef
	}
	bcpy := append([]byte{ver}, payload...)
	h1 := sha256.Sum256(bcpy)
	h2 := sha256.Sum256(h1[:])
	bcpy = append(bcpy, h2[:4]...)
	return referenceB58(bcpy)
}

func referenceB58(b []byte) string {
	x := new(big.Int).SetBytes(b)
	r, m := new(big.Int), big.NewInt(58)
	s := ""
	for x.Sign() > 0 {
		x.QuoRem(x, m, r)
		s = string(base58Alphabet[r.Int64()]) + s
	}
	for _, v := range b {
		if v != 0 {
			break
		}
		s = "1" + s
	}
	return s
}

func TestToBitcoinWIF_KnownVector(t *testing.T) {
	// Bitcoin wiki "Wallet import format" example key.
	key, ok := new(big.Int).SetString("0C28FCA386C7A227600B2FE50B7CAE11EC86D3BF1FBE471BE89827E19D72AA1D", 16)
	require.True(t, ok)
	require.Equal(t, "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ", ToBitcoinWIF(key.FillBytes(make([]byte, 32)), false, false))
}

func TestToBitcoinWIF_MatchesReference(t *testing.T) {
	keys := [][]byte{make([]byte, 32), bytes.Repeat([]byte{0xff}, 32)}
	leadingZeros := make([]byte, 32)
	leadingZeros[31] = 1
	keys = append(keys, leadingZeros)
	for i := 0; i < 200; i++ {
		k := make([]byte, 32)
		_, err := rand.Read(k)
		require.NoError(t, err)
		keys = append(keys, k)
	}
	for _, k := range keys {
		for _, testNet := range []bool{false, true} {
			for _, compressed := range []bool{false, true} {
				require.Equal(t, referenceWIF(k, testNet, compressed), ToBitcoinWIF(k, testNet, compressed))
			}
		}
	}
}

func TestB58Encode_MatchesReference(t *testing.T) {
	inputs := [][]byte{nil, {0}, {0, 0, 1}, {0, 0}, {57}, {58}, {255, 255}}
	for i := 0; i < 100; i++ {
		b := make([]byte, i%40)
		_, err := rand.Read(b)
		require.NoError(t, err)
		if i%3 == 0 && len(b) > 2 {
			b[0], b[1] = 0, 0
		}
		inputs = append(inputs, b)
	}
	for _, b := range inputs {
		require.Equal(t, referenceB58(b), string(b58encode(b)), "%x", b)
	}
}

// The key passed in is not changed, even when its slice has spare capacity: the old encoder
// appended 0x01 to it, which wrote into the caller's array.
func TestToBitcoinWIFBytes_LeavesKeyAlone(t *testing.T) {
	backing := make([]byte, 33, 64)
	for i := range backing {
		backing[i] = byte(i + 1)
	}
	key := backing[:32]
	before := bytes.Clone(backing[:33])
	out := ToBitcoinWIFBytes(key, false, true)
	require.NotEmpty(t, out)
	require.Equal(t, before, backing[:33])
}
