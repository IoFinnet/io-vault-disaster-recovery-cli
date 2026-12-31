// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package hd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/decred/dcrd/dcrec/edwards/v2"
	"github.com/stretchr/testify/require"
)

// The derived key is a slice the caller may clear, even for the root path, so clearing it must
// not clear the master key.
func TestDeriveChildKey_RootPathReturnsCopy(t *testing.T) {
	masterSK := make([]byte, 32)
	masterSK[31] = 0x01
	parentPubKey := make([]byte, 33)
	parentPubKey[0] = 0x02

	childSK, _, err := deriveChildKey(masterSK, make([]byte, 32), parentPubKey, nil, AlgorithmECDSA, CurveSecp256k1)
	require.NoError(t, err)
	require.Equal(t, masterSK, childSK)
	clear(childSK)
	require.Equal(t, byte(0x01), masterSK[31], "clearing the root child key cleared the master key")
}

// Deriving keys leaves the deriver's master key as it was, so every row of a CSV derives from
// the same key, root path rows included.
func TestDeriveAll_MasterKeyUnchanged(t *testing.T) {
	masterSK, err := hex.DecodeString("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
	require.NoError(t, err)
	before := bytes.Clone(masterSK)
	deriver, err := NewDeriver(masterSK, nil)
	require.NoError(t, err)

	records := []AddressRecord{
		{Address: "root", Xpub: testXpubECDSA, Path: "m", Algorithm: AlgorithmECDSA, Curve: CurveSecp256k1},
		{Address: "child", Xpub: testXpubECDSA, Path: "m/5", Algorithm: AlgorithmECDSA, Curve: CurveSecp256k1},
		{Address: "root-again", Xpub: testXpubECDSA, Path: "m", Algorithm: AlgorithmECDSA, Curve: CurveSecp256k1},
	}
	derived, err := deriver.DeriveAll(records)
	require.NoError(t, err)
	require.Equal(t, before, masterSK)
	require.Equal(t, hex.EncodeToString(before), derived[0].PrivateKey)
	require.Equal(t, derived[0].PrivateKey, derived[2].PrivateKey)
	require.NotEmpty(t, derived[0].WIF)
}

func TestLeftPadTo32Bytes_LargeValueKeepsLowBytes(t *testing.T) {
	b := make([]byte, 40)
	for i := range b {
		b[i] = byte(i + 1)
	}
	got := leftPadTo32Bytes(new(big.Int).SetBytes(b))
	require.Equal(t, b[8:], got)
}

// A value one byte too long goes through the integer's own bytes, which are cleared once the low
// 32 bytes are copied out.
func TestLeftPadTo32Bytes_LargeValueClearsCopy(t *testing.T) {
	b := make([]byte, 33)
	for i := range b {
		b[i] = byte(0xa0 + i)
	}
	var bufs [][2][]byte
	origWipe := wipe
	wipe = func(x []byte) { bufs = append(bufs, [2][]byte{bytes.Clone(x), x}); origWipe(x) }
	t.Cleanup(func() { wipe = origWipe })

	got := leftPadTo32Bytes(new(big.Int).SetBytes(b))
	require.Equal(t, b[1:], got)
	require.Len(t, bufs, 1)
	require.Equal(t, b, bufs[0][0], "a different buffer was cleared")
	require.Equal(t, make([]byte, 33), bufs[0][1])
}

// Deriving m/1/2 clears every key along the way: the master key's copy and the m/1 key, as
// integers and as bytes. Only the final child key is returned.
func TestDeriveChildKey_ClearsParentKeys(t *testing.T) {
	masterSK, err := hex.DecodeString("0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d")
	require.NoError(t, err)
	chainCode := bytes.Repeat([]byte{0x42}, 32)

	for _, c := range []struct {
		alg   Algorithm
		curve Curve
	}{{AlgorithmECDSA, CurveSecp256k1}, {AlgorithmEDDSA, CurveEdwards25519}} {
		t.Run(string(c.curve), func(t *testing.T) {
			parentPK, err := computePublicKey(masterSK, c.alg, c.curve)
			require.NoError(t, err)
			level1, _, err := deriveChildKey(masterSK, chainCode, parentPK, []uint32{1}, c.alg, c.curve)
			require.NoError(t, err)

			var ints []*big.Int
			var bufs [][2][]byte
			origWipe, origInt := wipe, wipeInt
			wipe = func(b []byte) { bufs = append(bufs, [2][]byte{bytes.Clone(b), b}); origWipe(b) }
			wipeInt = func(x *big.Int) { ints = append(ints, new(big.Int).Set(x)); origInt(x) }
			t.Cleanup(func() { wipe, wipeInt = origWipe, origInt })

			child, _, err := deriveChildKey(masterSK, chainCode, parentPK, []uint32{1, 2}, c.alg, c.curve)
			require.NoError(t, err)
			require.NotEqual(t, level1, child)

			hasInt := func(v []byte) bool {
				for _, x := range ints {
					if x.Cmp(new(big.Int).SetBytes(v)) == 0 {
						return true
					}
				}
				return false
			}
			hasBuf := func(v []byte) bool {
				for _, b := range bufs {
					if bytes.Equal(b[0], v) {
						require.Equal(t, make([]byte, len(b[1])), b[1])
						return true
					}
				}
				return false
			}
			require.True(t, hasInt(masterSK), "the copy of the master key was not cleared")
			require.True(t, hasInt(level1), "the m/1 key was not cleared as an integer")
			require.True(t, hasBuf(level1), "the m/1 key was not cleared as bytes")
			require.True(t, hasInt(child), "the integer form of the child key was not cleared")
			require.Equal(t, "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d", hex.EncodeToString(masterSK))
		})
	}
}

// deriveOne clears the byte form of the child key once the record holds its text forms. The
// root path and a key with a leading zero byte make that the only cleared buffer holding exactly
// the key: the integer's own bytes, which leftPadTo32Bytes clears, are one byte shorter.
func TestDeriveOne_ClearsChildKeyBytes(t *testing.T) {
	masterSK, err := hex.DecodeString("00f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
	require.NoError(t, err)
	deriver, err := NewDeriver(masterSK, nil)
	require.NoError(t, err)
	xpub := testXpubFor(t, masterSK)

	var bufs [][2][]byte
	origWipe := wipe
	wipe = func(b []byte) { bufs = append(bufs, [2][]byte{bytes.Clone(b), b}); origWipe(b) }
	t.Cleanup(func() { wipe = origWipe })

	derived, err := deriver.DeriveAll([]AddressRecord{
		{Address: "root", Xpub: xpub, Path: "m", Algorithm: AlgorithmECDSA, Curve: CurveSecp256k1},
	})
	require.NoError(t, err)
	child, err := hex.DecodeString(derived[0].PrivateKey)
	require.NoError(t, err)
	require.Equal(t, masterSK, child)
	require.NoError(t, err)
	found := 0
	for _, b := range bufs {
		if bytes.Equal(b[0], child) {
			require.Equal(t, make([]byte, len(b[1])), b[1])
			found++
		}
	}
	require.Equal(t, 1, found, "the child key bytes were not cleared")

	// The hex text the record's string is made from is cleared too.
	found = 0
	for _, b := range bufs {
		if string(b[0]) == derived[0].PrivateKey {
			require.Equal(t, make([]byte, len(b[1])), b[1])
			found++
		}
	}
	require.Equal(t, 1, found, "the child key's hex buffer was not cleared")
}

// computePublicKey clears the library's copy of an ECDSA key, and the reduced EdDSA scalar both
// as an integer and as the padded bytes handed to EdDSAPublicKey.
func TestComputePublicKey_ClearsKeyCopies(t *testing.T) {
	// A leading zero byte makes the padded copy differ in length from the integer's own bytes,
	// which leftPadTo32Bytes clears too.
	sk, err := hex.DecodeString("00f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
	require.NoError(t, err)

	t.Run("secp256k1", func(t *testing.T) {
		var zeroed int
		orig := zeroPrivKey
		zeroPrivKey = func(k *btcec.PrivateKey) {
			b := k.Serialize()
			require.Equal(t, sk, b, "a different key was cleared")
			orig(k)
			require.True(t, k.Key.IsZero(), "the library key is not zero")
			zeroed++
		}
		t.Cleanup(func() { zeroPrivKey = orig })
		_, err := computePublicKey(sk, AlgorithmECDSA, CurveSecp256k1)
		require.NoError(t, err)
		require.Equal(t, 1, zeroed, "the library's copy of the key was not cleared")
	})

	t.Run("edwards25519", func(t *testing.T) {
		var ints []*big.Int
		var bufs [][2][]byte
		origWipe, origInt := wipe, wipeInt
		wipe = func(b []byte) { bufs = append(bufs, [2][]byte{bytes.Clone(b), b}); origWipe(b) }
		wipeInt = func(x *big.Int) { ints = append(ints, new(big.Int).Set(x)); origInt(x) }
		t.Cleanup(func() { wipe, wipeInt = origWipe, origInt })

		_, err := computePublicKey(sk, AlgorithmEDDSA, CurveEdwards25519)
		require.NoError(t, err)
		reduced := new(big.Int).Mod(new(big.Int).SetBytes(sk), edwards.Edwards().N)
		hasInt := false
		for _, x := range ints {
			hasInt = hasInt || x.Cmp(reduced) == 0
		}
		require.True(t, hasInt, "the reduced scalar was not cleared")
		padded := reduced.FillBytes(make([]byte, 32))
		hasBuf := false
		for _, b := range bufs {
			if bytes.Equal(b[0], padded) {
				require.Equal(t, make([]byte, 32), b[1])
				hasBuf = true
			}
		}
		require.True(t, hasBuf, "the padded scalar bytes were not cleared")
	})
}

// testXpubFor serializes a depth-0 secp256k1 xpub for masterSK, with a fixed chain code.
func testXpubFor(t *testing.T, masterSK []byte) string {
	t.Helper()
	pub, err := computePublicKey(masterSK, AlgorithmECDSA, CurveSecp256k1)
	require.NoError(t, err)
	payload := []byte{0x04, 0x88, 0xb2, 0x1e, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	payload = append(payload, bytes.Repeat([]byte{0x42}, 32)...)
	payload = append(payload, pub...)
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	return base58.Encode(append(payload, h2[:4]...))
}
