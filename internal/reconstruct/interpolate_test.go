// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package reconstruct

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"math/big"
	mrand "math/rand/v2"
	"testing"

	"filippo.io/edwards25519"
	"github.com/decred/dcrd/dcrec/edwards/v2"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/iofinnet/tss-lib/v3/crypto/vss"
	"github.com/iofinnet/tss-lib/v3/tss"
	"github.com/stretchr/testify/require"
)

// secp256k1Key is ed25519Key over the secp256k1 group order. Only tests use it: MasterKeys, the
// entry point for recovering a vault, interpolates on its own scalar.
func secp256k1Key(shares []Share, threshold int) ([]byte, error) {
	var sum secp256k1.ModNScalar
	defer sum.Zero()
	if err := interpolateSecp256k1(&sum, shares, threshold); err != nil {
		return nil, err
	}
	return secp256k1Bytes(&sum), nil
}

type curveCase struct {
	name  string
	ec    elliptic.Curve
	order *big.Int
	fn    func([]Share, int) ([]byte, error)
}

func curves() []curveCase {
	return []curveCase{
		{"secp256k1", tss.S256(), secp256k1N, secp256k1Key},
		{"ed25519", tss.Edwards(), ed25519L, ed25519Key},
	}
}

func TestCurveOrders(t *testing.T) {
	require.Zero(t, secp256k1N.Cmp(tss.S256().Params().N))
	require.Zero(t, ed25519L.Cmp(tss.Edwards().Params().N))
	require.Zero(t, ed25519L.Cmp(edwards.Edwards().N))
}

func randInt(t *testing.T, max *big.Int) *big.Int {
	t.Helper()
	x, err := rand.Int(rand.Reader, max)
	require.NoError(t, err)
	return x
}

// padded is what runTool printed before: the ReConstruct result left-padded to 32 bytes.
func padded(x *big.Int) []byte {
	return x.FillBytes(make([]byte, 32))
}

// randomShares returns n shares with distinct, non-zero IDs modulo order. The values are random,
// not points of one polynomial: the interpolation must agree with ReConstruct on any input, not
// only on consistent shares. Some IDs and values are pushed above the order (legacy save data
// can store them unreduced), some values above 2^256, and IDs are small or large at random.
func randomShares(t *testing.T, rng *mrand.Rand, order *big.Int, n int) []Share {
	t.Helper()
	seen := map[string]bool{}
	shares := make([]Share, 0, n)
	for len(shares) < n {
		var id *big.Int
		if rng.IntN(2) == 0 {
			id = big.NewInt(int64(rng.IntN(50) + 1))
		} else {
			id = randInt(t, order)
		}
		if id.Sign() == 0 || seen[id.String()] {
			continue
		}
		seen[id.String()] = true
		value := randInt(t, order)
		switch rng.IntN(4) {
		case 0:
			id = new(big.Int).Add(id, new(big.Int).Mul(order, big.NewInt(int64(rng.IntN(5)+1))))
		case 1:
			value = new(big.Int).Add(value, new(big.Int).Lsh(order, uint(rng.IntN(300)+1)))
		case 2:
			value = new(big.Int).Add(value, order) // just above the order
		}
		shares = append(shares, Share{ID: id, Value: value})
	}
	return shares
}

func toVSS(shares []Share, threshold int) vss.Shares {
	out := make(vss.Shares, len(shares))
	for i, s := range shares {
		out[i] = &vss.Share{Threshold: threshold, ID: s.ID, Share: s.Value}
	}
	return out
}

// The interpolation returns what tss-lib's vss.Shares.ReConstruct returned, padded to 32 bytes,
// for random shares, thresholds and share counts on both curves.
func TestInterpolation_MatchesVSSReConstruct(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(1, 2))
	for _, c := range curves() {
		t.Run(c.name, func(t *testing.T) {
			for iter := 0; iter < 400; iter++ {
				threshold := rng.IntN(7)
				n := threshold + 1 + rng.IntN(4)
				shares := randomShares(t, rng, c.order, n)

				want, err := toVSS(shares, threshold).ReConstruct(c.ec)
				require.NoError(t, err)
				got, err := c.fn(shares, threshold)
				require.NoError(t, err)
				require.Equal(t, padded(want), got, "iteration %d, threshold %d, %d shares", iter, threshold, n)
			}
		})
	}
}

// Real shares of a random secret, any subset of at least threshold+1 of them: both give the
// secret back. vss.Create is slow under the race detector, so this draws few vaults; the random
// share test above covers the arithmetic.
func TestInterpolation_MatchesVSSOnRealShares(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(3, 4))
	for _, c := range curves() {
		t.Run(c.name, func(t *testing.T) {
			for iter := 0; iter < 20; iter++ {
				threshold := 1 + rng.IntN(4) // vss.Create needs a threshold of at least 1
				n := threshold + 1 + rng.IntN(4)
				secret := randInt(t, c.order)
				ids := make([]*big.Int, n)
				for i := range ids {
					ids[i] = big.NewInt(int64(i + 1))
				}
				_, all, err := vss.Create(c.ec, threshold, secret, ids)
				require.NoError(t, err)

				// A random subset of at least threshold+1 shares, in random order.
				perm := rng.Perm(n)[:threshold+1+rng.IntN(n-threshold)]
				shares := make([]Share, len(perm))
				for i, p := range perm {
					shares[i] = Share{ID: all[p].ID, Value: all[p].Share}
				}

				want, err := toVSS(shares, threshold).ReConstruct(c.ec)
				require.NoError(t, err)
				require.Zero(t, want.Cmp(secret))
				got, err := c.fn(shares, threshold)
				require.NoError(t, err)
				require.Equal(t, padded(secret), got)
			}
		})
	}
}

func TestInterpolation_Rejects(t *testing.T) {
	for _, c := range curves() {
		t.Run(c.name, func(t *testing.T) {
			one, two := big.NewInt(1), big.NewInt(2)
			v := big.NewInt(5)

			// Like ReConstruct: a threshold that is not below the share count.
			shares := []Share{{one, v}, {two, v}}
			_, err := toVSS(shares, 2).ReConstruct(c.ec)
			require.ErrorIs(t, err, vss.ErrNumSharesBelowThreshold)
			_, err = c.fn(shares, 2)
			require.ErrorIs(t, err, ErrNotEnoughShares)
			_, err = c.fn(nil, 0)
			require.ErrorIs(t, err, ErrNotEnoughShares)
			_, err = c.fn(shares, -1)
			require.ErrorIs(t, err, ErrNotEnoughShares)

			// ReConstruct panics on these; they are errors here.
			_, err = c.fn([]Share{{one, v}, {new(big.Int).Add(one, c.order), v}}, 1)
			require.ErrorIs(t, err, ErrDuplicateShareID)
			_, err = c.fn([]Share{{one, v}, {nil, v}}, 1)
			require.ErrorIs(t, err, ErrInvalidShare)
			_, err = c.fn([]Share{{one, v}, {two, nil}}, 1)
			require.ErrorIs(t, err, ErrInvalidShare)

			// An ID of zero is the secret itself; no signer has it, so it means a corrupt file.
			_, err = c.fn([]Share{{one, v}, {new(big.Int).Set(c.order), v}}, 1)
			require.ErrorIs(t, err, ErrZeroShareID)
		})
	}
}

// The shares are left as they were, and every reduced copy of a share value is cleared.
func TestInterpolation_ClearsReducedShares(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(5, 6))
	for _, c := range curves() {
		t.Run(c.name, func(t *testing.T) {
			shares := randomShares(t, rng, c.order, 4)
			before := make([]string, len(shares))
			for i, s := range shares {
				before[i] = s.Value.String()
			}

			var wipedInts []string
			origInt := wipeInt
			wipeInt = func(x *big.Int) { wipedInts = append(wipedInts, x.String()); origInt(x) }
			t.Cleanup(func() { wipeInt = origInt })
			calls := recordWipes(t)

			_, err := c.fn(shares, 2)
			require.NoError(t, err)
			for i, s := range shares {
				require.Equal(t, before[i], s.Value.String(), "share %d was modified", i)
				reduced := new(big.Int).Mod(s.Value, c.order)
				require.Contains(t, wipedInts, reduced.String(), "reduced share %d was not cleared", i)
				// The byte form the scalar was loaded from: big-endian for secp256k1, little-endian
				// for edwards25519.
				b := padded(reduced)
				if c.name == "ed25519" {
					b = reversed(b)
				}
				require.True(t, wipedBuffer(*calls, b), "the byte copy of reduced share %d was not cleared", i)
			}
			for i, b := range *calls {
				require.True(t, bytes.Equal(b[1], make([]byte, len(b[1]))), "buffer %d not zero", i)
			}
		})
	}
}

// FuzzInterpolationMatchesVSS feeds three arbitrary shares with a threshold of 2. The result is an
// error exactly when an ID is zero modulo the group order or two IDs are equal modulo it (inputs
// on which ReConstruct panics or is meaningless), and otherwise matches ReConstruct.
func FuzzInterpolationMatchesVSS(f *testing.F) {
	f.Add([]byte{1}, []byte{2}, []byte{3}, []byte{9}, []byte{8}, []byte{7})
	f.Add([]byte{1}, []byte{1}, []byte{3}, []byte{9}, []byte{8}, []byte{7})
	f.Add([]byte{}, []byte{2}, []byte{3}, []byte{9}, []byte{8}, []byte{7})
	f.Fuzz(func(t *testing.T, id1, id2, id3, v1, v2, v3 []byte) {
		for _, c := range curves() {
			shares := []Share{
				{new(big.Int).SetBytes(id1), new(big.Int).SetBytes(v1)},
				{new(big.Int).SetBytes(id2), new(big.Int).SetBytes(v2)},
				{new(big.Int).SetBytes(id3), new(big.Int).SetBytes(v3)},
			}
			var wantErr error
			seen := map[string]bool{}
			for _, s := range shares {
				key := new(big.Int).Mod(s.ID, c.order)
				switch {
				case key.Sign() == 0:
					wantErr = ErrZeroShareID
				case seen[key.String()] && wantErr == nil:
					wantErr = ErrDuplicateShareID
				}
				seen[key.String()] = true
			}

			got, err := c.fn(shares, 2)
			if wantErr != nil {
				if err == nil {
					t.Fatalf("%s: want an error for zero or repeated IDs, got a key", c.name)
				}
				if !errors.Is(err, ErrZeroShareID) && !errors.Is(err, ErrDuplicateShareID) {
					t.Fatalf("%s: unexpected error %v", c.name, err)
				}
				if errors.Is(wantErr, ErrZeroShareID) != errors.Is(err, ErrZeroShareID) {
					t.Fatalf("%s: got %v, want %v", c.name, err, wantErr)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s: unexpected error %v", c.name, err)
			}
			want, err := toVSS(shares, 2).ReConstruct(c.ec)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(padded(want), got) {
				t.Fatalf("%s: got %x, want %x", c.name, got, padded(want))
			}
		}
	})
}

func TestInterpolation_SmallExample(t *testing.T) {
	// f(x) = 7 + 3x: shares (1, 10) and (2, 13).
	key, err := secp256k1Key([]Share{{big.NewInt(1), big.NewInt(10)}, {big.NewInt(2), big.NewInt(13)}}, 1)
	require.NoError(t, err)
	require.Equal(t, padded(big.NewInt(7)), key)
}

func reversed(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

// The little-endian array edwards25519 returns the Ed25519 key in is cleared. The secp256k1 key
// is written straight into the result, with no copy in between.
func TestInterpolation_ClearsKeyByteCopies(t *testing.T) {
	for _, c := range curves() {
		t.Run(c.name, func(t *testing.T) {
			secret := randInt(t, c.order)
			ids := []*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(3)}
			_, all, err := vss.Create(c.ec, 1, secret, ids)
			require.NoError(t, err)
			shares := []Share{{all[0].ID, all[0].Share}, {all[2].ID, all[2].Share}}

			calls := recordWipes(t)
			key, err := c.fn(shares, 1)
			require.NoError(t, err)
			require.Equal(t, padded(secret), key)
			if c.name == "ed25519" {
				require.True(t, wipedBuffer(*calls, reversed(padded(secret))), "the key's byte copy was not cleared")
			} else {
				require.False(t, wipedBuffer(*calls, padded(secret)), "unexpected byte copy of the key")
			}
		})
	}
}

// A repeated share ID found after some Lagrange terms were added leaves no partial sum behind.
func TestInterpolation_DuplicateIDClearsPartialSum(t *testing.T) {
	shares := []Share{{big.NewInt(1), big.NewInt(11)}, {big.NewInt(2), big.NewInt(12)}, {big.NewInt(2), big.NewInt(13)}}

	var ec secp256k1.ModNScalar
	require.ErrorIs(t, interpolateSecp256k1(&ec, shares, 2), ErrDuplicateShareID)
	require.True(t, ec.IsZero(), "the secp256k1 partial sum was left behind")

	var ed edwards25519.Scalar
	require.ErrorIs(t, interpolateEd25519(&ed, shares, 2), ErrDuplicateShareID)
	require.Equal(t, 1, ed.Equal(edwards25519.NewScalar()), "the ed25519 partial sum was left behind")
}

// nonZero returns a random value in [1, order).
func nonZero(t *testing.T, order *big.Int) *big.Int {
	t.Helper()
	return new(big.Int).Add(randInt(t, new(big.Int).Sub(order, big.NewInt(1))), big.NewInt(1))
}

// The interpolation starts from zero whatever the sum it is handed holds, so a reused scalar does
// not shift the key.
func TestInterpolation_IgnoresStartingSum(t *testing.T) {
	rng := mrand.New(mrand.NewPCG(3, 4))
	for iter := 0; iter < 20; iter++ {
		threshold := rng.IntN(4)
		n := threshold + 1 + rng.IntN(3)

		shares := randomShares(t, rng, secp256k1N, n)
		want, err := toVSS(shares, threshold).ReConstruct(tss.S256())
		require.NoError(t, err)
		ec := modN(nonZero(t, secp256k1N))
		require.NoError(t, interpolateSecp256k1(&ec, shares, threshold))
		require.Equal(t, padded(want), secp256k1Bytes(&ec), "secp256k1, iteration %d", iter)

		shares = randomShares(t, rng, ed25519L, n)
		want, err = toVSS(shares, threshold).ReConstruct(tss.Edwards())
		require.NoError(t, err)
		ed := edScalar(t, nonZero(t, ed25519L))
		require.NoError(t, interpolateEd25519(ed, shares, threshold))
		require.Equal(t, padded(want), reversed(ed.Bytes()), "ed25519, iteration %d", iter)
	}
}

// heapNew allocates every type it is used with on the heap: one allocation per call. If the
// compiler ever inlined it or kept the value on the stack, this would see none.
func TestHeapNew_Allocates(t *testing.T) {
	require.Equal(t, 1.0, testing.AllocsPerRun(100, func() { _ = heapNew[[32]byte]() }), "[32]byte")
	require.Equal(t, 1.0, testing.AllocsPerRun(100, func() { _ = heapNew[secp256k1.ModNScalar]() }), "secp256k1.ModNScalar")
	require.Equal(t, 1.0, testing.AllocsPerRun(100, func() { _ = heapNew[edwards25519.Scalar]() }), "edwards25519.Scalar")
}
