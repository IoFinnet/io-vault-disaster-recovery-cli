// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package edpub

import (
	"encoding/hex"
	"math/big"
	"testing"

	"filippo.io/edwards25519"
	"github.com/stretchr/testify/require"
)

// basePoint is the canonical encoding of the Ed25519 base point B.
const basePoint = "5866666666666666666666666666666666666666666666666666666666666666"

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// fieldPrime is p = 2^255 - 19.
var fieldPrime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))

// littleEndian32 encodes v as 32 little-endian bytes.
func littleEndian32(v *big.Int) []byte {
	be := v.FillBytes(make([]byte, 32))
	le := make([]byte, 32)
	for i := range be {
		le[i] = be[31-i]
	}
	return le
}

// nonCanonicalValidPoint returns the encoding y+p of a point whose y is small, which decodes to
// the same point as the canonical encoding y. It searches the first small y values for one on the
// curve that is not of small order.
func nonCanonicalValidPoint(t *testing.T) (canonical, nonCanonical []byte) {
	t.Helper()
	for y := int64(2); y < 19; y++ {
		enc := littleEndian32(big.NewInt(y))
		p, err := new(edwards25519.Point).SetBytes(enc)
		if err != nil {
			continue
		}
		if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
			continue
		}
		return enc, littleEndian32(new(big.Int).Add(big.NewInt(y), fieldPrime))
	}
	t.Fatal("no small y on the curve")
	return nil, nil
}

// offCurve returns 32 bytes that do not decode to a point.
func offCurve(t *testing.T) []byte {
	t.Helper()
	for y := int64(2); y < 100; y++ {
		enc := littleEndian32(big.NewInt(y))
		if _, err := new(edwards25519.Point).SetBytes(enc); err != nil {
			return enc
		}
	}
	t.Fatal("every small y is on the curve")
	return nil
}

func TestValidate_AcceptsCanonicalKeys(t *testing.T) {
	require.NoError(t, Validate(mustHex(t, basePoint)))

	canonical, _ := nonCanonicalValidPoint(t)
	require.NoError(t, Validate(canonical))

	// The public key of the scalar 2: a key a recovery could produce.
	two, err := edwards25519.NewScalar().SetCanonicalBytes(littleEndian32(big.NewInt(2)))
	require.NoError(t, err)
	require.NoError(t, Validate(new(edwards25519.Point).ScalarBaseMult(two).Bytes()))
}

func TestValidate_RejectsOtherEncodings(t *testing.T) {
	key := mustHex(t, basePoint)
	_, nonCanonical := nonCanonicalValidPoint(t)

	// Negative zero: x = 0 with the sign bit set, for y = 1 (the identity).
	negativeZero := littleEndian32(big.NewInt(1))
	negativeZero[31] |= 0x80

	tests := []struct {
		name string
		pub  []byte
		want error
	}{
		{"empty", nil, ErrLength},
		{"31 bytes", key[:31], ErrLength},
		{"XRPL 0xED prefix", append([]byte{0xED}, key...), ErrLength},
		{"secp256k1 compressed", mustHex(t, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"), ErrLength},
		{"DER SubjectPublicKeyInfo", append(mustHex(t, "302a300506032b6570032100"), key...), ErrLength},
		{"64 bytes", append(append([]byte{}, key...), key...), ErrLength},
		{"off the curve", offCurve(t), ErrNotOnCurve},
		{"y + p", nonCanonical, ErrNonCanonical},
		{"negative zero", negativeZero, ErrNonCanonical},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, Validate(tc.pub), tc.want)
		})
	}
}

// TestValidate_RejectsEverySmallOrderPoint covers all eight points of order dividing 8, by their
// canonical encodings, and first checks that each has the order listed, so the table cannot hold
// a point of the wrong order unnoticed.
func TestValidate_RejectsEverySmallOrderPoint(t *testing.T) {
	points := []struct {
		name  string
		enc   string
		order int
	}{
		{"identity", "0100000000000000000000000000000000000000000000000000000000000000", 1},
		{"order 2, y = -1", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", 2},
		{"order 4, y = 0", "0000000000000000000000000000000000000000000000000000000000000000", 4},
		{"order 4, y = 0, x negative", "0000000000000000000000000000000000000000000000000000000000000080", 4},
		{"order 8, first", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", 8},
		{"order 8, first, x negative", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", 8},
		{"order 8, second", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", 8},
		{"order 8, second, x negative", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", 8},
	}
	identity := edwards25519.NewIdentityPoint()
	// times returns n*p by repeated addition.
	times := func(p *edwards25519.Point, n int) *edwards25519.Point {
		out := edwards25519.NewIdentityPoint()
		for range n {
			out.Add(out, p)
		}
		return out
	}
	for _, tc := range points {
		t.Run(tc.name, func(t *testing.T) {
			enc := mustHex(t, tc.enc)
			p, err := new(edwards25519.Point).SetBytes(enc)
			require.NoError(t, err)
			require.Equal(t, enc, p.Bytes(), "not a canonical encoding")
			require.Equal(t, 1, times(p, tc.order).Equal(identity), "order does not divide %d", tc.order)
			if tc.order > 1 {
				require.Equal(t, 0, times(p, tc.order/2).Equal(identity), "order is less than %d", tc.order)
			}

			require.ErrorIs(t, Validate(enc), ErrSmallOrder)
		})
	}
}
