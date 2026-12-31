// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package reconstruct rebuilds a vault's master private keys from its Shamir shares and derives
// the public keys used to check them.
//
// The arithmetic runs on fixed-size scalars (secp256k1.ModNScalar and edwards25519.Scalar) that
// are overwritten once used. tss-lib's vss.Shares.ReConstruct, used before, works on big.Int
// values and allocates a new one for every step, leaving Lagrange terms and partial sums in freed
// heap memory, where the last partial sum and term add up to the key. Here the only big.Int
// values that hold secrets are the shares reduced modulo the group order, and those are cleared.
package reconstruct

import (
	"errors"
	"fmt"
	"math/big"

	"filippo.io/edwards25519"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/secret"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// wipe, wipeInt, zeroModN and zeroEd clear a secret buffer, integer or scalar. Tests swap them
// to see what was cleared.
var (
	wipe     = secret.Wipe
	wipeInt  = secret.WipeInt
	zeroModN = (*secp256k1.ModNScalar).Zero
	zeroEd   = func(s *edwards25519.Scalar) { s.Set(edwards25519.NewScalar()) }
)

// heapNew returns a new zero T on the heap. Secret scalars and buffers are allocated with it
// instead of being declared as local variables: a local can live on the goroutine stack, and when
// the runtime grows a stack it copies it and releases the old one without clearing it, so a
// value cleared later would leave its earlier copy behind. Heap memory does not move. It is a
// separate function that is never inlined so the result has to escape.
//
//go:noinline
func heapNew[T any]() *T { return new(T) }

// Share is one Shamir share: the signer's share ID, which is the x coordinate, and the share
// value. Neither is modified.
type Share struct {
	ID, Value *big.Int
}

var (
	// ErrNotEnoughShares matches vss.ErrNumSharesBelowThreshold: a polynomial of degree
	// threshold needs more than threshold shares.
	ErrNotEnoughShares = errors.New("not enough shares to satisfy the threshold")
	// ErrInvalidShare is returned for a share without an ID or a value.
	ErrInvalidShare = errors.New("share is missing its ID or value")
	// ErrZeroShareID is returned for a share ID that is zero modulo the group order. Signers are
	// numbered from one, so such an ID only comes from a corrupt file.
	ErrZeroShareID = errors.New("share ID is zero modulo the group order")
	// ErrDuplicateShareID is returned when two shares have the same ID modulo the group order;
	// the interpolation would divide by zero.
	ErrDuplicateShareID = errors.New("two shares have the same ID modulo the group order")
)

var (
	secp256k1N = secp256k1.S256().N
	// ed25519L is the order of the Ed25519 base point, 2^252 + 27742317777372353535851937790883648493.
	ed25519L = func() *big.Int {
		l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
		return l
	}()
)

// checkShares does the checks that do not depend on the curve.
func checkShares(shares []Share, threshold int) error {
	if len(shares) == 0 || threshold < 0 || threshold >= len(shares) {
		return ErrNotEnoughShares
	}
	for _, s := range shares {
		if s.ID == nil || s.Value == nil {
			return ErrInvalidShare
		}
	}
	return nil
}

// reduceInto writes x mod n, big-endian, into out. The reduced value is a copy of a share and is
// cleared, as is the scratch integer holding it. A share can be larger than n: legacy save data
// does not always store it reduced.
func reduceInto(out *[32]byte, x, n *big.Int, isSecret bool) {
	r := new(big.Int).Mod(x, n)
	r.FillBytes(out[:])
	if isSecret {
		wipeInt(r)
	}
}

// secp256k1Bytes returns s as 32 big-endian bytes the caller owns and should clear. The bytes are
// written straight into the result, with no intermediate copy; s is not modified.
func secp256k1Bytes(s *secp256k1.ModNScalar) []byte {
	out := make([]byte, 32)
	s.PutBytesUnchecked(out)
	return out
}

func interpolateSecp256k1(sum *secp256k1.ModNScalar, shares []Share, threshold int) error {
	if err := checkShares(shares, threshold); err != nil {
		return err
	}
	ids := make([]secp256k1.ModNScalar, len(shares))
	// buf is cleared after each share value; otherwise it only ever holds a public share ID.
	buf := heapNew[[32]byte]()
	for i, s := range shares {
		reduceInto(buf, s.ID, secp256k1N, false)
		ids[i].SetBytes(buf)
		if ids[i].IsZero() {
			return ErrZeroShareID
		}
	}

	// value and term hold a share and its weighted form; num, den and diff only public IDs.
	value, term := heapNew[secp256k1.ModNScalar](), heapNew[secp256k1.ModNScalar]()
	defer func() {
		zeroModN(value)
		zeroModN(term)
	}()
	var num, den, diff secp256k1.ModNScalar
	sum.Zero()
	for i := range shares {
		// Lagrange coefficient at 0: the product over j != i of x_j / (x_j - x_i). The IDs are
		// public, so the variable-time inverse is fine.
		num.SetInt(1)
		den.SetInt(1)
		for j := range shares {
			if j == i {
				continue
			}
			num.Mul(&ids[j])
			diff.NegateVal(&ids[i]).Add(&ids[j])
			if diff.IsZero() {
				sum.Zero()
				return ErrDuplicateShareID
			}
			den.Mul(&diff)
		}
		term.InverseValNonConst(&den).Mul(&num)

		reduceInto(buf, shares[i].Value, secp256k1N, true)
		value.SetBytes(buf)
		wipe(buf[:])
		term.Mul(value)
		sum.Add(term)
	}
	return nil
}

// ed25519Key returns the secret at x = 0 of the polynomial of degree threshold through shares,
// over the Ed25519 group order, as 32 big-endian bytes the caller owns and should clear: the form
// the tool has always printed for EdDSA vaults. Every share takes part, as in
// vss.Shares.ReConstruct, which this matches for the inputs it accepts. It does no public key
// check: MasterKeys is the entry point for recovering a vault.
func ed25519Key(shares []Share, threshold int) ([]byte, error) {
	sum := heapNew[edwards25519.Scalar]()
	defer zeroEd(sum)
	if err := interpolateEd25519(sum, shares, threshold); err != nil {
		return nil, err
	}
	le := sum.Bytes()
	out := make([]byte, 32)
	for i := range le {
		out[31-i] = le[i]
	}
	wipe(le)
	return out, nil
}

// setEd25519Scalar sets s to x mod ℓ. edwards25519 reads little-endian bytes.
func setEd25519Scalar(s *edwards25519.Scalar, buf *[32]byte, x *big.Int, isSecret bool) {
	reduceInto(buf, x, ed25519L, isSecret)
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		buf[i], buf[j] = buf[j], buf[i]
	}
	if _, err := s.SetCanonicalBytes(buf[:]); err != nil {
		// x mod ℓ is always below ℓ.
		panic(fmt.Sprintf("reconstruct: reduced scalar not canonical: %v", err))
	}
	wipe(buf[:])
}

func interpolateEd25519(sum *edwards25519.Scalar, shares []Share, threshold int) error {
	if err := checkShares(shares, threshold); err != nil {
		return err
	}
	zero := edwards25519.NewScalar()
	ids := make([]edwards25519.Scalar, len(shares))
	// setEd25519Scalar clears buf after each use.
	buf := heapNew[[32]byte]()
	for i, s := range shares {
		setEd25519Scalar(&ids[i], buf, s.ID, false)
		if ids[i].Equal(zero) == 1 {
			return ErrZeroShareID
		}
	}

	// value and term hold a share and its weighted form; num, den and diff only public IDs.
	value, term := heapNew[edwards25519.Scalar](), heapNew[edwards25519.Scalar]()
	defer func() {
		zeroEd(value)
		zeroEd(term)
	}()
	var num, den, diff edwards25519.Scalar
	one := edwards25519.NewScalar()
	if _, err := one.SetCanonicalBytes(append([]byte{1}, make([]byte, 31)...)); err != nil {
		panic(err)
	}
	sum.Set(zero)
	for i := range shares {
		num.Set(one)
		den.Set(one)
		for j := range shares {
			if j == i {
				continue
			}
			num.Multiply(&num, &ids[j])
			diff.Subtract(&ids[j], &ids[i])
			if diff.Equal(zero) == 1 {
				sum.Set(zero)
				return ErrDuplicateShareID
			}
			den.Multiply(&den, &diff)
		}
		term.Invert(&den)
		term.Multiply(term, &num)

		setEd25519Scalar(value, buf, shares[i].Value, true)
		term.Multiply(term, value)
		sum.Add(sum, term)
	}
	return nil
}
