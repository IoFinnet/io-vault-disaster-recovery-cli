// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package edpub checks Ed25519 public keys before an address is derived from them.
package edpub

import (
	"bytes"
	"errors"
	"fmt"

	"filippo.io/edwards25519"
)

// Size is the length of an encoded Ed25519 public key (RFC 8032, section 5.1.2).
const Size = 32

var (
	// ErrLength is returned for input that is not exactly Size bytes, such as a key with an
	// XRPL 0xED prefix, a 33-byte secp256k1 key or a DER-wrapped key.
	ErrLength = errors.New("ed25519 public key must be 32 bytes")
	// ErrNotOnCurve is returned for 32 bytes that do not decode to a point on the curve.
	ErrNotOnCurve = errors.New("ed25519 public key is not a point on the curve")
	// ErrNonCanonical is returned for a point encoded with y >= p or as "negative zero".
	// Such an encoding names the same point as its canonical one, so accepting it would give
	// one key more than one address.
	ErrNonCanonical = errors.New("ed25519 public key is not canonically encoded")
	// ErrSmallOrder is returned for the identity and the other points of order dividing 8,
	// which no private key produces.
	ErrSmallOrder = errors.New("ed25519 public key is a small-order point")
)

// Validate accepts only the canonical 32-byte encoding of an Ed25519 point that is not of
// small order, which is what a recovered key serializes to. Everything else is an error, so
// a caller never derives an address from bytes that are not the key itself.
func Validate(pub []byte) error {
	if len(pub) != Size {
		return fmt.Errorf("%w, got %d", ErrLength, len(pub))
	}
	p, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		return ErrNotOnCurve
	}
	// SetBytes also accepts non-canonical encodings; re-encoding exposes them.
	if !bytes.Equal(p.Bytes(), pub) {
		return ErrNonCanonical
	}
	if new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return ErrSmallOrder
	}
	return nil
}
