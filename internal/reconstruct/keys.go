// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package reconstruct

import (
	"errors"

	"filippo.io/edwards25519"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/secret"
	"github.com/decred/dcrd/dcrec/edwards/v2"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/tss"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
)

// ErrNoKeyCheck is returned when MasterKeys is called without a public key check.
var ErrNoKeyCheck = errors.New("reconstruct: no public key check given")

// Keys are a vault's master private keys, as 32 big-endian bytes each, which the caller owns and
// should clear, and the ECDSA public key, which is not secret.
type Keys struct {
	ECDSA, EdDSA []byte // EdDSA is nil for a vault without EdDSA shares
	ECDSAPub     *secp256k1.PublicKey
}

// Wipe clears both private keys and drops them.
func (k *Keys) Wipe() {
	wipe(k.ECDSA)
	wipe(k.EdDSA)
	k.ECDSA, k.EdDSA = nil, nil
}

// VerifyFunc checks the public keys derived from the rebuilt private keys against the vault's.
// eddsaPub is nil for a vault without EdDSA shares. A non-nil error means the keys are not the
// vault's.
type VerifyFunc func(ecdsaPub, eddsaPub *crypto.ECPoint) error

// MasterKeys rebuilds a vault's keys from its shares with a threshold of quorum signers, derives
// their public keys and passes them to verify, which must reject keys that are not the vault's.
// eddsaShares is empty for a vault without EdDSA shares. The shares are not modified; the caller
// clears them. On an error, including one from verify, the rebuilt keys are cleared and nothing
// secret is returned.
func MasterKeys(ecdsaShares []*ecdsa_keygen.LocalPartySaveData, eddsaShares []*eddsa_keygen.LocalPartySaveData, quorum int, verify VerifyFunc) (keys Keys, err error) {
	defer func() {
		if err != nil {
			keys.Wipe()
			keys.ECDSAPub = nil
		}
	}()
	if verify == nil {
		return keys, ErrNoKeyCheck
	}
	if len(ecdsaShares) == 0 {
		return keys, ErrNotEnoughShares
	}

	ec := make([]Share, len(ecdsaShares))
	for i, s := range ecdsaShares {
		ec[i] = Share{ID: s.ShareID, Value: s.Xi}
	}
	ecScalar := heapNew[secp256k1.ModNScalar]()
	defer zeroModN(ecScalar)
	if err = interpolateSecp256k1(ecScalar, ec, quorum-1); err != nil {
		return keys, err
	}
	keys.ECDSA = secp256k1Bytes(ecScalar)

	if len(eddsaShares) > 0 {
		ed := make([]Share, len(eddsaShares))
		for i, s := range eddsaShares {
			ed[i] = Share{ID: s.ShareID, Value: s.Xi}
		}
		if keys.EdDSA, err = ed25519Key(ed, quorum-1); err != nil {
			return keys, err
		}
	}

	// The public key is computed from the scalar directly, as PrivateKey.PubKey does, without the
	// copy of the scalar a secp256k1.PrivateKey would hold. The base-point multiplication copies
	// the scalar into its own stack frames, which ScrubStack overwrites.
	var jp secp256k1.JacobianPoint
	secp256k1.ScalarBaseMultNonConst(ecScalar, &jp)
	secret.ScrubStack()
	jp.ToAffine()
	keys.ECDSAPub = secp256k1.NewPublicKey(&jp.X, &jp.Y)
	ecPub, err := crypto.NewECPoint(tss.S256(), keys.ECDSAPub.X(), keys.ECDSAPub.Y())
	if err != nil {
		return keys, err
	}
	var edPub *crypto.ECPoint
	if keys.EdDSA != nil {
		edPK, err := EdDSAPublicKey(keys.EdDSA)
		if err != nil {
			return keys, err
		}
		if edPub, err = crypto.NewECPoint(tss.Edwards(), edPK.X, edPK.Y); err != nil {
			return keys, err
		}
	}
	return keys, verify(ecPub, edPub)
}

// EdDSAPublicKey returns the Ed25519 public key of a private scalar given as 32 big-endian bytes,
// the form the tool prints. sk is not modified.
//
// edwards.PrivKeyFromScalar, used before, keeps the scalar in a big.Int and passes an unpadded copy
// of its bytes to the curve arithmetic, none of which the caller can clear. Here the scalar is
// held in an edwards25519.Scalar and a byte array on the heap, both cleared, and only the public
// point is handed to the edwards package. As with PrivKeyFromScalar, a zero scalar is an error; so
// is a scalar that is not below the group order, which no recovered key is.
func EdDSAPublicKey(sk []byte) (*edwards.PublicKey, error) {
	if len(sk) != edwards.PrivScalarSize {
		return nil, errors.New("bad private scalar size")
	}
	le := heapNew[[32]byte]()
	defer wipe(le[:])
	for i := range sk {
		le[31-i] = sk[i]
	}
	s := heapNew[edwards25519.Scalar]()
	defer zeroEd(s)
	if _, err := s.SetCanonicalBytes(le[:]); err != nil {
		return nil, errors.New("not on subgroup (>N)")
	}
	if s.Equal(edwards25519.NewScalar()) == 1 {
		return nil, errors.New("zero or negative scalar")
	}
	p := new(edwards25519.Point).ScalarBaseMult(s)
	// ScalarBaseMult recodes the scalar into signed digits held in its own stack frame.
	secret.ScrubStack()
	return edwards.ParsePubKey(p.Bytes())
}
