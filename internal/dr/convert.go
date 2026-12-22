// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"fmt"

	"github.com/iofinnet/tss-lib/v3/crypto"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
)

// ToECDSASaveData converts decrypted .dr ECDSA shares into the legacy tss-lib LocalPartySaveData
// type this CLI's existing Shamir/Feldman VSS reconstruction path already operates on.
func (s *ECDSASharesAndVaultId) ToECDSASaveData() ([]*ecdsa_keygen.LocalPartySaveData, error) {
	out := make([]*ecdsa_keygen.LocalPartySaveData, 0, len(s.Data))
	for _, share := range s.Data {
		if share == nil {
			return nil, fmt.Errorf("vault %s: empty share entry", s.VaultId)
		}
		pub, err := share.ECDSAPub.toCryptoECPoint("secp256k1")
		if err != nil {
			return nil, fmt.Errorf("vault %s: %w", s.VaultId, err)
		}
		out = append(out, &ecdsa_keygen.LocalPartySaveData{
			LocalSecrets: ecdsa_keygen.LocalSecrets{Xi: share.Xi, ShareID: share.ShareID},
			ECDSAPub:     pub,
		})
	}
	return out, nil
}

// ToEdDSASaveData converts decrypted .dr EdDSA shares into the legacy tss-lib LocalPartySaveData
// type this CLI's existing Shamir/Feldman VSS reconstruction path already operates on.
func (s *EdDSASharesAndVaultId) ToEdDSASaveData() ([]*eddsa_keygen.LocalPartySaveData, error) {
	out := make([]*eddsa_keygen.LocalPartySaveData, 0, len(s.Data))
	for _, share := range s.Data {
		if share == nil {
			return nil, fmt.Errorf("vault %s: empty share entry", s.VaultId)
		}
		pub, err := share.EDDSAPub.toCryptoECPoint("ed25519")
		if err != nil {
			return nil, fmt.Errorf("vault %s: %w", s.VaultId, err)
		}
		out = append(out, &eddsa_keygen.LocalPartySaveData{
			LocalSecrets: eddsa_keygen.LocalSecrets{Xi: share.Xi, ShareID: share.ShareID},
			EDDSAPub:     pub,
		})
	}
	return out, nil
}

// toCryptoECPoint converts a share's public key, which must be on the curve named want: an ECDSA
// share's key is a secp256k1 point and an EdDSA share's an ed25519 point.
func (p *ECPoint) toCryptoECPoint(want string) (*crypto.ECPoint, error) {
	if p == nil {
		return nil, fmt.Errorf("missing public key in .dr share")
	}
	if p.Curve != want {
		return nil, fmt.Errorf("share public key is on curve %q, expected %q", p.Curve, want)
	}
	curve, err := ResolveCurve(p.Curve)
	if err != nil {
		return nil, err
	}
	return crypto.NewECPoint(curve, p.Coords[0], p.Coords[1])
}
