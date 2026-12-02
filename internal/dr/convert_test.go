// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestToEdDSASaveDataRejectsIdentityPublicKey(t *testing.T) {
	shares := EdDSASharesAndVaultId{
		VaultId: "vault-1",
		Data: []*EdDSAShare{{
			Xi:      big.NewInt(1),
			ShareID: big.NewInt(2),
			EDDSAPub: &ECPoint{
				Curve:  "ed25519",
				Coords: [2]*big.Int{big.NewInt(0), big.NewInt(1)},
			},
		}},
	}

	_, err := shares.ToEdDSASaveData()
	require.ErrorContains(t, err, "identity element")
}
