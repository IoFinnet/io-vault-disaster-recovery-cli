// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/iofinnet/tss-lib/v4/tss"
	"github.com/stretchr/testify/require"
)

func encodedMobileECDSAShare(t *testing.T, vaultID string) string {
	t.Helper()
	curve := tss.S256()
	payload, err := json.Marshal(ECDSASharesAndVaultId{
		VaultId:   vaultID,
		Threshold: 1,
		Data: []*ECDSAShare{{
			Xi:      big.NewInt(1),
			ShareID: big.NewInt(2),
			ECDSAPub: &ECPoint{
				Curve:  "secp256k1",
				Coords: [2]*big.Int{curve.Params().Gx, curve.Params().Gy},
			},
		}},
	})
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(payload)
}

func TestParseMobileSharePayloadClassifiesPRAWNSOnly(t *testing.T) {
	payload, err := json.Marshal(MobileSharePayload{
		Threshold: 3,
		Shares: []MobileShare{{
			Algorithm: "PRAWNS",
			Curve:     "PqcLeanSphincsProfile",
			Data:      "opaque-data-is-not-decoded-by-classical-discovery",
		}},
	})
	require.NoError(t, err)

	parsed, err := ParseMobileSharePayload(payload)
	require.NoError(t, err)
	require.True(t, parsed.PRAWNSOnly)
	require.Empty(t, parsed.VaultId)
	require.Empty(t, parsed.ECDSA)
	require.Empty(t, parsed.EdDSA)
}

func TestParseMobileSharePayloadKeepsClassicalSharesInMixedPayload(t *testing.T) {
	payload, err := json.Marshal(MobileSharePayload{
		Threshold: 1,
		Shares: []MobileShare{
			{Algorithm: "PRAWNS", Curve: "PqcLeanSphincsProfile", Data: base64.StdEncoding.EncodeToString([]byte(`{"package":"opaque"}`))},
			{Algorithm: "ECDSA", Curve: "secp256k1", Data: encodedMobileECDSAShare(t, "classical-vault")},
		},
	})
	require.NoError(t, err)

	parsed, err := ParseMobileSharePayload(payload)
	require.NoError(t, err)
	require.False(t, parsed.PRAWNSOnly)
	require.Equal(t, "classical-vault", parsed.VaultId)
	require.Len(t, parsed.ECDSA, 1)
}
