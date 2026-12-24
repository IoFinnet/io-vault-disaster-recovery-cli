// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	"github.com/iofinnet/tss-lib/v3/tss"
	"github.com/stretchr/testify/require"
)

// recordWipedInts routes wipeInt through a recorder that keeps the value each integer held, and
// the integer itself, to check it is zero afterwards.
func recordWipedInts(t *testing.T) *[][2]*big.Int {
	t.Helper()
	var calls [][2]*big.Int
	orig := wipeInt
	wipeInt = func(x *big.Int) {
		if x != nil {
			calls = append(calls, [2]*big.Int{new(big.Int).Set(x), x})
		}
		orig(x)
	}
	t.Cleanup(func() { wipeInt = orig })
	return &calls
}

func wipedValue(t *testing.T, calls [][2]*big.Int, v int64) bool {
	t.Helper()
	for _, c := range calls {
		if c[0].Int64() == v {
			require.Zero(t, c[1].Sign())
			return true
		}
	}
	return false
}

// When a later share of a .dr payload does not decode, the shares decoded before it are cleared.
func TestDecryptAndParse_WipesPartialSharesOnError(t *testing.T) {
	for _, algo := range []string{"ECDSA", "EDDSA"} {
		t.Run(algo, func(t *testing.T) {
			payload := `{"Data":[{"Xi":424242,"ShareID":1},{"Xi":"bad","ShareID":2}],"VaultId":"vault-1","Threshold":2}`
			privPEM, file := envelopeForTest(t, []byte(payload), algo, nil)
			calls := recordWipedInts(t)
			_, err := DecryptAndParse(privPEM, file)
			require.Error(t, err)
			require.True(t, wipedValue(t, *calls, 424242), "the decoded share was not wiped")
		})
	}
}

func TestParseMobileSharePayload_WipesPartialSharesOnError(t *testing.T) {
	s256, ed := tss.S256().Params(), tss.Edwards().Params()
	goodECDSA := fmt.Sprintf(`{"Data":[{"Xi":111,"ShareID":2,"ECDSAPub":{"Curve":"secp256k1","Coords":[%s,%s]}}],"VaultId":"vault-1","Threshold":2}`, s256.Gx, s256.Gy)
	goodEdDSA := fmt.Sprintf(`{"Data":[{"Xi":222,"ShareID":2,"EDDSAPub":{"Curve":"ed25519","Coords":[%s,%s]}}],"VaultId":"vault-1","Threshold":2}`, ed.Gx, ed.Gy)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

	for name, tc := range map[string]struct {
		last MobileShare
		want []int64
	}{
		// The last share fails to decode after its first value was read.
		"malformed share": {MobileShare{Algorithm: "ECDSA", Data: b64(`{"Data":[{"Xi":333,"ShareID":1},{"Xi":"bad"}],"VaultId":"vault-1"}`)}, []int64{111, 222, 333}},
		// The last share decodes but cannot be converted (no public key).
		"conversion fails": {MobileShare{Algorithm: "EDDSA", Data: b64(`{"Data":[{"Xi":333,"ShareID":1}],"VaultId":"vault-1"}`)}, []int64{111, 222, 333}},
		// The last share belongs to another vault.
		"other vault":       {MobileShare{Algorithm: "ECDSA", Data: b64(fmt.Sprintf(`{"Data":[{"Xi":333,"ShareID":3,"ECDSAPub":{"Curve":"secp256k1","Coords":[%s,%s]}}],"VaultId":"vault-2"}`, s256.Gx, s256.Gy))}, []int64{111, 222, 333}},
		"unknown algorithm": {MobileShare{Algorithm: "RSA", Data: b64(`{}`)}, []int64{111, 222}},
	} {
		t.Run(name, func(t *testing.T) {
			payload, err := json.Marshal(MobileSharePayload{Threshold: 2, Shares: []MobileShare{
				{Algorithm: "ECDSA", Curve: "secp256k1", Data: b64(goodECDSA)},
				{Algorithm: "EDDSA", Curve: "ed25519", Data: b64(goodEdDSA)},
				tc.last,
			}})
			require.NoError(t, err)
			calls := recordWipedInts(t)
			_, err = ParseMobileSharePayload(payload)
			require.Error(t, err)
			for _, v := range tc.want {
				require.True(t, wipedValue(t, *calls, v), "share value %d was not wiped", v)
			}
		})
	}

	// On success nothing is cleared: the shares are returned.
	payload, err := json.Marshal(MobileSharePayload{Threshold: 2, Shares: []MobileShare{{Algorithm: "ECDSA", Data: b64(goodECDSA)}}})
	require.NoError(t, err)
	calls := recordWipedInts(t)
	parsed, err := ParseMobileSharePayload(payload)
	require.NoError(t, err)
	require.Empty(t, *calls)
	require.Equal(t, int64(111), parsed.ECDSA[0].Xi.Int64())
}
