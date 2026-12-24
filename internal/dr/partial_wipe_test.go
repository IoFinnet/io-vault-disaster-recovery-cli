// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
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

// A mobile share that is nested too deeply, or names an unknown algorithm, is refused, and its
// decoded bytes are cleared all the same. Errors name the share's position, never its content.
func TestParseMobileSharePayload_ClearsRefusedShareBytes(t *testing.T) {
	tooDeep := []byte(strings.Repeat("[", limits.MaxJSONDepth+1) + `"deep-share-marker"` + strings.Repeat("]", limits.MaxJSONDepth+1))
	unknown := []byte(`{"unknown-algorithm-marker":1}`)
	for name, tc := range map[string]struct {
		share   MobileShare
		raw     []byte
		errText string
	}{
		"too deep":          {MobileShare{Algorithm: "ECDSA", Data: base64.StdEncoding.EncodeToString(tooDeep)}, tooDeep, "a mobile share (share 1 of 1)"},
		"too deep EdDSA":    {MobileShare{Algorithm: "EDDSA", Data: base64.StdEncoding.EncodeToString(tooDeep)}, tooDeep, "a mobile share (share 1 of 1)"},
		"unknown algorithm": {MobileShare{Algorithm: "RSA", Data: base64.StdEncoding.EncodeToString(unknown)}, unknown, "share 1 of 1"},
	} {
		t.Run(name, func(t *testing.T) {
			payload, err := json.Marshal(MobileSharePayload{Threshold: 2, Shares: []MobileShare{tc.share}})
			require.NoError(t, err)
			calls := recordWipes(t)
			_, err = ParseMobileSharePayload(payload)
			require.ErrorContains(t, err, tc.errText)
			require.NotContains(t, err.Error(), "marker")
			require.True(t, wipedContent(*calls, tc.raw), "the refused share's bytes were not cleared")
			requireAllZero(t, *calls)
		})
	}
}

// A share that does not decode is reported with its position in the payload.
func TestParseMobileSharePayload_ErrorNamesSharePosition(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	s256 := tss.S256().Params()
	good := fmt.Sprintf(`{"Data":[{"Xi":111,"ShareID":2,"ECDSAPub":{"Curve":"secp256k1","Coords":[%s,%s]}}],"VaultId":"vault-1"}`, s256.Gx, s256.Gy)
	payload, err := json.Marshal(MobileSharePayload{Shares: []MobileShare{
		{Algorithm: "ECDSA", Data: b64(good)},
		{Algorithm: "EDDSA", Data: b64(`{"Data":[{"Xi":"987654321z"}]}`)},
	}})
	require.NoError(t, err)
	_, err = ParseMobileSharePayload(payload)
	require.ErrorContains(t, err, "invalid EdDSA mobile share payload (share 2 of 2)")
	require.NotContains(t, err.Error(), "987654321")

	// Shares that decode but are refused afterwards are named the same way.
	for name, tc := range map[string]struct {
		second  MobileShare
		errText string
	}{
		"empty ECDSA entry":    {MobileShare{Algorithm: "ECDSA", Data: b64(`{"Data":[null],"VaultId":"vault-1"}`)}, "invalid ECDSA mobile share (share 2 of 2): vault vault-1: empty share entry"},
		"empty EdDSA entry":    {MobileShare{Algorithm: "EDDSA", Data: b64(`{"Data":[null],"VaultId":"vault-1"}`)}, "invalid EdDSA mobile share (share 2 of 2): vault vault-1: empty share entry"},
		"no vault id":          {MobileShare{Algorithm: "ECDSA", Curve: "secp256k1", Data: b64(`{"Data":[]}`)}, "mobile share (ECDSA/secp256k1, share 2 of 2) does not carry a vault id"},
		"disagreeing vault id": {MobileShare{Algorithm: "ECDSA", Data: b64(`{"Data":[],"VaultId":"vault-2"}`)}, "mobile share payload carries disagreeing vault ids (vault-1 vs vault-2, share 2 of 2)"},
	} {
		t.Run(name, func(t *testing.T) {
			payload, err := json.Marshal(MobileSharePayload{Shares: []MobileShare{{Algorithm: "ECDSA", Data: b64(good)}, tc.second}})
			require.NoError(t, err)
			_, err = ParseMobileSharePayload(payload)
			require.EqualError(t, err, tc.errText)
		})
	}
}
