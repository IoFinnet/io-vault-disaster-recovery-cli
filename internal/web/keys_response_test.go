// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/wif"
	"github.com/stretchr/testify/require"
)

// retainingWriter keeps the slice it is given rather than a copy, so a test can see whether the
// caller cleared it after the write.
type retainingWriter struct{ got [][]byte }

func (w *retainingWriter) Write(p []byte) (int, error) {
	w.got = append(w.got, p)
	return len(p), nil
}

func TestWriteRecoveryJSON_SameJSONAsEncoder(t *testing.T) {
	ecSK, err := hex.DecodeString("4cc05b1d3216da8ef91729744159019b25ea1ed5932e387199f1de6ff6667ac2")
	require.NoError(t, err)
	edSK := bytes.Repeat([]byte{0x07}, 32)

	base := RecoveryResult{
		Success:     true,
		Address:     "0xabc",
		XRPLAddress: "rXYZ",
		Warnings:    []string{`a "quoted" <warning> & é`},
		HDAddresses: []HDAddressResult{
			{Address: "a", Path: "m/0", PrivateKey: "00"},
			{Address: "b<&>", Path: "m/1", Algorithm: "ECDSA", Curve: "secp256k1", PublicKey: "02ab", PrivateKey: "c0ffee", WIF: "KxWif1"},
		},
		HDError: "row 3: \"bad\"\n",
	}
	for _, tc := range []struct {
		name string
		edSK []byte
	}{{"with EdDSA", edSK}, {"ECDSA only", nil}} {
		t.Run(tc.name, func(t *testing.T) {
			keys := newRecoveredKeys(ecSK, tc.edSK)
			var got bytes.Buffer
			require.NoError(t, writeRecoveryJSON(&got, base, keys))
			keys.wipe()

			want := base
			want.EcdsaPrivateKey = hex.EncodeToString(ecSK)
			want.TestnetWIF = wif.ToBitcoinWIF(ecSK, true, true)
			want.MainnetWIF = wif.ToBitcoinWIF(ecSK, false, true)
			if tc.edSK != nil {
				want.EddsaPrivateKey = hex.EncodeToString(tc.edSK)
			}
			var encoded bytes.Buffer
			require.NoError(t, json.NewEncoder(&encoded).Encode(want))
			require.Equal(t, encoded.String(), got.String())
		})
	}
}

// Every field of RecoveryResult and HDAddressResult, set and left empty, comes out as json.Encoder
// writes it. A field added to either struct and not to writeRecoveryJSON fails here.
func TestWriteRecoveryJSON_MatchesEncoderForEveryField(t *testing.T) {
	keyFields := map[string]bool{"EcdsaPrivateKey": true, "TestnetWIF": true, "MainnetWIF": true, "EddsaPrivateKey": true}
	var fill func(v reflect.Value, prefix string)
	fill = func(v reflect.Value, prefix string) {
		for i := 0; i < v.NumField(); i++ {
			f, name := v.Field(i), v.Type().Field(i).Name
			switch f.Kind() {
			case reflect.String:
				f.SetString("v" + prefix + name + "1")
			case reflect.Bool:
				f.SetBool(true)
			case reflect.Slice:
				f.Set(reflect.MakeSlice(f.Type(), 2, 2))
				for k := 0; k < 2; k++ {
					if e := f.Index(k); e.Kind() == reflect.Struct {
						fill(e, name)
					} else {
						e.SetString("w" + name)
					}
				}
			default:
				t.Fatalf("field %s has a kind the test does not fill: %s", name, f.Kind())
			}
		}
	}
	var full RecoveryResult
	fill(reflect.ValueOf(&full).Elem(), "")

	keys := recoveredKeys{
		ecdsaPrivateKey: []byte(full.EcdsaPrivateKey),
		testnetWIF:      []byte(full.TestnetWIF),
		mainnetWIF:      []byte(full.MainnetWIF),
		eddsaPrivateKey: []byte(full.EddsaPrivateKey),
	}
	result := full
	for name := range keyFields {
		reflect.ValueOf(&result).Elem().FieldByName(name).SetString("")
	}
	for _, tc := range []struct {
		name   string
		result RecoveryResult
		keys   recoveredKeys
		want   RecoveryResult
	}{
		{"every field set", result, keys, full},
		{"every field empty", RecoveryResult{}, recoveredKeys{}, RecoveryResult{}},
		{"empty HD fields", RecoveryResult{HDAddresses: []HDAddressResult{{}}}, recoveredKeys{}, RecoveryResult{HDAddresses: []HDAddressResult{{}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var want, got bytes.Buffer
			require.NoError(t, json.NewEncoder(&want).Encode(tc.want))
			require.NoError(t, writeRecoveryJSON(&got, tc.result, tc.keys))
			require.Equal(t, want.String(), got.String())
		})
	}
}

// Key text that JSON would have to escape is refused, and nothing is written.
func TestWriteRecoveryJSON_RefusesKeyTextNeedingEscapes(t *testing.T) {
	for _, tc := range []struct {
		result RecoveryResult
		keys   recoveredKeys
	}{
		{RecoveryResult{}, recoveredKeys{ecdsaPrivateKey: []byte(`ab"cd`)}},
		{RecoveryResult{HDAddresses: []HDAddressResult{{PrivateKey: `ab\cd`}}}, recoveredKeys{}},
		{RecoveryResult{HDAddresses: []HDAddressResult{{PrivateKey: "ab", WIF: "K<x"}}}, recoveredKeys{}},
	} {
		var got bytes.Buffer
		require.ErrorIs(t, writeRecoveryJSON(&got, tc.result, tc.keys), errKeyText)
		require.Zero(t, got.Len())
	}
}

func TestWriteRecoveryJSON_FailedRecoveryHasNoKeys(t *testing.T) {
	var got bytes.Buffer
	require.NoError(t, writeRecoveryJSON(&got, RecoveryResult{ErrorMessage: "nope"}, recoveredKeys{}))
	require.JSONEq(t, `{"success":false,"errorMessage":"nope"}`, got.String())
}

// The response buffer and the key text are cleared once the response is written.
func TestWriteRecoveryJSON_ClearsBuffers(t *testing.T) {
	keys := newRecoveredKeys(bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32))
	var w retainingWriter
	require.NoError(t, writeRecoveryJSON(&w, RecoveryResult{Success: true}, keys))
	require.Len(t, w.got, 1)
	require.Equal(t, make([]byte, len(w.got[0])), w.got[0], "response buffer was not cleared")

	keys.wipe()
	for _, b := range [][]byte{keys.ecdsaPrivateKey, keys.testnetWIF, keys.mainnetWIF, keys.eddsaPrivateKey} {
		require.NotEmpty(t, b)
		require.Equal(t, make([]byte, len(b)), b)
	}
}
