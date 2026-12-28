// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"testing"

	"github.com/iofinnet/tss-lib/v3/tss"
	"github.com/stretchr/testify/require"
)

// wiped is one call to wipe: the slice itself, to check it is zero afterwards, and a copy of what
// it held, to tell which buffer it was.
type wiped struct {
	buf, before []byte
}

// recordWipes routes wipe through a recorder for the rest of the test.
func recordWipes(t *testing.T) *[]wiped {
	t.Helper()
	var calls []wiped
	orig := wipe
	wipe = func(b []byte) {
		calls = append(calls, wiped{buf: b, before: bytes.Clone(b)})
		orig(b)
	}
	t.Cleanup(func() { wipe = orig })
	return &calls
}

func wipedContent(calls []wiped, content []byte) bool {
	for _, c := range calls {
		if bytes.Equal(c.before, content) {
			return true
		}
	}
	return false
}

func requireAllZero(t *testing.T, calls []wiped) {
	t.Helper()
	for i, c := range calls {
		require.Equalf(t, make([]byte, len(c.buf)), c.buf, "wiped buffer %d is not zero", i)
	}
}

func TestDecryptAndParse_WipesKeyMaterialAndPlaintext(t *testing.T) {
	priv, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	privPEM := mlkemPrivateKeyPEM(t, priv.Bytes())
	block, _ := pem.Decode(privPEM)
	require.NotNil(t, block)

	payload := []byte(ecdsaPayloadJSON)
	file, err := json.Marshal(FileEnvelope{
		VaultId: "vault-1", RequestId: "req-1", Algo: "ECDSA", Curve: "secp256k1",
		DataB64: base64.StdEncoding.EncodeToString(encryptForTest(t, priv.EncapsulationKey(), payload)),
	})
	require.NoError(t, err)

	calls := recordWipes(t)
	parsed, err := DecryptAndParse(privPEM, file)
	require.NoError(t, err)
	require.Equal(t, "vault-1", parsed.ECDSA.VaultId)

	require.True(t, wipedContent(*calls, priv.Bytes()), "ML-KEM seed was not wiped")
	require.True(t, wipedContent(*calls, block.Bytes), "decoded private key DER was not wiped")
	require.True(t, wipedContent(*calls, payload), "decrypted payload was not wiped")
	sharedSecret := false
	for _, c := range *calls {
		sharedSecret = sharedSecret || len(c.buf) == mlkem.SharedKeySize
	}
	require.True(t, sharedSecret, "ML-KEM shared secret was not wiped")
	requireAllZero(t, *calls)

	// The caller's PEM is the caller's to clear; DecryptFile must leave it intact.
	require.Equal(t, mlkemPrivateKeyPEM(t, priv.Bytes()), privPEM)
}

func TestDecryptFile_WipesKeyMaterialOnFailure(t *testing.T) {
	priv, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	privPEM := mlkemPrivateKeyPEM(t, priv.Bytes())

	ct := encryptForTest(t, priv.EncapsulationKey(), []byte("payload"))
	ct[len(ct)-1] ^= 0xff // break the GCM tag

	calls := recordWipes(t)
	_, err = DecryptFile(privPEM, ct)
	require.Error(t, err)
	require.True(t, wipedContent(*calls, priv.Bytes()), "ML-KEM seed was not wiped on the error path")
	requireAllZero(t, *calls)
}

func TestParseMobileSharePayload_WipesDecodedShares(t *testing.T) {
	// Each share needs a public key on its curve; the generator point is enough here.
	s256, ed := tss.S256().Params(), tss.Edwards().Params()
	ecdsa := []byte(fmt.Sprintf(`{"Data":[{"Xi":1,"ShareID":2,"ECDSAPub":{"Curve":"secp256k1","Coords":[%s,%s]}}],"VaultId":"vault-1","Threshold":2}`, s256.Gx, s256.Gy))
	eddsa := []byte(fmt.Sprintf(`{"Data":[{"Xi":3,"ShareID":2,"EDDSAPub":{"Curve":"ed25519","Coords":[%s,%s]}}],"VaultId":"vault-1","Threshold":2}`, ed.Gx, ed.Gy))
	payload, err := json.Marshal(MobileSharePayload{Threshold: 2, Shares: []MobileShare{
		{Algorithm: "ECDSA", Curve: "secp256k1", Data: base64.StdEncoding.EncodeToString(ecdsa)},
		{Algorithm: "EDDSA", Curve: "ed25519", Data: base64.StdEncoding.EncodeToString(eddsa)},
	}})
	require.NoError(t, err)

	calls := recordWipes(t)
	parsed, err := ParseMobileSharePayload(payload)
	require.NoError(t, err)
	require.Len(t, parsed.ECDSA, 1)
	require.Len(t, parsed.EdDSA, 1)
	require.True(t, wipedContent(*calls, ecdsa), "decoded ECDSA share JSON was not wiped")
	require.True(t, wipedContent(*calls, eddsa), "decoded EdDSA share JSON was not wiped")
	requireAllZero(t, *calls)
}

// A share whose base64 breaks after valid data is refused, and the part decoded before the bad
// character is cleared.
func TestParseMobileSharePayload_WipesPartialDecode(t *testing.T) {
	share := []byte(`{"Data":[{"Xi":424242424242,"ShareID":2}],"VaultId":"vault-1","Threshold":2}`)
	payload, err := json.Marshal(MobileSharePayload{Threshold: 2, Shares: []MobileShare{
		{Algorithm: "ECDSA", Curve: "secp256k1", Data: base64.StdEncoding.EncodeToString(share) + "!!!!"},
	}})
	require.NoError(t, err)

	calls := recordWipes(t)
	_, err = ParseMobileSharePayload(payload)
	require.ErrorContains(t, err, "invalid base64")
	found := false
	for _, c := range *calls {
		if bytes.Contains(c.before, share[:len(share)-3]) {
			found = true
			require.Equal(t, make([]byte, len(c.buf)), c.buf, "the partly decoded share is not zero")
		}
	}
	require.True(t, found, "the partly decoded share was not wiped")
}
