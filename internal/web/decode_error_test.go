// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"encoding/json"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/vsbundletest"
	"github.com/stretchr/testify/require"
)

// fixtureSecret stands in for a share value. A test fails if it shows up in a response.
const fixtureSecret = "73120568390148726390187263901872639018726390187263901872639018726390"

// A .dr share whose value does not decode is reported to the page without the value.
func TestRecover_MalformedShareIsNotInErrorMessage(t *testing.T) {
	priv, keyPEM := vsbundletest.NewKey(t)
	const vaultID = "web-malformed-vault"
	payload := json.RawMessage(`{"Data":[{"Xi":"` + fixtureSecret + `z","ShareID":1}],"VaultId":"` + vaultID + `","Threshold":1}`)
	file := vsbundletest.DRFile(t, priv.EncapsulationKey(),
		dr.FileEnvelope{VaultId: vaultID, RequestId: "keygen-1", Algo: "ECDSA", Curve: "secp256k1"}, payload)

	srv := newTestServer(t)
	rec := postForm(t, srv, "/api/recover", []formFile{
		{field: "files", path: "device0.ecdsa.secp256k1.dr", data: file},
		{field: "privateKeyFile", path: "private.pem", data: keyPEM},
	}, map[string]string{"vaultId": vaultID})
	require.NotContains(t, rec.Body.String(), fixtureSecret)

	var res RecoveryResult
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res), rec.Body.String())
	require.False(t, res.Success)
	require.Contains(t, res.ErrorMessage, "invalid ECDSA .dr payload")
}
