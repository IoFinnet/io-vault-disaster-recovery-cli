// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/stretchr/testify/require"
)

// fixtureSecret stands in for a share value. A test fails if it shows up in the output.
const fixtureSecret = "73120568390148726390187263901872639018726390187263901872639018726390"

// A .dr share whose value does not decode is reported without the value: math/big quotes the
// text it rejects, and that text is the share.
func TestCLI_MalformedShareIsNotPrinted(t *testing.T) {
	dir := t.TempDir()
	priv, privPEM := genMLKEMKeyPEM(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vs_priv.pem"), privPEM, 0o600))

	const vaultID = "cli-malformed-vault"
	payload := json.RawMessage(`{"Data":[{"Xi":"` + fixtureSecret + `z","ShareID":1}],"VaultId":"` + vaultID + `","Threshold":1}`)
	writeDRFile(t, dir, "device0.ecdsa.secp256k1.dr", priv.EncapsulationKey(),
		dr.FileEnvelope{VaultId: vaultID, RequestId: "keygen-1", Algo: "ECDSA", Curve: "secp256k1"}, payload)

	out, code := runCLI(t, dir, "-keys", "vs_priv.pem", "-vault-id", vaultID, "device0.ecdsa.secp256k1.dr")
	require.Equal(t, 1, code, out)
	require.Contains(t, out, "invalid ECDSA .dr payload")
	require.NotContains(t, out, fixtureSecret)
}
