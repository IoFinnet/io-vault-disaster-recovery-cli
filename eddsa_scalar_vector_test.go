// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/decred/dcrd/dcrec/edwards/v2"
	"github.com/stretchr/testify/require"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/reconstruct"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/solana"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/xrpl"
)

// scalarVector is one entry of scripts/testdata/synthetic-eddsa-vector.json. The same file is read by
// the tests of the SOL and XRP scripts, so both sides agree on which address a recovered scalar holds.
type scalarVector struct {
	Name          string `json:"name"`
	Scalar        string `json:"scalar"`
	PublicKey     string `json:"publicKey"`
	XRPAddress    string `json:"xrpAddress"`
	SolanaAddress string `json:"solanaAddress"`
}

// TestEdDSAScalarVector_MatchesRecoveryOutput derives the public key and the XRP and Solana addresses
// from each synthetic scalar the same way main.go and the web UI print them after a recovery.
func TestEdDSAScalarVector_MatchesRecoveryOutput(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("scripts", "testdata", "synthetic-eddsa-vector.json"))
	require.NoError(t, err)

	var file struct {
		Keys []scalarVector `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.NotEmpty(t, file.Keys)

	for _, v := range file.Keys {
		t.Run(v.Name, func(t *testing.T) {
			sk, err := hex.DecodeString(v.Scalar)
			require.NoError(t, err)

			pk, err := reconstruct.EdDSAPublicKey(sk)
			require.NoError(t, err)
			_, oldPK, err := edwards.PrivKeyFromScalar(sk)
			require.NoError(t, err)
			require.Equal(t, oldPK.SerializeCompressed(), pk.SerializeCompressed())
			pub := pk.SerializeCompressed()
			require.Equal(t, v.PublicKey, hex.EncodeToString(pub))

			xrpAddr, err := xrpl.DeriveXRPLAddress(pub)
			require.NoError(t, err)
			require.Equal(t, v.XRPAddress, xrpAddr)

			solAddr, err := solana.DeriveSolanaAddress(pub)
			require.NoError(t, err)
			require.Equal(t, v.SolanaAddress, solAddr)
		})
	}
}
