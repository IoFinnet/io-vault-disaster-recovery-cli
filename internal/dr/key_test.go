// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/vsbundletest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckPrivateKeyPEM(t *testing.T) {
	_, good := vsbundletest.NewKey(t)
	require.NoError(t, dr.CheckPrivateKeyPEM(good))

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(ecKey)
	require.NoError(t, err)
	otherAlgorithm := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	for name, tc := range map[string]struct {
		pem  []byte
		want string
	}{
		"not PEM":        {[]byte("hello"), "not a PEM file"},
		"empty":          {nil, "not a PEM file"},
		"garbage DER":    {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}), "not an ML-KEM-768 private key"},
		"another key":    {otherAlgorithm, "not an ML-KEM-768 private key"},
		"over the limit": {[]byte(strings.Repeat("a", limits.MaxPEMBytes+1)), "limit"},
	} {
		t.Run(name, func(t *testing.T) {
			err := dr.CheckPrivateKeyPEM(tc.pem)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}
