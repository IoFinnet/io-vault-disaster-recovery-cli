// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"bytes"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/stretchr/testify/require"
)

func TestDecryptAndParse_RefusesDeepEnvelope(t *testing.T) {
	deep := `{"vaultId":` + strings.Repeat("[", limits.MaxJSONDepth+1) + strings.Repeat("]", limits.MaxJSONDepth+1) + `}`
	_, err := DecryptAndParse(nil, []byte(deep))
	require.ErrorIs(t, err, limits.ErrExceeded)
}

func TestDecryptFile_RefusesOversizedPEM(t *testing.T) {
	_, err := DecryptFile(bytes.Repeat([]byte("A"), limits.MaxPEMBytes+1), make([]byte, 2000))
	require.ErrorIs(t, err, limits.ErrExceeded)
}

func TestParseMobileSharePayload_RefusesDeepJSON(t *testing.T) {
	deep := `{"shares":` + strings.Repeat("[", limits.MaxJSONDepth+1) + strings.Repeat("]", limits.MaxJSONDepth+1) + `}`
	_, err := ParseMobileSharePayload([]byte(deep))
	require.ErrorIs(t, err, limits.ErrExceeded)
}

// Found by FuzzDecryptAndParsePayload: a payload whose share list holds null used to panic.
func TestToSaveData_NullShareEntry(t *testing.T) {
	_, err := (&ECDSASharesAndVaultId{Data: []*ECDSAShare{nil}, VaultId: "v"}).ToECDSASaveData()
	require.Error(t, err)
	_, err = (&EdDSASharesAndVaultId{Data: []*EdDSAShare{nil}, VaultId: "v"}).ToEdDSASaveData()
	require.Error(t, err)
}
