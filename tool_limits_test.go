// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/stretchr/testify/require"
)

// Input limits reached through the recovery pipeline, which the CLI and the browser UI share.

// sparseFile creates a file of size bytes that takes no disk space.
func sparseFile(t *testing.T, name string, size int64) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(size))
	require.NoError(t, f.Close())
	return path
}

func TestLimits_TotalInputSize(t *testing.T) {
	files := []ui.VaultsDataFile{
		{File: sparseFile(t, "a.json", limits.MaxTotalInputBytes/2+1), Mnemonics: mmV2},
		{File: sparseFile(t, "b.json", limits.MaxTotalInputBytes/2+1), Mnemonics: mmV2},
	}
	inputs, err := recoverypipeline.Discover(files, recoverypipeline.ErrorPresentation{})
	defer inputs.Close()
	require.ErrorIs(t, err, limits.ErrExceeded)
	require.Contains(t, err.Error(), "total size of the input files")
}

func TestLimits_OversizedFilesRefusedBeforeReading(t *testing.T) {
	_, privPEM := genMLKEMKeyPEM(t)
	for _, tc := range []struct {
		file  ui.VaultsDataFile
		keys  [][]byte
		limit string
	}{
		{ui.VaultsDataFile{File: sparseFile(t, "big.dr", limits.MaxDRFileBytes+1)}, [][]byte{privPEM}, "64 MiB"},
		{ui.VaultsDataFile{File: sparseFile(t, "big.json", limits.MaxJSONBackupBytes+1), Mnemonics: mmV2}, nil, "256 MiB"},
	} {
		_, _, err := recoverNoPanic(t, []ui.VaultsDataFile{tc.file}, "", tc.keys)
		require.ErrorIs(t, err, limits.ErrExceeded)
		require.Contains(t, err.Error(), filepath.Base(tc.file.File))
		require.Contains(t, err.Error(), tc.limit)
	}
}

func TestLimits_DeepJSONBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deep.json")
	deep := `{"vaults":` + strings.Repeat(`{"a":`, limits.MaxJSONDepth) + "1" + strings.Repeat("}", limits.MaxJSONDepth+1)
	require.NoError(t, os.WriteFile(path, []byte(deep), 0o600))

	_, _, err := recoverNoPanic(t, []ui.VaultsDataFile{{File: path, Mnemonics: mmV2}}, "", nil)
	require.ErrorIs(t, err, limits.ErrExceeded)
	require.Contains(t, err.Error(), "nesting depth")
}

func TestLimits_OversizedPrivateKeyFile(t *testing.T) {
	path := sparseFile(t, "key.pem", limits.MaxPEMBytes+1)
	_, err := readPrivateKeys([]string{path})
	require.ErrorIs(t, err, limits.ErrExceeded)
	require.Contains(t, err.Error(), "key.pem")
}
