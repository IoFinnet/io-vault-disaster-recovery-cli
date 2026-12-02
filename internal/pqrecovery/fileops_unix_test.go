//go:build !windows

// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqrecovery

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUnixStateAndExportModes(t *testing.T) {
	authority := new(fakeAuthority)
	plan := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan.PublicKey}
	opts := runOptions(t.TempDir(), authority, signer)

	_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
	require.NoError(t, err)
	for _, path := range []string{opts.JournalPath, opts.ExportPath, opts.ExportPath + ".txhash"} {
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}
	info, err := os.Stat(filepath.Dir(opts.JournalPath))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}

func TestUnixRejectsBroadStateAndExportPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.ErrorContains(t, validatePrivateDir(dir), "group or other")

	path := filepath.Join(t.TempDir(), "export.raw")
	require.NoError(t, os.WriteFile(path, []byte("secret"), 0o644))
	require.ErrorContains(t, validatePrivateFile(path, "export target"), "group or other")

	exportDir := filepath.Join(t.TempDir(), "insecure-export")
	require.NoError(t, os.Mkdir(exportDir, 0o755))
	authority := new(fakeAuthority)
	plan := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan.PublicKey}
	opts := runOptions(t.TempDir(), authority, signer)
	opts.ExportPath = filepath.Join(exportDir, "signed.raw")
	_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
	require.ErrorContains(t, err, "group or other")
	require.Zero(t, authority.acquires)
	require.Empty(t, signer.calls())
}
