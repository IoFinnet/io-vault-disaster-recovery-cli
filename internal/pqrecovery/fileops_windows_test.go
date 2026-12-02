//go:build windows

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
	"golang.org/x/sys/windows"
)

func grantWindowsEveryoneFullControl(t *testing.T, path string) {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
	require.NoError(t, err)
	dacl, _, err := descriptor.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil))
}

func TestWindowsPrivateCreationAndACLValidation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private", "nested")
	require.NoError(t, ensurePrivateDir(dir))
	require.NoError(t, validatePrivateDir(dir))

	file, err := createPrivateTemp(dir, ".prawns-tmp-*")
	require.NoError(t, err)
	path := file.Name()
	_, err = file.Write([]byte("secret"))
	require.NoError(t, err)
	require.NoError(t, file.Close())
	require.NoError(t, validatePrivateFile(path, "temporary recovery file"))

	grantWindowsEveryoneFullControl(t, path)
	require.ErrorContains(t, validatePrivateFile(path, "temporary recovery file"), "principal")
}

func TestWindowsRejectsInsecureExportBeforeAuthorityAcquisition(t *testing.T) {
	exportDir := filepath.Join(t.TempDir(), "insecure-export")
	require.NoError(t, os.Mkdir(exportDir, 0o700))
	grantWindowsEveryoneFullControl(t, exportDir)

	authority := new(fakeAuthority)
	plan := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan.PublicKey}
	opts := runOptions(t.TempDir(), authority, signer)
	opts.ExportPath = filepath.Join(exportDir, "signed.raw")
	_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
	require.ErrorContains(t, err, "state directory")
	require.Zero(t, authority.acquires)
	require.Empty(t, signer.calls())
}

func TestWindowsRejectsInsecureStateBeforeAuthorityAcquisition(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "insecure-state")
	require.NoError(t, os.Mkdir(dir, 0o700))
	grantWindowsEveryoneFullControl(t, dir)

	authority := new(fakeAuthority)
	plan := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan.PublicKey}
	opts := Options{
		JournalPath:      filepath.Join(dir, "authority.json"),
		ExportPath:       filepath.Join(dir, "signed.raw"),
		Authority:        authority,
		FirstUseEvidence: []byte("root-proof"),
		Signer:           signer,
		Verify:           testVerify,
	}
	_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
	require.ErrorContains(t, err, "state directory")
	require.Zero(t, authority.acquires)
	require.Empty(t, signer.calls())
}
