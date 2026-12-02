//go:build windows

// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqqualification

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func requireOwnerOnlyWindowsACL(t *testing.T, path string) {
	t.Helper()
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	owner, _, err := descriptor.Owner()
	require.NoError(t, err)
	require.True(t, owner.Equals(current.User.Sid))
	control, _, err := descriptor.Control()
	require.NoError(t, err)
	require.NotZero(t, control&windows.SE_DACL_PROTECTED)
	dacl, _, err := descriptor.DACL()
	require.NoError(t, err)
	require.NotNil(t, dacl)
	require.Equal(t, uint16(1), dacl.AceCount)
	var ace *windows.ACCESS_ALLOWED_ACE
	require.NoError(t, windows.GetAce(dacl, 0, &ace))
	require.Equal(t, uint8(windows.ACCESS_ALLOWED_ACE_TYPE), ace.Header.AceType)
	aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	require.True(t, aceSID.Equals(current.User.Sid))
}

func grantWindowsEveryoneEvidenceAccess(t *testing.T, path string) {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
	require.NoError(t, err)
	dacl, _, err := descriptor.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil))
}

func TestWindowsEvidenceRejectsDirectoryWithBroadACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "insecure-evidence")
	require.NoError(t, os.Mkdir(dir, 0o700))
	grantWindowsEveryoneEvidenceAccess(t, dir)

	err := WriteEvidence(filepath.Join(dir, "attempt.json"), &Evidence{
		SchemaVersion: EvidenceVersion, Task: "PQ-E16-T06", Status: "started",
	})
	require.ErrorContains(t, err, "principal other than its owner")
}

func TestWindowsEvidenceDirectoryAndFileHaveOwnerOnlyACLs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private", "evidence")
	path := filepath.Join(dir, "attempt.json")
	require.NoError(t, WriteEvidence(path, &Evidence{
		SchemaVersion: EvidenceVersion, Task: "PQ-E16-T06", Status: "started",
	}))
	requireOwnerOnlyWindowsACL(t, dir)
	requireOwnerOnlyWindowsACL(t, path)

	require.NoError(t, ReplaceEvidence(path, &Evidence{
		SchemaVersion: EvidenceVersion, Task: "PQ-E16-T06", Status: "passed",
	}))
	requireOwnerOnlyWindowsACL(t, path)
	contents, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(contents), `"status": "passed"`)
}
