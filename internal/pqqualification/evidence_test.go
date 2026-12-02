// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !windows

package pqqualification

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWriteEvidenceCreatesPrivateFileAndRefusesOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	require.NoError(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "evidence.json")
	require.NoError(t, WriteEvidence(path, &Evidence{SchemaVersion: EvidenceVersion, Task: "PQ-E16-T06"}))
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	require.Error(t, WriteEvidence(path, &Evidence{}))
}

func TestReplaceEvidenceIsAtomicAndPreservesStartedEvidenceOnEncodingFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	path := filepath.Join(dir, "evidence.json")
	started := &Evidence{SchemaVersion: EvidenceVersion, Task: "PQ-E16-T06", Status: "started"}
	require.NoError(t, WriteEvidence(path, started))
	startedBytes, err := os.ReadFile(path)
	require.NoError(t, err)

	invalid := &Evidence{
		SchemaVersion: EvidenceVersion, Task: "PQ-E16-T06", Status: "failed",
		Receipt: &ReceiptEvidence{Raw: json.RawMessage("{")},
	}
	require.Error(t, ReplaceEvidence(path, invalid))
	unchanged, err := os.ReadFile(path)
	require.NoError(t, err)
	require.True(t, bytes.Equal(startedBytes, unchanged))

	final := &Evidence{SchemaVersion: EvidenceVersion, Task: "PQ-E16-T06", Status: "passed"}
	require.NoError(t, ReplaceEvidence(path, final))
	finalBytes, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(finalBytes), `"status": "passed"`)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestWriteEvidenceRejectsPublicDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "public")
	require.NoError(t, os.Mkdir(dir, 0o755))
	err := WriteEvidence(filepath.Join(dir, "evidence.json"), &Evidence{})
	require.ErrorContains(t, err, "group or other")
}
