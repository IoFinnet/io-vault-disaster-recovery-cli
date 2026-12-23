// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/vsbundletest"
	"github.com/stretchr/testify/require"
)

// recoverScenario runs the recovery pass on the scenario's bundles, as the CLI does after the
// vault was picked, and returns the recovered ECDSA key, the error and everything printed.
func recoverScenario(t *testing.T, s *vsbundletest.Scenario) (ecSK []byte, err error, out string) {
	t.Helper()
	var files []ui.VaultsDataFile
	for _, p := range s.WriteZips(t, t.TempDir()) {
		files = append(files, ui.VaultsDataFile{File: p})
	}
	out = captureStdout(t, func() {
		_, ecSK, _, _, _, err = runToolFiles(files, s.VaultID, 0, false, "", 0, "", "", [][]byte{s.KeyPEM})
	})
	return ecSK, err, out
}

func requireKey(t *testing.T, want *big.Int, got []byte) {
	t.Helper()
	require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(want)), hex.EncodeToString(got))
}

// A bundle written by each supported Virtual Signer manifest version is read through its
// manifest: the hashes match and currentRequestId agrees with the round the .dr links give, so
// nothing is reported.
func TestTool_VSBundle_SupportedManifestVersions(t *testing.T) {
	for _, version := range []int{2, 3, 4} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			s := vsbundletest.NewScenario(t, version)

			ecSK, err, out := recoverScenario(t, s)
			require.NoError(t, err, "output:\n%s", out)
			requireKey(t, s.Current.Secret, ecSK)
			require.NotContains(t, out, "[manifest.ignored]")
			require.NotContains(t, out, "[bundle.file-mismatch]")
			require.NotContains(t, out, "[bundle.file-problem]")
			require.NotContains(t, out, "[manifest.integrity]")
		})
	}
}

// A manifest this tool cannot read is reported with its reason, and the .dr files are still
// read without it. With unlinked rounds that leaves nothing to order them, so the run asks for
// -request-id.
func TestTool_VSBundle_ManifestNotUsedIsReported(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*vsbundletest.Manifest)
		reason string
	}{
		{"newer version", func(m *vsbundletest.Manifest) { m.FormatVersion = 5 }, "format version 5 is newer than this tool reads (2 to 4)"},
		{"older version", func(m *vsbundletest.Manifest) { m.FormatVersion = 1 }, "format version 1 is older than this tool reads"},
		{"malformed", func(m *vsbundletest.Manifest) { m.SignerID = "" }, "malformed bundle manifest: signerId is missing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := vsbundletest.NewUnlinkedScenario(t, 4)
			for i := range s.Manifests {
				tt.mutate(&s.Manifests[i])
			}

			_, err, out := recoverScenario(t, s)
			require.Error(t, err)
			require.Contains(t, err.Error(), "-request-id")
			require.Contains(t, out, "[manifest.ignored] backup-signer1.zip: ignoring manifest.json")
			require.Contains(t, out, "[manifest.ignored] backup-signer2.zip: ignoring manifest.json")
			require.Contains(t, out, tt.reason)
			require.Contains(t, out, "file hashes are not checked and the current request id is not known")
		})
	}

	t.Run("the round can still be named by hand", func(t *testing.T) {
		s := vsbundletest.NewUnlinkedScenario(t, 5)
		var files []ui.VaultsDataFile
		for _, p := range s.WriteZips(t, t.TempDir()) {
			files = append(files, ui.VaultsDataFile{File: p})
		}
		var (
			ecSK []byte
			err  error
		)
		out := captureStdout(t, func() {
			_, ecSK, _, _, _, err = runToolFiles(files, s.VaultID, 0, false, vsbundletest.CurrentRequestID, 2, "", "", [][]byte{s.KeyPEM})
		})
		require.NoError(t, err, "output:\n%s", out)
		requireKey(t, s.Current.Secret, ecSK)
		require.Contains(t, out, "[manifest.ignored]")
	})
}

// Two unlinked rounds that both have enough shares cannot be told apart from the files, and the
// manifest is not signed, so whichever round it names the run stops and asks for -request-id. The
// error names both rounds and the manifest's choice as a hint; -request-id then recovers either.
func TestTool_VSBundle_UnlinkedRoundsNeedRequestID(t *testing.T) {
	candidates := fmt.Sprintf("(candidates: %s, %s)", vsbundletest.OldRequestID, vsbundletest.CurrentRequestID)
	for _, hint := range []string{vsbundletest.OldRequestID, vsbundletest.CurrentRequestID} {
		t.Run("manifest names "+hint, func(t *testing.T) {
			s := vsbundletest.NewUnlinkedScenario(t, 4)
			for i := range s.Manifests {
				s.Manifests[i].Vaults[0].CurrentRequestID = hint
			}

			ecSK, err, out := recoverScenario(t, s)
			require.Error(t, err, "output:\n%s", out)
			require.Empty(t, ecSK)
			require.Contains(t, err.Error(), recoverypipeline.ErrAmbiguousRootRequestID.Error())
			require.Contains(t, err.Error(), candidates)
			require.Contains(t, err.Error(), "the bundle manifest suggests "+hint)
			require.Contains(t, err.Error(), "specify -request-id")
		})
	}

	rounds := map[string]func(*vsbundletest.Scenario) *big.Int{
		vsbundletest.OldRequestID:     func(s *vsbundletest.Scenario) *big.Int { return s.Old.Secret },
		vsbundletest.CurrentRequestID: func(s *vsbundletest.Scenario) *big.Int { return s.Current.Secret },
	}
	for requestID, secret := range rounds {
		t.Run("-request-id "+requestID, func(t *testing.T) {
			s := vsbundletest.NewUnlinkedScenario(t, 4)
			var files []ui.VaultsDataFile
			for _, p := range s.WriteZips(t, t.TempDir()) {
				files = append(files, ui.VaultsDataFile{File: p})
			}
			var (
				ecSK []byte
				err  error
			)
			out := captureStdout(t, func() {
				_, ecSK, _, _, _, err = runToolFiles(files, s.VaultID, 0, false, requestID, 0, "", "", [][]byte{s.KeyPEM})
			})
			require.NoError(t, err, "output:\n%s", out)
			requireKey(t, secret(s), ecSK)
		})
	}
}

// With linked rounds the files decide. A manifest naming the older round is reported and does
// not change the choice.
func TestTool_VSBundle_ManifestNamingOlderRoundIsReported(t *testing.T) {
	s := vsbundletest.NewScenario(t, 4)
	for i := range s.Manifests {
		s.Manifests[i].Vaults[0].CurrentRequestID = vsbundletest.OldRequestID
	}

	ecSK, err, out := recoverScenario(t, s)
	require.NoError(t, err, "output:\n%s", out)
	requireKey(t, s.Current.Secret, ecSK)
	require.Contains(t, out, "[reshare.manifest-disagrees]")
}

// A file that no longer matches its manifest entry is reported and kept: decryption decides
// whether it is usable.
func TestTool_VSBundle_HashMismatch(t *testing.T) {
	t.Run("still decrypts", func(t *testing.T) {
		s := vsbundletest.NewScenario(t, 4)
		f := &s.Manifests[0].Vaults[0].Files[1]
		// The same share encrypted again: different bytes, still a valid file.
		f.ArchiveData = s.Current.ShareFile(t, s.Key.EncapsulationKey(), 0, s.VaultID, s.Manifests[0].SignerID,
			vsbundletest.CurrentRequestID, s.CurrentPrevious).Data

		ecSK, err, out := recoverScenario(t, s)
		require.NoError(t, err, "output:\n%s", out)
		requireKey(t, s.Current.Secret, ecSK)
		require.Contains(t, out, fmt.Sprintf("[bundle.file-mismatch] backup-signer1.zip: %q does not match its manifest entry", f.Path))
		require.Contains(t, out, "sha256 differs")
		require.NotContains(t, out, "[manifest.ignored]")
	})

	t.Run("does not decrypt", func(t *testing.T) {
		s := vsbundletest.NewScenario(t, 4)
		other, _ := vsbundletest.NewKey(t)
		f := &s.Manifests[0].Vaults[0].Files[1]
		f.ArchiveData = s.Current.ShareFile(t, other.EncapsulationKey(), 0, s.VaultID, s.Manifests[0].SignerID,
			vsbundletest.CurrentRequestID, s.CurrentPrevious).Data

		_, err, out := recoverScenario(t, s)
		require.Error(t, err)
		require.Contains(t, err.Error(), "wrong private key or corrupted file")
		// Shown with the error, since it explains it.
		require.Contains(t, out, "[bundle.file-mismatch] backup-signer1.zip")
		require.Contains(t, out, f.Path)
	})
}

// What the signer recorded at backup time — file problems and, from version 4, its
// share-integrity findings — is shown, and does not stop the recovery.
func TestTool_VSBundle_SignerFindingsAreReported(t *testing.T) {
	s := vsbundletest.NewScenario(t, 4)
	m := &s.Manifests[1]
	m.IntegrityStatus = "degraded"
	m.ContentsVerified = false
	m.ContentsError = "share verification timed out"
	m.Vaults[0].Integrity = "corrupt_share"
	m.Vaults[0].Files[1].Problems = []string{"main-storage-copy-differs"}
	tooLarge := vsbundletest.File{
		Path:         fmt.Sprintf("dr/%s/%s/oversized.ecdsa.secp256k1.dr", s.VaultID, m.SignerID),
		Problems:     []string{"file-too-large"},
		NotInArchive: true,
	}
	m.Vaults[0].Files = append(m.Vaults[0].Files, tooLarge)

	ecSK, err, out := recoverScenario(t, s)
	require.NoError(t, err, "output:\n%s", out)
	requireKey(t, s.Current.Secret, ecSK)

	require.Contains(t, out, "[manifest.integrity] backup-signer2.zip: the signer could not verify that its live shares decrypt when this backup was made (share verification timed out)")
	require.Contains(t, out, "(integrity corrupt_share)")
	require.Contains(t, out, fmt.Sprintf("(vault %s)", s.VaultID))
	require.Contains(t, out, "[bundle.file-problem] backup-signer2.zip")
	require.Contains(t, out, "main-storage-copy-differs (the signer held a different copy of it in main storage)")
	require.Contains(t, out, "file-too-large")
	// The signer left that file out on purpose; its absence is not a mismatch.
	require.NotContains(t, out, "[bundle.file-mismatch]")
	require.NotContains(t, out, "[manifest.ignored]")
}
