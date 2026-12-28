// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/vsbundletest"
	"github.com/stretchr/testify/require"
)

func TestWarningLines(t *testing.T) {
	warnings := []recoverypipeline.Warning{
		{Code: recoverypipeline.WarningReshareFallback, Message: "fell back to older reshare r1", VaultID: "v1"},
		{Code: recoverypipeline.WarningDuplicateArtifact, Message: "byte-identical copy", SourceID: "/tmp/upload-1/a.json"},
		{Code: recoverypipeline.WarningBundleEntryIgnored, Message: "entry ignored", SourceID: "/tmp/upload-2/bundle.zip"},
		{Code: recoverypipeline.WarningManifestIgnored, Message: "ignoring manifest.json (reason)", SourceID: "/tmp/upload-2/bundle.zip"},
	}

	require.Equal(t, []string{
		"[reshare.fallback-older] fell back to older reshare r1 (vault v1)",
		"[bundle.entry-ignored] bundle.zip: entry ignored",
		"[manifest.ignored] bundle.zip: ignoring manifest.json (reason)",
	}, warningLines(warnings), "unreported codes are dropped and sources lose their server-side directory")
	require.Empty(t, warningLines(nil))
}

// recoverScenario runs the browser API's recovery on the scenario's bundles and returns the
// JSON the page receives.
func recoverScenario(t *testing.T, s *vsbundletest.Scenario) RecoveryResult {
	t.Helper()
	var files []ui.VaultsDataFile
	for _, p := range s.WriteZips(t, t.TempDir()) {
		files = append(files, ui.VaultsDataFile{File: p})
	}
	_, ecSK, _, _, _, warnings, err := runTool(files, s.VaultID, 0, false, "", 0, "", "", [][]byte{s.KeyPEM})

	result := RecoveryResult{Success: err == nil, Warnings: warnings, EcdsaPrivateKey: hex.EncodeToString(ecSK)}
	if err != nil {
		result.ErrorMessage = err.Error()
	}
	raw, jerr := json.Marshal(result)
	require.NoError(t, jerr)
	var decoded RecoveryResult
	require.NoError(t, json.Unmarshal(raw, &decoded))
	return decoded
}

func hasWarning(warnings []string, prefix string) bool {
	for _, w := range warnings {
		if strings.HasPrefix(w, prefix) {
			return true
		}
	}
	return false
}

func TestRunTool_VSBundleWarnings(t *testing.T) {
	t.Run("current manifest is used and nothing is reported", func(t *testing.T) {
		s := vsbundletest.NewScenario(t, 4)
		res := recoverScenario(t, s)
		require.True(t, res.Success, res.ErrorMessage)
		require.Equal(t, hex.EncodeToString(leftPadTo32Bytes(s.Current.Secret)), res.EcdsaPrivateKey)
		require.Empty(t, res.Warnings)
	})

	t.Run("unsupported manifest is reported with the error", func(t *testing.T) {
		s := vsbundletest.NewUnlinkedScenario(t, 5)
		res := recoverScenario(t, s)
		require.False(t, res.Success)
		require.True(t, hasWarning(res.Warnings, "[manifest.ignored] backup-signer1.zip: ignoring manifest.json"), "%v", res.Warnings)
		require.Contains(t, strings.Join(res.Warnings, "\n"), "format version 5 is newer than this tool reads")
	})

	t.Run("mismatch and signer findings are reported", func(t *testing.T) {
		s := vsbundletest.NewScenario(t, 4)
		m := &s.Manifests[0]
		m.Vaults[0].Integrity = "corrupt_share"
		m.Vaults[0].Files[1].ArchiveData = s.Current.ShareFile(t, s.Key.EncapsulationKey(), 0, s.VaultID, m.SignerID,
			vsbundletest.CurrentRequestID, s.CurrentPrevious).Data

		res := recoverScenario(t, s)
		require.True(t, res.Success, res.ErrorMessage)
		require.True(t, hasWarning(res.Warnings, "[bundle.file-mismatch] backup-signer1.zip: "), "%v", res.Warnings)
		require.True(t, hasWarning(res.Warnings, "[manifest.integrity] backup-signer1.zip: "), "%v", res.Warnings)
		require.False(t, hasWarning(res.Warnings, "[manifest.ignored]"), "%v", res.Warnings)
	})
}
