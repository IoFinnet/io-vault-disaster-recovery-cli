// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/stretchr/testify/require"
)

func TestWarningLines(t *testing.T) {
	warnings := []recoverypipeline.Warning{
		{Code: recoverypipeline.WarningReshareFallback, Message: "fell back to older reshare r1", VaultID: "v1"},
		{Code: recoverypipeline.WarningDuplicateArtifact, Message: "byte-identical copy", SourceID: "/tmp/upload-1/a.json"},
		{Code: recoverypipeline.WarningBundleEntryIgnored, Message: "entry ignored", SourceID: "/tmp/upload-2/bundle.zip"},
	}

	require.Equal(t, []string{
		"fell back to older reshare r1 (vault v1)",
		"bundle.zip: entry ignored",
	}, warningLines(warnings), "unreported codes are dropped and sources lose their server-side directory")
	require.Empty(t, warningLines(nil))
}
