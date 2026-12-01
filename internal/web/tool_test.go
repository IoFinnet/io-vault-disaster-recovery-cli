// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/stretchr/testify/require"
)

func TestDuplicateShareNote(t *testing.T) {
	warnings := []recoverypipeline.Warning{
		{Code: recoverypipeline.WarningReshareFallback, Message: "fell back", VaultID: "v1"},
		{Code: recoverypipeline.WarningDuplicateShare, Message: "ignored 1 duplicate share(s)", VaultID: "v2"},
	}

	require.Equal(t, "; ignored 1 duplicate share(s)", duplicateShareNote(warnings, "v2"))
	require.Empty(t, duplicateShareNote(warnings, "v1"), "other warning codes must not leak into the error")
	require.Empty(t, duplicateShareNote(nil, "v2"))
}
