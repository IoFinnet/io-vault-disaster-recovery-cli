// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ui

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A browser export name is a plain file name in a fresh folder under the export directory.
func TestScopeExportPathForWeb(t *testing.T) {
	base := t.TempDir()
	p, err := ScopeExportPathForWeb("wallet.json", base)
	require.NoError(t, err)
	require.Equal(t, "wallet.json", filepath.Base(p))
	require.Equal(t, base, filepath.Dir(filepath.Dir(p)))

	for _, bad := range []string{"../wallet.json", "sub/wallet.json", "wallet..json", ".."} {
		_, err := ScopeExportPathForWeb(bad, base)
		require.Error(t, err, "%q", bad)
	}
}
