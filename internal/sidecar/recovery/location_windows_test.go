// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recovery

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Windows check on its own, without a network: a share or any path that is not on a drive
// letter is remote, the system drive is not.
func TestIsRemoteWindows(t *testing.T) {
	for _, p := range []string{`\\server\share\backup.json`, `\\?\UNC\server\share\backup.json`, `relative\backup.json`} {
		remote, err := isRemote(p)
		require.NoError(t, err, p)
		assert.True(t, remote, p)
	}
	sys := filepath.VolumeName(os.Getenv("SystemRoot")) + `\Windows`
	remote, err := isRemote(sys)
	require.NoError(t, err)
	assert.False(t, remote, sys)
}
