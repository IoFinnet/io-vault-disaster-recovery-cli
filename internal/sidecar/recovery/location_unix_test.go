// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build linux || darwin || freebsd

package recovery

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The check on its own: the root filesystem and the test's own directory are local, and a path
// that cannot be read is an error, not a pass.
func TestIsRemoteLocal(t *testing.T) {
	for _, p := range []string{"/", t.TempDir()} {
		remote, err := isRemote(p)
		require.NoError(t, err, p)
		assert.False(t, remote, p)
	}
	_, err := isRemote("/no/such/path/here")
	assert.Error(t, err)
}
