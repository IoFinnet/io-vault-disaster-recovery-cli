// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The chain tool commands shown in the browser UI must never carry the private key: a key in a
// command ends up in the shell history and the process list. The tools ask for it at a hidden prompt.
func TestStaticChainCommandsCarryNoPrivateKey(t *testing.T) {
	js, err := staticFiles.ReadFile("static/main.js")
	require.NoError(t, err)

	assert.NotContains(t, string(js), `"--private-key"`)
	assert.NotRegexp(t, `args\.push\([^)]*eddsaPrivateKey`, string(js))
	assert.NotRegexp(t, `recoveredKeys\s*=\s*result\b`, string(js))
}
