// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"regexp"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readStatic(t *testing.T, name string) string {
	t.Helper()
	b, err := staticFiles.ReadFile("static/" + name)
	require.NoError(t, err)
	return string(b)
}

// The browser UI ends at showing the recovered keys and addresses. It must not generate chain
// tool commands (a command is where a private key used to leak into shell history), offer
// balance checks or transfers, or show a Bittensor address.
func TestStaticUI_NoChainToolsOrCommands(t *testing.T) {
	for _, name := range []string{"main.js", "index.html"} {
		content := strings.ToLower(readStatic(t, name))
		for _, forbidden := range []string{
			"npm start", "npm install", "--private-key", "scripts/",
			"bittensor", "ss58", "transaction-btn", "check-balance", "create transaction", "check balance",
		} {
			assert.NotContains(t, content, forbidden, "%s must not contain %q", name, forbidden)
		}
	}
}

// The page is offline: the only requests it makes go to this tool's own local API.
func TestStaticUI_FetchesOnlyLocalAPI(t *testing.T) {
	js := readStatic(t, "main.js")
	calls := regexp.MustCompile(`fetch\(\s*([^,)]+)`).FindAllStringSubmatch(js, -1)
	require.NotEmpty(t, calls)
	for _, call := range calls {
		assert.Regexp(t, `^'/api/[a-z-]+'$`, strings.TrimSpace(call[1]))
	}
	assert.NotRegexp(t, `(?i)XMLHttpRequest|WebSocket|EventSource|sendBeacon`, js)
}

// Where the EdDSA key is shown, the page says it is a raw scalar and names the guide as text,
// not as a link the offline page would open.
func TestStaticUI_EdDSAKeyPointsToGuide(t *testing.T) {
	html := readStatic(t, "index.html")
	assert.Contains(t, html, "raw Ed25519 scalar")
	assert.Contains(t, html, ui.EdDSAGuideURL)
	assert.NotContains(t, html, `href="`+ui.EdDSAGuideURL)
}
