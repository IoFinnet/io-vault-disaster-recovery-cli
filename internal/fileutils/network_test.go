// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import "testing"

func TestIsNetworkPath(t *testing.T) {
	for _, p := range []string{`\\server\share\a.json`, `//server/share/a.json`, `\\?\UNC\server\share\a.json`, `\\.\pipe\x`, `\??\C:\a.json`} {
		if !IsNetworkPath(p) {
			t.Errorf("%s: want a network path", p)
		}
	}
	for _, p := range []string{`C:\backups\a.json`, `/home/u/a.json`, `a.json`, `./a.json`, `\a.json`} {
		if IsNetworkPath(p) {
			t.Errorf("%s: want a local path", p)
		}
	}
}
