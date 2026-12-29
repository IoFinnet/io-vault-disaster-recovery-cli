// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRiskyLocation(t *testing.T) {
	for path, want := range map[string]string{
		"/home/user/Downloads/addresses_recovered.csv":                   "a downloads folder",
		`C:\Users\user\OneDrive - Contoso\keys\out.csv`:                  "a OneDrive folder",
		"/Users/user/Library/Mobile Documents/com~apple~CloudDocs/x.csv": "an iCloud Drive folder",
		"/Users/user/Dropbox/x.csv":                                      "a Dropbox folder",
		"/media/usb/offline/x.csv":                                       "",
		"/home/user/recovery/x.csv":                                      "",
		"/home/user/dropboxes/x.csv":                                     "",
	} {
		got, ok := RiskyLocation(path)
		require.Equal(t, want, got, path)
		require.Equal(t, want != "", ok, path)
	}
}
