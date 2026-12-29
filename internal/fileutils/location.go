// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import (
	"path/filepath"
	"strings"
)

// syncedFolders are folder names that usually mean a downloads folder or a folder a cloud
// client copies off the machine. The match is by name only: a synced folder under another name,
// a network drive or a removable disk is not recognised.
var syncedFolders = []struct{ name, what string }{
	{"downloads", "a downloads folder"},
	{"onedrive", "a OneDrive folder"},
	{"dropbox", "a Dropbox folder"},
	{"google drive", "a Google Drive folder"},
	{"googledrive", "a Google Drive folder"},
	{"my drive", "a Google Drive folder"},
	{"icloud drive", "an iCloud Drive folder"},
	{"mobile documents", "an iCloud Drive folder"},
	{"box", "a Box folder"},
	{"box sync", "a Box folder"},
	{"pcloud drive", "a pCloud folder"},
	{"nextcloud", "a Nextcloud folder"},
	{"owncloud", "an ownCloud folder"},
	{"sync", "a synced folder"},
}

// RiskyLocation reports whether path looks like it is in a downloads folder or a cloud-synced
// folder, and which kind. Best effort: see syncedFolders.
func RiskyLocation(path string) (string, bool) {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	for _, part := range strings.FieldsFunc(abs, func(r rune) bool { return r == '/' || r == '\\' }) {
		p := strings.ToLower(part)
		for _, f := range syncedFolders {
			// "OneDrive - Company" and similar business folders start with the product name.
			if p == f.name || (f.name == "onedrive" && strings.HasPrefix(p, "onedrive")) {
				return f.what, true
			}
		}
	}
	return "", false
}
