// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import (
	"path/filepath"
	"strings"
)

// syncedFolders are folder names that usually mean a downloads folder or a folder a cloud
// client copies off the machine. The match is by name only: a synced folder under another name
// (including macOS Desktop and Documents synced to iCloud), a network drive or a removable disk
// is not recognised.
var syncedFolders = []struct{ name, what string }{
	{"downloads", "a downloads folder"},
	{"download", "a downloads folder"},
	{"téléchargements", "a downloads folder"},
	{"descargas", "a downloads folder"},
	{"transferências", "a downloads folder"},
	{"scaricati", "a downloads folder"},
	{"pobrane", "a downloads folder"},
	{"загрузки", "a downloads folder"},
	{"завантаження", "a downloads folder"},
	{"onedrive", "a OneDrive folder"},
	{"dropbox", "a Dropbox folder"},
	{"google drive", "a Google Drive folder"},
	{"googledrive", "a Google Drive folder"},
	{"my drive", "a Google Drive folder"},
	{"icloud drive", "an iCloud Drive folder"},
	{"mobile documents", "an iCloud Drive folder"},
	{"cloudstorage", "a cloud storage folder"},
	{"box sync", "a Box folder"},
	{"pcloud drive", "a pCloud folder"},
	{"nextcloud", "a Nextcloud folder"},
	{"owncloud", "an ownCloud folder"},
}

// RiskyLocation reports whether path looks like it is in a downloads folder or a cloud-synced
// folder, and which kind. Best effort: see syncedFolders.
func RiskyLocation(path string) (string, bool) {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	// A synced folder may be reached through a link; look at where it really is too.
	candidates := []string{abs}
	if real, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
		candidates = append(candidates, real)
	}
	for _, c := range candidates {
		if what, ok := riskyPath(c); ok {
			return what, true
		}
	}
	return "", false
}

func riskyPath(abs string) (string, bool) {
	for _, part := range strings.FieldsFunc(abs, func(r rune) bool { return r == '/' || r == '\\' }) {
		p := strings.ToLower(part)
		for _, f := range syncedFolders {
			// "OneDrive - Company" and similar business folders start with the product name.
			if p == f.name || (f.name == "onedrive" && strings.HasPrefix(p, "onedrive")) ||
				(f.name == "googledrive" && strings.HasPrefix(p, "googledrive-")) {
				return f.what, true
			}
		}
	}
	return "", false
}
