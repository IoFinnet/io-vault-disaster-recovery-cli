// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import "strings"

// IsNetworkPath reports whether path names a network share or a device by its form: a UNC path
// (\\server\share, //server/share) or a Windows device or long path (\\?\, \\.\, \??\). The CLI
// refuses one before it touches it: on Windows merely opening a share sends the user's
// credentials to its server. A mapped drive letter or a mount point is not recognised here.
func IsNetworkPath(path string) bool {
	return strings.HasPrefix(path, `\\`) || strings.HasPrefix(path, `//`) || strings.HasPrefix(path, `\??\`)
}
