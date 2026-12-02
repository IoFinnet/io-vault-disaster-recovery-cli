// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import "os"

func init() {
	// WebKitGTK's DMA-BUF renderer hangs webview creation on some GPU drivers (seen with nouveau),
	// and the jail drops access to /dev/dri anyway, so render without it.
	os.Setenv("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
}
