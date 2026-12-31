// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !linux && !windows

// Command dr-launch runs on Linux and Windows. macOS isolates the app with the App Sandbox, which
// its signature turns on, so it needs no launcher.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "dr-launch: not used on this system")
	os.Exit(3)
}
