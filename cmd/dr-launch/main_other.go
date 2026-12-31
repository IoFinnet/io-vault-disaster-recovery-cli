// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !linux

// Command dr-launch is Linux only: macOS isolates the app with the App Sandbox and Windows with an
// AppContainer (BONY-3616).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "dr-launch: Linux only")
	os.Exit(3)
}
