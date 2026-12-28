// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !windows

// Command conpty is Windows only (see main_windows.go). Elsewhere run-binary.py types phrases
// into a pseudo-terminal itself.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "conpty: Windows only")
	os.Exit(125)
}
