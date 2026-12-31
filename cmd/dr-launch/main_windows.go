// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Command dr-launch starts the desktop app with no network: on Windows in an AppContainer with no
// capabilities, so neither the internet nor the local network nor the loopback address can be
// reached. Every process the app starts inherits the AppContainer.
//
// Usage: dr-launch <program> [arguments...]
//
// If any step fails it exits with code 3 and the program never starts. It does not check the
// result: the app does that itself (netjail.Verify), since nothing the launcher says can be trusted
// by the app.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// exitNotIsolated is the app's exit code for a failed isolation (docs/sidecar-protocol.md).
const exitNotIsolated = 3

func main() {
	if len(os.Args) < 2 {
		fail(errors.New("usage: dr-launch <program> [arguments...]"))
	}
	program, err := exec.LookPath(os.Args[1])
	if err != nil {
		fail(err)
	}
	if program, err = filepath.Abs(program); err != nil {
		fail(err)
	}
	code, err := runInAppContainer(program, os.Args[2:])
	if err != nil {
		fail(err)
	}
	os.Exit(int(code))
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "dr-launch: %v\n", err)
	os.Exit(exitNotIsolated)
}
