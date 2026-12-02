// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"errors"
	"log"
	"os"
)

// On macOS the jail is the App Sandbox: the bundle is signed with com.apple.security.app-sandbox
// and without com.apple.security.network.client/server, and the kernel applies it at exec.
func enterNetworkJail() {}

// verifyNoNetwork requires the process to be sandboxed (macOS sets APP_SANDBOX_CONTAINER_ID for
// sandboxed apps) and every network probe to fail.
func verifyNoNetwork() error {
	id := os.Getenv("APP_SANDBOX_CONTAINER_ID")
	if id == "" {
		return errors.New("not running in the App Sandbox")
	}
	log.Printf("app sandbox container: %s", id)
	return probeNetwork(true)
}
