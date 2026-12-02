// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package netjail

/*
#include <unistd.h>

// From libsystem_sandbox; the header is private. With a NULL operation it returns > 0 when the
// process runs in a sandbox. It is variadic, so cgo needs a fixed-arity wrapper.
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);

static int netjail_is_sandboxed(void) {
	return sandbox_check(getpid(), (const char *)0, 0) > 0;
}
*/
import "C"

import (
	"errors"
	"log"
)

// On macOS the jail is the App Sandbox: the bundle is signed with com.apple.security.app-sandbox
// and without com.apple.security.network.client/server, and the kernel applies it at exec.
func Enter() {}

// Verify asks the kernel whether this process is sandboxed (an environment variable could be
// faked), then requires every network probe to fail.
func Verify() error {
	if C.netjail_is_sandboxed() == 0 {
		return errors.New("not running in the App Sandbox")
	}
	log.Print("app sandbox: active (sandbox_check)")
	return probeNetwork(true)
}
