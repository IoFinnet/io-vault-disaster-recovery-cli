// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package netjail cuts the desktop app off from the network with an operating system mechanism,
// and lets each process of the app check that it is cut off (ADR 0001, BONY-3616).
//
// Linux: cmd/dr-launch starts the app in a new user and network namespace, which has only an
// unconfigured loopback interface, and under a seccomp filter that refuses to create IPv4, IPv6
// and packet sockets (and io_uring, which could create sockets around the filter). Both are
// inherited by every process the app starts: Electron's helpers and the sidecar.
//
// Verify checks this from inside, without sending anything: only loopback interfaces exist, and
// creating an IPv4 or IPv6 socket fails with the filter's error. A process outside the jail gets a
// socket and fails the check, connected or not.
//
// macOS and Windows: not yet (BONY-3616); Verify fails there, so the app refuses to start.
package netjail

import "errors"

// ErrNotIsolated wraps every reason Verify gives.
var ErrNotIsolated = errors.New("network isolation not confirmed")
