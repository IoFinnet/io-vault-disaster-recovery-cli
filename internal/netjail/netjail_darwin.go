// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package netjail

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// Verify reports whether this process runs in the App Sandbox with no network entitlement: a
// connection to the loopback address must be refused by the sandbox (EPERM) before any packet
// leaves. Outside the sandbox it is refused by nobody listening (ECONNREFUSED), or connects; with
// a network entitlement the same. It sends nothing off the machine.
func Verify() error {
	for _, sa := range []unix.Sockaddr{
		&unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}},
		&unix.SockaddrInet6{Port: 9, Addr: [16]byte{15: 1}},
	} {
		family := unix.AF_INET
		if _, ok := sa.(*unix.SockaddrInet6); ok {
			family = unix.AF_INET6
		}
		fd, err := unix.Socket(family, unix.SOCK_STREAM, 0)
		if err != nil {
			if errors.Is(err, unix.EPERM) {
				continue
			}
			return fmt.Errorf("%w: a socket failed with %v", ErrNotIsolated, err)
		}
		err = unix.Connect(fd, sa)
		_ = unix.Close(fd)
		if !errors.Is(err, unix.EPERM) {
			return fmt.Errorf("%w: a loopback connection was not refused by the sandbox (%v)", ErrNotIsolated, err)
		}
	}
	return nil
}
