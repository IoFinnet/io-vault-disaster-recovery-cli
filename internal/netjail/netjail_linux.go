// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package netjail

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// Verify reports whether this process is in the jail cmd/dr-launch sets up: no interface but
// loopback, and IPv4 and IPv6 sockets refused by the filter. It sends nothing.
func Verify() error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("%w: cannot list network interfaces: %v", ErrNotIsolated, err)
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback == 0 {
			return fmt.Errorf("%w: network interface %q is present", ErrNotIsolated, ifc.Name)
		}
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err == nil {
			_ = unix.Close(fd)
			return fmt.Errorf("%w: an IP socket can be created", ErrNotIsolated)
		}
		if !errors.Is(err, FilterErrno) {
			return fmt.Errorf("%w: an IP socket failed with %v, not with the filter's error", ErrNotIsolated, err)
		}
	}
	return nil
}
