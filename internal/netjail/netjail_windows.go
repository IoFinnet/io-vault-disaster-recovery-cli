// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package netjail

import (
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/windows"
)

// Verify reports whether this process runs in an AppContainer with no network capability, as
// cmd/dr-launch starts the app: a connection to the loopback address is refused with WSAEACCES
// before any packet leaves (AppContainers are cut off from loopback too). Outside one it is
// refused by nobody listening (WSAECONNREFUSED), or connects. It sends nothing off the machine.
func Verify() error {
	for _, addr := range []string{"127.0.0.1:9", "[::1]:9"} {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err == nil {
			_ = c.Close()
			return fmt.Errorf("%w: a loopback connection was made", ErrNotIsolated)
		}
		if !errors.Is(err, windows.WSAEACCES) {
			return fmt.Errorf("%w: a loopback connection was not refused by the AppContainer (%v)", ErrNotIsolated, err)
		}
	}
	return nil
}
