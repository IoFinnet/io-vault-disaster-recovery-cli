// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package netjail

import (
	"errors"
	"fmt"
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TOKEN_INFORMATION_CLASS values not named in x/sys.
const (
	tokenCapabilities   = 30
	tokenIsAppContainer = 29
)

// Verify reports whether this process runs in an AppContainer with no capability, as
// cmd/dr-launch starts the app, and whether Windows enforces it: its token must say so, and a
// connection to the loopback address must be refused with WSAEACCES before any packet leaves
// (AppContainers are cut off from loopback too). The second fails also in an AppContainer when
// Windows does not filter its traffic (the Base Filtering Engine stopped). It sends nothing off
// the machine.
func Verify() error {
	token := windows.GetCurrentProcessToken()
	var isAC uint32
	var n uint32
	if err := windows.GetTokenInformation(token, tokenIsAppContainer, (*byte)(unsafe.Pointer(&isAC)), 4, &n); err != nil {
		return fmt.Errorf("%w: cannot read the process token: %v", ErrNotIsolated, err)
	}
	if isAC == 0 {
		return fmt.Errorf("%w: not in an AppContainer", ErrNotIsolated)
	}
	if caps, err := capabilityCount(token); err != nil {
		return fmt.Errorf("%w: cannot read the token's capabilities: %v", ErrNotIsolated, err)
	} else if caps != 0 {
		return fmt.Errorf("%w: the AppContainer has %d capabilities", ErrNotIsolated, caps)
	}
	for _, addr := range []string{"127.0.0.1:9", "[::1]:9"} {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err == nil {
			_ = c.Close()
			return fmt.Errorf("%w: a loopback connection was made", ErrNotIsolated)
		}
		if !errors.Is(err, windows.WSAEACCES) {
			return fmt.Errorf("%w: in an AppContainer, but a loopback connection was not refused by it, so Windows does not filter its network (%v)", ErrNotIsolated, err)
		}
	}
	return nil
}

// capabilityCount is the number of capabilities in the token.
func capabilityCount(token windows.Token) (int, error) {
	var n uint32
	_ = windows.GetTokenInformation(token, tokenCapabilities, nil, 0, &n)
	if n == 0 {
		return 0, nil
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(token, tokenCapabilities, &buf[0], n, &n); err != nil {
		return 0, err
	}
	return int((*windows.Tokengroups)(unsafe.Pointer(&buf[0])).GroupCount), nil
}
