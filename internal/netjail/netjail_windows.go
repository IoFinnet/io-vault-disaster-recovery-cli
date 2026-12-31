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

// probeAddr is a documentation address (RFC 5737, TEST-NET-1): never routed on the internet. In an
// AppContainer with no capability Windows refuses a connection to it at once with WSAEACCES.
// Outside one the connection attempt is not refused, and at most one packet goes to an address
// that leads nowhere. (A loopback connection cannot be the probe here: Windows answers one to a
// closed port with a reset even from an AppContainer.)
const probeAddr = "192.0.2.1:9"

// Verify reports whether this process runs in an AppContainer with no capability, as
// cmd/dr-launch starts the app, and whether Windows enforces it: its token must say so, and a
// connection to probeAddr must be refused with WSAEACCES. The second fails also in an
// AppContainer when Windows does not filter its traffic.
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
	c, err := net.DialTimeout("tcp4", probeAddr, 3*time.Second)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("%w: a connection to %s was made", ErrNotIsolated, probeAddr)
	}
	if !errors.Is(err, windows.WSAEACCES) {
		return fmt.Errorf("%w: in an AppContainer, but a connection to %s was not refused by it, so Windows does not filter its network (%v)", ErrNotIsolated, probeAddr, err)
	}
	return nil
}

// capabilityCount is the number of capabilities in the token.
func capabilityCount(token windows.Token) (int, error) {
	var n uint32
	if err := windows.GetTokenInformation(token, tokenCapabilities, nil, 0, &n); !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return 0, fmt.Errorf("token capabilities size: %v", err)
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(token, tokenCapabilities, &buf[0], n, &n); err != nil {
		return 0, err
	}
	return int((*windows.Tokengroups)(unsafe.Pointer(&buf[0])).GroupCount), nil
}
