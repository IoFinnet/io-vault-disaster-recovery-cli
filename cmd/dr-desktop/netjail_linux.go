// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// jailEnv marks the re-launched child. Spike only: a release build must not trust an environment
// variable to decide it is jailed; verifyNoNetwork is what actually gates secret entry.
const jailEnv = "DR_DESKTOP_NETJAIL"

func init() {
	// WebKitGTK's DMA-BUF renderer hangs webview creation on some GPU drivers (seen with nouveau),
	// and the jail drops access to /dev/dri anyway, so render without it.
	os.Setenv("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
}

// enterNetworkJail re-executes this binary in a new user and network namespace. The new namespace
// has only an unconfigured loopback, and every process the child starts (WebKitGTK's web and
// network processes included) inherits it. No root is needed where unprivileged user namespaces
// are allowed.
func enterNetworkJail() {
	if os.Getenv(jailEnv) == "1" {
		return
	}
	self, err := os.Executable()
	if err != nil {
		log.Fatalf("netjail: find executable: %v", err)
	}
	cmd := exec.Command(self, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), jailEnv+"=1")
	uid, gid := os.Getuid(), os.Getgid()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		// Map the caller to itself so file and display access are unchanged.
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
		GidMappingsEnableSetgroups: false,
		Pdeathsig:                  syscall.SIGKILL,
	}
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		// Fail closed: never fall back to running without the jail.
		log.Fatalf("netjail: cannot create network namespace (unprivileged user namespaces disabled?): %v", err)
	}
	os.Exit(0)
}

// verifyNoNetwork checks, from inside the jail, that no interface other than loopback exists and
// that TCP, UDP and DNS to the outside all fail.
func verifyNoNetwork() error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("list interfaces: %w", err)
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback == 0 {
			return fmt.Errorf("unexpected interface %q", ifc.Name)
		}
	}

	d := net.Dialer{Timeout: 2 * time.Second}
	for _, p := range []struct{ network, addr string }{
		{"tcp4", "1.1.1.1:443"},
		{"tcp6", "[2606:4700:4700::1111]:443"},
	} {
		if c, err := d.Dial(p.network, p.addr); err == nil {
			c.Close()
			return fmt.Errorf("%s connect to %s succeeded", p.network, p.addr)
		}
	}

	// A UDP "connect" only needs a route, so it fails at once when there is none.
	if c, err := net.Dial("udp4", "8.8.8.8:53"); err == nil {
		_, werr := c.Write([]byte{0})
		c.Close()
		if werr == nil {
			return errors.New("udp send to 8.8.8.8:53 succeeded")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if addrs, err := net.DefaultResolver.LookupHost(ctx, "example.com"); err == nil {
		return fmt.Errorf("dns lookup succeeded: %v", addrs)
	}
	return nil
}
