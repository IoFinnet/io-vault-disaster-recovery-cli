// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Command dr-launch starts the desktop app with no network (internal/netjail): in a new user and
// network namespace, under a seccomp filter that refuses IP sockets. Every process the app starts
// inherits both.
//
// Usage: dr-launch <program> [arguments...]
//
// It runs itself again inside the new namespaces, installs the filter there and replaces itself
// with the program. If any step fails it exits with code 3 and the program never starts. It
// does not check the result: the app does that itself (netjail.Verify), since nothing the
// launcher says can be trusted by the app.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/netjail"
)

// exitNotIsolated is the app's exit code for a failed isolation (docs/sidecar-protocol.md).
const exitNotIsolated = 3

// inside marks the second run, in the new namespaces. It is the first argument rather than an
// environment variable so the program does not inherit it.
const inside = "--netjail-inside"

func main() {
	if len(os.Args) >= 3 && os.Args[1] == inside {
		runInside(os.Args[2], os.Args[3:])
		return
	}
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
	self, err := os.Executable()
	if err != nil {
		fail(err)
	}

	cmd := exec.Command(self, append([]string{inside, program}, os.Args[2:]...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	uid, gid := os.Getuid(), os.Getgid()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		// The user keeps its own ids inside, so files and the display are reached as before.
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
		GidMappingsEnableSetgroups: false,
		Pdeathsig:                  syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		// The namespaces could not be created (user namespaces disabled, or an AppArmor policy
		// that restricts them): never fall back to running without them.
		fail(fmt.Errorf("cannot create the network namespace: %w", err))
	}
	// The app ends on a signal through its own quit path, which clears the sidecar's secrets.
	// The launcher passes each signal on and waits: dying first would kill the app outright
	// (Pdeathsig).
	forwardSignals(cmd.Process)
	err = cmd.Wait()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		os.Exit(0)
	case errors.As(err, &exitErr):
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			os.Exit(128 + int(ws.Signal()))
		}
		os.Exit(exitErr.ExitCode())
	default:
		fail(err)
	}
}

// runInside installs the filter and replaces this process with the program.
func runInside(program string, args []string) {
	if err := netjail.ApplyFilter(); err != nil {
		fail(err)
	}
	if err := syscall.Exec(program, append([]string{program}, args...), os.Environ()); err != nil {
		fail(fmt.Errorf("cannot start %s: %w", program, err))
	}
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "dr-launch: %v\n", err)
	os.Exit(exitNotIsolated)
}
