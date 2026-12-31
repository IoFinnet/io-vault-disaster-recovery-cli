// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package netjail

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The test binary runs itself in a new user and network namespace, as cmd/dr-launch does; this
// variable tells the copy which check to make there.
const childEnv = "NETJAIL_TEST_CHILD"

func TestMain(m *testing.M) {
	switch os.Getenv(childEnv) {
	case "":
		os.Exit(m.Run())
	case "verify-namespace-only":
		report(Verify())
	case "verify-jailed":
		if err := ApplyFilter(); err != nil {
			report(err)
		}
		report(Verify())
	case "filter":
		if err := ApplyFilter(); err != nil {
			report(err)
		}
		report(checkFilter())
	}
}

func report(err error) {
	if err != nil {
		os.Stderr.WriteString(err.Error())
		os.Exit(1)
	}
	os.Exit(0)
}

// checkFilter makes the calls the filter must refuse and the ones it must allow.
func checkFilter() error {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6, unix.AF_PACKET} {
		if fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0); !errors.Is(err, FilterErrno) {
			_ = unix.Close(fd)
			return errors.New("an IP or packet socket was not refused")
		}
	}
	var params [120]byte // struct io_uring_params
	if _, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params)), 0); errno != FilterErrno {
		return errors.New("io_uring_setup was not refused: " + errno.Error())
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return errors.New("a Unix socket was refused: " + err.Error())
	}
	_ = unix.Close(fd)
	return nil
}

// inJail runs this test binary as child mode inside a new user and network namespace.
func inJail(t *testing.T, mode string) (string, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), childEnv+"="+mode)
	uid, gid := os.Getuid(), os.Getgid()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		t.Skipf("cannot create user and network namespaces here: %v", err)
	}
	return stderr.String(), err
}

func TestVerifyFailsOutsideTheJail(t *testing.T) {
	err := Verify()
	if !errors.Is(err, ErrNotIsolated) {
		t.Fatalf("Verify outside the jail = %v, want ErrNotIsolated", err)
	}
}

func TestVerifyPassesInTheJail(t *testing.T) {
	if out, err := inJail(t, "verify-jailed"); err != nil {
		t.Fatalf("Verify in the jail failed: %s", out)
	}
}

// A namespace without the filter is not enough: the IP socket must be refused by the filter.
func TestVerifyNeedsTheFilter(t *testing.T) {
	out, err := inJail(t, "verify-namespace-only")
	if err == nil || !strings.Contains(out, "an IP socket can be created") {
		t.Fatalf("Verify without the filter = %v %q, want a failure about IP sockets", err, out)
	}
}

func TestFilterRefusesIPSocketsAndIOUringOnly(t *testing.T) {
	if out, err := inJail(t, "filter"); err != nil {
		t.Fatalf("filter: %s", out)
	}
}
