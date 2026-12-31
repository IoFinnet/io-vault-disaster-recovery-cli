// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package netjail

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// FilterErrno is what the filter makes socket(2) return for a refused family. Verify looks for it.
const FilterErrno = unix.EACCES

// auditArch is this build's architecture as the kernel reports it in seccomp_data; a system call
// made under another architecture (a 32-bit one on a 64-bit kernel) kills the process, since its
// numbers would not match the ones below.
var auditArch = map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64}

// Offsets in struct seccomp_data.
const (
	offNr   = 0
	offArch = 4
	offArg0 = 16 // low 32 bits on these little-endian architectures
)

func stmt(code uint16, k uint32) unix.SockFilter { return unix.SockFilter{Code: code, K: k} }

func jump(code uint16, k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: code, Jt: jt, Jf: jf, K: k}
}

// filter returns the BPF program: socket(AF_INET | AF_INET6 | AF_PACKET) and io_uring_setup fail
// with FilterErrno, everything else is allowed.
func filter(arch uint32) []unix.SockFilter {
	const (
		ld  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		ret = unix.BPF_RET | unix.BPF_K
	)
	deny := uint32(unix.SECCOMP_RET_ERRNO) | uint32(FilterErrno)
	return []unix.SockFilter{
		stmt(ld, offArch),
		jump(jeq, arch, 1, 0),
		stmt(ret, unix.SECCOMP_RET_KILL_PROCESS),
		stmt(ld, offNr),
		jump(jeq, unix.SYS_IO_URING_SETUP, 6, 0), // -> deny
		jump(jeq, unix.SYS_SOCKET, 0, 6),         // not socket -> allow
		stmt(ld, offArg0),
		jump(jeq, unix.AF_INET, 3, 0),   // -> deny
		jump(jeq, unix.AF_INET6, 2, 0),  // -> deny
		jump(jeq, unix.AF_PACKET, 1, 0), // -> deny
		stmt(ret, unix.SECCOMP_RET_ALLOW),
		stmt(ret, deny),
		stmt(ret, unix.SECCOMP_RET_ALLOW),
	}
}

// ApplyFilter sets no_new_privs and installs the filter on every thread of this process. It is
// inherited across execve and by every child, and cannot be removed.
func ApplyFilter() error {
	arch, ok := auditArch[runtime.GOARCH]
	if !ok {
		return fmt.Errorf("no seccomp filter for %s", runtime.GOARCH)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	prog := filter(arch)
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC,
		uintptr(unsafe.Pointer(&fprog)))
	runtime.KeepAlive(prog)
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	return nil
}
