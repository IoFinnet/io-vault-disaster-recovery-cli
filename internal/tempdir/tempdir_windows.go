// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build windows

package tempdir

import (
	"os"
	"unsafe"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"golang.org/x/sys/windows"
)

// mkdirPrivate creates dir with a protected DACL for the current user alone, set at creation, so
// files made in it inherit that entry and nothing else.
func mkdirPrivate(dir string) error {
	sa, err := fileutils.OwnerOnlySecurityAttributes(true)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	return windows.CreateDirectory(p, sa)
}

func processRunning(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		// No such process; access denied means it exists but belongs to someone else.
		return err == windows.ERROR_ACCESS_DENIED
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return true
	}
	return code == 259 // STILL_ACTIVE
}

// ownedByMe reports whether the directory's owner is the current user, or the owner the token
// gives new objects: for an elevated administrator that is BUILTIN\Administrators.
func ownedByMe(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false
	}
	tok := windows.GetCurrentProcessToken()
	if user, err := tok.GetTokenUser(); err == nil && owner.Equals(user.User.Sid) {
		return true
	}
	if def, err := tokenOwner(tok); err == nil && owner.Equals(def) {
		return true
	}
	return false
}

// tokenOwner returns the default owner the token assigns to objects it creates.
func tokenOwner(tok windows.Token) (*windows.SID, error) {
	var n uint32
	_ = windows.GetTokenInformation(tok, windows.TokenOwner, nil, 0, &n)
	if n == 0 {
		return nil, windows.ERROR_INSUFFICIENT_BUFFER
	}
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenOwner, &buf[0], n, &n); err != nil {
		return nil, err
	}
	owner := (*tokenOwnerInfo)(unsafe.Pointer(&buf[0])).Owner
	return owner.Copy()
}

// tokenOwnerInfo is TOKEN_OWNER, which golang.org/x/sys/windows does not define.
type tokenOwnerInfo struct {
	Owner *windows.SID
}
