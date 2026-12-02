//go:build windows

// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqrecovery

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func currentWindowsUserSID() (*windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("query current Windows user: %w", err)
	}
	sid, err := user.User.Sid.Copy()
	if err != nil {
		return nil, fmt.Errorf("copy current Windows user SID: %w", err)
	}
	return sid, nil
}

func privateWindowsSecurityAttributes(directory bool) (*windows.SecurityAttributes, error) {
	sid, err := currentWindowsUserSID()
	if err != nil {
		return nil, err
	}
	inheritance := ""
	if directory {
		inheritance = "OICI"
	}
	// D:P protects the DACL from inherited entries. The sole ACE gives the
	// current user full access; O: also makes that user the object owner.
	sddl := fmt.Sprintf("O:%sD:P(A;%s;FA;;;%s)", sid.String(), inheritance, sid.String())
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("build owner-only Windows security descriptor: %w", err)
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}, nil
}

func validatePrivateWindowsDescriptor(descriptor *windows.SECURITY_DESCRIPTOR, description string) error {
	if descriptor == nil {
		return fmt.Errorf("%s has no Windows security descriptor", description)
	}
	current, err := currentWindowsUserSID()
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return fmt.Errorf("query %s owner: %w", description, err)
	}
	if owner == nil || !owner.Equals(current) {
		return fmt.Errorf("%s must be owned by the current Windows user", description)
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return fmt.Errorf("query %s DACL control: %w", description, err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return fmt.Errorf("%s must have a protected owner-only Windows DACL", description)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		if err == nil {
			err = windows.ERROR_INVALID_ACL
		}
		return fmt.Errorf("query %s DACL: %w", description, err)
	}
	if dacl.AceCount != 1 {
		return fmt.Errorf("%s Windows DACL grants access to principals other than its owner", description)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		return fmt.Errorf("query %s owner ACE: %w", description, err)
	}
	if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		return fmt.Errorf("%s Windows DACL does not contain one owner allow ACE", description)
	}
	aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if !current.Equals(aceSID) {
		return fmt.Errorf("%s Windows DACL grants access to a principal other than its owner", description)
	}
	required := windows.ACCESS_MASK(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.FILE_EXECUTE | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER)
	if ace.Mask&windows.GENERIC_ALL == 0 && ace.Mask&required != required {
		return fmt.Errorf("%s Windows owner ACE does not grant full access", description)
	}
	return nil
}

func validatePrivateWindowsPath(path, description string) error {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("validate owner-only Windows ACL for %s: %w", description, err)
	}
	return validatePrivateWindowsDescriptor(descriptor, description)
}

func validatePrivateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("state directory must be a non-symlink directory")
	}
	return validatePrivateWindowsPath(path, "state directory")
}

func createPrivateWindowsDir(path string) error {
	attributes, err := privateWindowsSecurityAttributes(true)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	err = windows.CreateDirectory(name, attributes)
	runtime.KeepAlive(attributes)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
		return validatePrivateDir(path)
	}
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	if err := validatePrivateDir(path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("cannot enforce owner-only Windows ACL for state directory: %w", err)
	}
	return nil
}

func ensurePrivateDir(path string) error {
	path = filepath.Clean(path)
	var missing []string
	for current := path; ; current = filepath.Dir(current) {
		_, err := os.Lstat(current)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append(missing, current)
		parent := filepath.Dir(current)
		if parent == current {
			return fmt.Errorf("cannot locate existing parent for state directory %s", path)
		}
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := createPrivateWindowsDir(missing[i]); err != nil {
			return err
		}
	}
	return validatePrivateDir(path)
}

func validatePrivateFile(path, description string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular non-symlink file", description)
	}
	return validatePrivateWindowsPath(path, description)
}

func createPrivateWindowsFile(path string) (*os.File, error) {
	attributes, err := privateWindowsSecurityAttributes(false)
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, attributes, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	runtime.KeepAlive(attributes)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
		return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrExist}
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	descriptor, descriptorErr := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if descriptorErr == nil {
		descriptorErr = validatePrivateWindowsDescriptor(descriptor, "new recovery file")
	}
	if descriptorErr != nil {
		windows.CloseHandle(handle)
		_ = os.Remove(path)
		return nil, fmt.Errorf("cannot enforce owner-only Windows ACL for recovery file: %w", descriptorErr)
	}
	return os.NewFile(uintptr(handle), path), nil
}

func createPrivateTemp(dir, pattern string) (*os.File, error) {
	star := strings.LastIndexByte(pattern, '*')
	for attempt := 0; attempt < 100; attempt++ {
		var random [12]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, err
		}
		name := pattern + hex.EncodeToString(random[:])
		if star >= 0 {
			name = pattern[:star] + hex.EncodeToString(random[:]) + pattern[star+1:]
		}
		file, err := createPrivateWindowsFile(filepath.Join(dir, name))
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return file, err
	}
	return nil, fmt.Errorf("could not create a unique private recovery temporary file")
}

func createPrivateExclusive(path string) (*os.File, error) {
	return createPrivateWindowsFile(path)
}

// MOVEFILE_WRITE_THROUGH flushes the copy/delete operation before returning;
// REPLACE_EXISTING gives journal updates the same replace semantics as rename
// on Unix.
func atomicReplace(from, to string) error {
	fromUTF16, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	toUTF16, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(fromUTF16, toUTF16, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

// atomicCreate publishes a fully written temporary file without replacing an
// existing target. MOVEFILE_WRITE_THROUGH is the Windows durability primitive
// for the directory-entry update.
func atomicCreate(from, to string) error {
	fromUTF16, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	toUTF16, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(fromUTF16, toUTF16, windows.MOVEFILE_WRITE_THROUGH)
}

// MoveFileEx with MOVEFILE_WRITE_THROUGH is the Windows durability primitive
// for the directory-entry update. Windows does not expose the Unix directory
// fsync operation through an ordinary directory handle.
func syncDirectory(string) error { return nil }
