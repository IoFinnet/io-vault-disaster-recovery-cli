// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !windows

package fileutils

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// A rename that is unsupported or blocked falls back to a hard link; a refused link falls back to
// a direct write. Every path ends with the data at the target and nothing else in the folder.
func TestPublishFallbacks(t *testing.T) {
	namedOnly(t)
	cases := map[string]struct {
		rename, link error
	}{
		"rename unsupported (EINVAL), link works": {rename: syscall.EINVAL},
		"old kernel (ENOSYS), link works":         {rename: syscall.ENOSYS},
		"sandbox blocks rename (EPERM)":           {rename: syscall.EPERM},
		"no rename, no links (FAT)":               {rename: syscall.EINVAL, link: syscall.EPERM},
		"no rename, links unsupported":            {rename: syscall.ENOTSUP, link: syscall.EOPNOTSUPP},
		"no no-replace rename at all (FreeBSD)":   {rename: errNoRenameNoReplace},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			origRename, origLink := renameFn, linkFn
			renameFn = func(tmp, final string) error {
				return &os.LinkError{Op: "rename", Old: tmp, New: final, Err: c.rename}
			}
			if c.link != nil {
				linkFn = func(tmp, final string) error {
					return &os.LinkError{Op: "link", Old: tmp, New: final, Err: c.link}
				}
			}
			t.Cleanup(func() { renameFn, linkFn = origRename, origLink })

			dir := t.TempDir()
			p := filepath.Join(dir, "wallet.json")
			require.NoError(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW))
			got, err := os.ReadFile(p)
			require.NoError(t, err)
			require.Equal(t, "key material", string(got))
			require.Equal(t, []string{"wallet.json"}, onlyEntries(t, dir))
			fi, err := os.Stat(p)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
			require.ErrorIs(t, WriteToNewFile(p, []byte("x"), PermissionOwnerRW), ErrExists)
		})
	}
}

// A real error from the rename (not "unsupported") is reported, not retried another way.
func TestPublishReportsOtherErrors(t *testing.T) {
	namedOnly(t)
	origRename := renameFn
	renameFn = func(tmp, final string) error {
		return &os.LinkError{Op: "rename", Old: tmp, New: final, Err: syscall.EIO}
	}
	t.Cleanup(func() { renameFn = origRename })
	dir := t.TempDir()
	err := WriteToNewFile(filepath.Join(dir, "wallet.json"), []byte("x"), PermissionOwnerRW)
	require.ErrorIs(t, err, syscall.EIO)
	require.Empty(t, onlyEntries(t, dir))
}

// NFS may report EEXIST for a link that worked; the export is then published, not refused.
func TestPublishLinkEEXISTAfterSuccess(t *testing.T) {
	namedOnly(t)
	origRename, origLink := renameFn, linkFn
	renameFn = func(tmp, final string) error {
		return &os.LinkError{Op: "rename", Old: tmp, New: final, Err: syscall.EINVAL}
	}
	linkFn = func(tmp, final string) error {
		if err := os.Link(tmp, final); err != nil {
			return err
		}
		return &os.LinkError{Op: "link", Old: tmp, New: final, Err: syscall.EEXIST}
	}
	t.Cleanup(func() { renameFn, linkFn = origRename, origLink })
	dir := t.TempDir()
	p := filepath.Join(dir, "wallet.json")
	require.NoError(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW))
	got, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "key material", string(got))
	require.Equal(t, []string{"wallet.json"}, onlyEntries(t, dir))
}

// The export is 0600 from the moment it exists, whatever the umask: open never grants group or
// other bits, and the owner's bits a umask takes away are put back.
func TestWriteToNewFileModeWhateverTheUmask(t *testing.T) {
	for _, c := range []struct {
		umask int
		named bool
	}{{0, false}, {0o022, false}, {0o077, false}, {0o277, false}, {0, true}, {0o277, true}} {
		umask := c.umask
		t.Run(fmt.Sprintf("umask %04o, named temporary file %v", umask, c.named), func(t *testing.T) {
			if c.named {
				namedOnly(t)
			}
			dir := t.TempDir() // before the umask, which would make it unwritable
			prev := syscall.Umask(umask)
			t.Cleanup(func() { syscall.Umask(prev) })
			var during os.FileMode
			writeHook = func(f *os.File) error {
				fi, err := f.Stat()
				if err != nil {
					return err
				}
				during = fi.Mode().Perm()
				return nil
			}
			t.Cleanup(func() { writeHook = nil })
			p := filepath.Join(dir, "wallet.json")
			require.NoError(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW))
			require.Equal(t, os.FileMode(0o600), during, "mode while the data was written")
			fi, err := os.Stat(p)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
		})
	}
}

// On a volume without Unix owners (FAT mounted by root with umask=000) chmod fails with EPERM;
// the export is written all the same, by every publish path.
func TestWriteToNewFileWhenChmodIsRefused(t *testing.T) {
	dirs := map[string]string{"default": t.TempDir(), "named temporary file": t.TempDir(), "direct write": t.TempDir()}
	prev := syscall.Umask(0o277) // so the mode differs and chmod is tried
	t.Cleanup(func() { syscall.Umask(prev) })
	tried := 0
	chmodFn = func(f *os.File, _ os.FileMode) error {
		tried++
		return &os.PathError{Op: "chmod", Path: f.Name(), Err: syscall.EPERM}
	}
	t.Cleanup(func() { chmodFn = (*os.File).Chmod })
	for name, setup := range map[string]func(*testing.T){
		"default":              func(*testing.T) {},
		"named temporary file": namedOnly,
		"direct write":         forceNoAtomicPublish,
	} {
		t.Run(name, func(t *testing.T) {
			setup(t)
			tried = 0
			dir := dirs[name]
			p := filepath.Join(dir, "wallet.json")
			require.NoError(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW))
			require.NotZero(t, tried, "chmod was not tried")
			got, err := os.ReadFile(p)
			require.NoError(t, err)
			require.Equal(t, "key material", string(got))
			require.Equal(t, []string{"wallet.json"}, onlyEntries(t, dir))
		})
	}
}
