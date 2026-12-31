// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// onlyEntries returns the names in dir, to check that no temporary file was left behind.
func onlyEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestWriteToNewFileWritesOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "wallet.json")
	require.NoError(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW))
	got, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "key material", string(got))
	require.Equal(t, []string{"wallet.json"}, onlyEntries(t, dir))
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(p)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	}
}

func TestWriteToNewFileRefusesWhatExists(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.json")
	require.NoError(t, os.WriteFile(existing, []byte("keep me"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "adir"), 0o700))

	targets := map[string]string{"file": existing, "directory": filepath.Join(dir, "adir")}
	if canSymlink(t) {
		dangling := filepath.Join(dir, "dangling")
		require.NoError(t, os.Symlink(filepath.Join(dir, "nowhere"), dangling))
		toFile := filepath.Join(dir, "tofile")
		require.NoError(t, os.Symlink(existing, toFile))
		targets["dangling link"] = dangling
		targets["link to a file"] = toFile
	}
	before := onlyEntries(t, dir)
	for name, p := range targets {
		err := WriteToNewFile(p, []byte("new"), PermissionOwnerRW)
		require.ErrorIs(t, err, ErrExists, name)
	}
	got, err := os.ReadFile(existing)
	require.NoError(t, err)
	require.Equal(t, "keep me", string(got))
	require.Equal(t, before, onlyEntries(t, dir), "a temporary file was left behind")
	_, err = os.Lstat(filepath.Join(dir, "nowhere"))
	require.ErrorIs(t, err, os.ErrNotExist, "the write followed the dangling link")
}

// canSymlink reports whether this user can create symbolic links. On Windows that takes
// Developer Mode or administrator rights (CI runs as administrator); elsewhere it always works.
func canSymlink(t *testing.T) bool {
	t.Helper()
	dir := t.TempDir()
	err := os.Symlink(filepath.Join(dir, "target"), filepath.Join(dir, "link"))
	if err != nil && runtime.GOOS != "windows" {
		require.NoError(t, err)
	}
	if err != nil {
		t.Logf("cannot create symbolic links here, the link cases are skipped: %v", err)
	}
	return err == nil
}

func TestWriteToNewFileRefusesWiderModes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x")
	require.Error(t, WriteToNewFile(p, []byte("x"), 0o644))
	require.Error(t, WriteToNewFile(p, []byte("x"), 0))
	require.Error(t, WriteToNewFile(p, []byte("x"), 0o400))
	_, err := os.Lstat(p)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestWriteToNewFileLeavesNothingWhenTheWriteFails(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "wallet.json")
	writeHook = func(*os.File) error { return errors.New("disk full") }
	t.Cleanup(func() { writeHook = nil })
	require.ErrorContains(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW), "disk full")
	require.Empty(t, onlyEntries(t, dir), "a partial or temporary file was left behind")
}

// Something created at the target while the data is being written is neither overwritten nor
// followed.
func TestWriteToNewFileLosesARaceSafely(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "wallet.json")
	planted := filepath.Join(dir, "planted")
	require.NoError(t, os.WriteFile(planted, []byte("attacker"), 0o600))
	cases := map[string]func() error{
		"file": func() error { return os.WriteFile(p, []byte("attacker"), 0o600) },
		"link": func() error { return os.Symlink(planted, p) },
	}
	links := canSymlink(t)
	for name, plant := range cases {
		t.Run(name, func(t *testing.T) {
			if name == "link" && !links {
				t.Skip("this user cannot create symbolic links")
			}
			_ = os.Remove(p)
			writeHook = func(*os.File) error { return plant() }
			t.Cleanup(func() { writeHook = nil })
			require.ErrorIs(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW), ErrExists)
			got, err := os.ReadFile(p)
			require.NoError(t, err)
			require.Equal(t, "attacker", string(got))
			got, err = os.ReadFile(planted)
			require.NoError(t, err)
			require.Equal(t, "attacker", string(got), "the planted file was written through")
			if name == "link" {
				fi, err := os.Lstat(p)
				require.NoError(t, err)
				require.NotZero(t, fi.Mode()&os.ModeSymlink, "the link was replaced")
				dest, err := os.Readlink(p)
				require.NoError(t, err)
				require.Equal(t, planted, dest, "the link was changed")
			}
			for _, n := range onlyEntries(t, dir) {
				require.NotContains(t, n, PartialSuffix, "a temporary file was left behind")
			}
		})
	}
}

// On a filesystem with no atomic no-replace publish (FAT, exFAT) the file is written directly,
// still exclusively and owner-only.
func TestWriteToNewFileWithoutAtomicPublish(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "wallet.json")
	forceNoAtomicPublish(t)

	require.NoError(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW))
	got, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "key material", string(got))
	require.Equal(t, []string{"wallet.json"}, onlyEntries(t, dir))
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(p)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	}
	require.ErrorIs(t, WriteToNewFile(p, []byte("new"), PermissionOwnerRW), ErrExists)
	got, err = os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "key material", string(got))
}

// A process told to stop halfway removes the file it was writing, while it is still open.
// allowWrites undoes RemovePartials' stop for the next test.
func allowWrites(t *testing.T) {
	t.Cleanup(func() {
		partialsMu.Lock()
		stopped = false
		partialsMu.Unlock()
	})
}

func TestRemovePartialsDuringAWrite(t *testing.T) {
	allowWrites(t)
	namedOnly(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "wallet.json")
	var before, after []string
	writeHook = func(f *os.File) error {
		before = onlyEntries(t, dir)
		RemovePartials()
		if runtime.GOOS != "windows" {
			after = onlyEntries(t, dir)
		} else if g, err := os.Open(f.Name()); err == nil {
			// Windows deletes an open file once its last handle closes; until then the name is
			// delete-pending and cannot be opened.
			g.Close()
			after = []string{filepath.Base(f.Name()) + " can still be opened"}
		}
		return errors.New("stopped")
	}
	t.Cleanup(func() { writeHook = nil })
	require.Error(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW))
	require.Len(t, before, 1)
	require.True(t, strings.HasSuffix(before[0], PartialSuffix), "the file being written is named %s", before[0])
	require.Empty(t, after, "RemovePartials left the file being written")
	require.Empty(t, onlyEntries(t, dir))
}

// In direct mode too (FAT, some network drives), the file being written is removed on a signal.
func TestRemovePartialsInDirectMode(t *testing.T) {
	allowWrites(t)
	dir := t.TempDir()
	forceNoAtomicPublish(t)
	var after []string
	writeHook = func(*os.File) error {
		RemovePartials()
		if runtime.GOOS != "windows" {
			after = onlyEntries(t, dir)
		}
		return errors.New("stopped")
	}
	t.Cleanup(func() { writeHook = nil })
	require.Error(t, WriteToNewFile(filepath.Join(dir, "wallet.json"), []byte("key material"), PermissionOwnerRW))
	require.Empty(t, after, "RemovePartials left the file being written in direct mode")
	require.Empty(t, onlyEntries(t, dir))
}

// With the key never written twice: when the filesystem cannot publish atomically, nothing is
// written to a temporary file first.
func TestWriteToNewFileWithoutAtomicPublishWritesOnce(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "wallet.json")
	forceNoAtomicPublish(t)
	writes := 0
	writeHook = func(*os.File) error { writes++; return nil }
	t.Cleanup(func() { writeHook = nil })
	require.NoError(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW))
	require.Equal(t, 1, writes)
}

// In direct mode a failed write removes the file it created.
func TestWriteToNewFileDirectModeFailure(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "wallet.json")
	forceNoAtomicPublish(t)
	writeHook = func(*os.File) error { return errors.New("disk full") }
	t.Cleanup(func() { writeHook = nil })
	require.ErrorContains(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW), "disk full")
	require.Empty(t, onlyEntries(t, dir))
}

// Error texts name the file the user asked for, never the temporary file or another path.
func TestWriteToNewFileErrorsNameTheFileOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secret-folder-name")
	require.NoError(t, os.Mkdir(dir, 0o700))
	publishHook = func(tmp, final string) error {
		return &os.LinkError{Op: "rename", Old: tmp, New: final, Err: errors.New("boom")}
	}
	t.Cleanup(func() { publishHook = nil })
	err := WriteToNewFile(filepath.Join(dir, "wallet.json"), []byte("x"), PermissionOwnerRW)
	require.Error(t, err)
	require.NotContains(t, strings.ReplaceAll(err.Error(), filepath.Join(dir, "wallet.json"), ""), "secret-folder-name")
}

// After RemovePartials (the process is ending on a signal) no new export starts.
func TestNoWritesAfterRemovePartials(t *testing.T) {
	allowWrites(t)
	RemovePartials()
	dir := t.TempDir()
	require.ErrorIs(t, WriteToNewFile(filepath.Join(dir, "wallet.json"), []byte("x"), PermissionOwnerRW), ErrStopped)
	forceNoAtomicPublish(t)
	require.ErrorIs(t, WriteToNewFile(filepath.Join(dir, "wallet.json"), []byte("x"), PermissionOwnerRW), ErrStopped)
	require.Empty(t, onlyEntries(t, dir))
}

// RemovePartials waits for a file being created, so it never misses one: no partial file is left
// whichever of the two wins.
func TestRemovePartialsWaitsForACreate(t *testing.T) {
	allowWrites(t)
	dir := t.TempDir()
	removed := make(chan struct{})
	var once sync.Once
	openHook = func() {
		once.Do(func() {
			go func() { RemovePartials(); close(removed) }()
			select {
			case <-removed:
				t.Error("RemovePartials ran while a file was being created")
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
	t.Cleanup(func() { openHook = nil })
	err := WriteToNewFile(filepath.Join(dir, "wallet.json"), []byte("key material"), PermissionOwnerRW)
	<-removed
	// Either the write lost (failed, nothing left) or it finished publishing before RemovePartials
	// got the lock (a complete export, nothing partial).
	if err != nil {
		require.Empty(t, onlyEntries(t, dir))
	} else {
		require.Equal(t, []string{"wallet.json"}, onlyEntries(t, dir))
	}
}

// forceNoAtomicPublish makes the filesystem look like one without an atomic publish (FAT on
// FreeBSD, some network drives), on every OS.
func forceNoAtomicPublish(t *testing.T) {
	publishHook = func(string, string) error { return errNoAtomicPublish }
	prev := needProbe
	needProbe = true
	t.Cleanup(func() { publishHook, needProbe = nil, prev })
}

// namedOnly makes WriteToNewFile write through a named temporary file, as it does outside Linux
// and where the filesystem has no unnamed files.
func namedOnly(t *testing.T) {
	prev := openUnnamedFn
	openUnnamedFn = nil
	t.Cleanup(func() { openUnnamedFn = prev })
}
