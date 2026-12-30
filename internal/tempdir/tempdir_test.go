// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package tempdir

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// useBase points the package at a fresh directory for one test.
func useBase(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	orig := base
	base = func() string { return dir }
	mu.Lock()
	closed = false
	mu.Unlock()
	t.Cleanup(func() {
		_ = Cleanup()
		base = orig
		mu.Lock()
		closed = false
		mu.Unlock()
	})
	return dir
}

// deadPID returns the id of a process that has already exited.
func deadPID(t *testing.T) int {
	t.Helper()
	if runtime.GOOS == "windows" {
		// Windows reuses process ids quickly, but they are always multiples of 4.
		return 1<<30 + 1
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	require.NoError(t, cmd.Run())
	return cmd.ProcessState.Pid()
}

func TestRootIsPrivateAndCleanedUp(t *testing.T) {
	b := useBase(t)
	r, err := Root()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(filepath.Base(r), Prefix+strconv.Itoa(os.Getpid())+"-"))
	require.Equal(t, b, filepath.Dir(r))
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(r)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), fi.Mode().Perm())
	}
	again, err := Root()
	require.NoError(t, err)
	require.Equal(t, r, again, "one directory per run")

	sub, err := MkdirTemp("zip-")
	require.NoError(t, err)
	require.Equal(t, r, filepath.Dir(sub))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "backup.json"), []byte("{}"), 0o600))

	require.NoError(t, Cleanup())
	_, err = os.Stat(r)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, Cleanup(), "a second cleanup is harmless")

	_, err = MkdirTemp("late-")
	require.ErrorIs(t, err, ErrClosed, "a directory came back after Cleanup")
	left, _ := filepath.Glob(filepath.Join(b, Prefix+"*"))
	require.Empty(t, left)
}

func TestSweepStale(t *testing.T) {
	b := useBase(t)
	mk := func(name string, age time.Duration) string {
		p := filepath.Join(b, name)
		require.NoError(t, os.MkdirAll(filepath.Join(p, "inner"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(p, "inner", "canary"), []byte("CANARY"), 0o600))
		if age > 0 {
			old := time.Now().Add(-age)
			require.NoError(t, os.Chtimes(p, old, old))
		}
		return p
	}
	dead := mk(Prefix+strconv.Itoa(deadPID(t))+"-aaaa", 0)
	mine := mk(Prefix+strconv.Itoa(os.Getpid())+"-bbbb", 0)
	parent := mk(Prefix+strconv.Itoa(os.Getppid())+"-cccc", 0)
	// A live process id on a day-old directory: the id was reused, the run is long gone.
	reused := mk(Prefix+strconv.Itoa(os.Getppid())+"-dddd", 48*time.Hour)
	oldLegacy := mk("vault-recovery-zip-123", 48*time.Hour)
	newLegacy := mk("vault-recovery-bundle-456", time.Minute)
	other := mk("something-else", 48*time.Hour)
	badName := mk(Prefix+"notapid", 48*time.Hour)

	removed, errs := SweepStale()
	require.Empty(t, errs)
	require.ElementsMatch(t, []string{filepath.Base(dead), filepath.Base(oldLegacy), filepath.Base(reused)}, removed)
	for _, p := range []string{dead, oldLegacy, reused} {
		_, err := os.Stat(p)
		require.ErrorIs(t, err, os.ErrNotExist, p)
	}
	for _, p := range []string{mine, parent, newLegacy, other, badName} {
		_, err := os.Stat(p)
		require.NoError(t, err, "%s was removed", p)
	}
}

func TestSessionPID(t *testing.T) {
	for name, want := range map[string]int{
		Prefix + "42-abcd": 42,
		Prefix + "42":      0,
		Prefix + "x-abcd":  0,
		Prefix + "-1-abcd": 0,
	} {
		got, ok := sessionPID(name)
		require.Equal(t, want, got, name)
		require.Equal(t, want != 0, ok, name)
	}
}
